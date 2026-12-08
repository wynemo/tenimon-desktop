//! Read a single password from the existing encrypted SSH terminal, without echo.
//! Never accept credentials from arguments/environment/files or retry submissions.
use anyhow::{Result, bail, ensure};
use std::{
    io::{IsTerminal, Read, Write},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};
unsafe extern "C" {
    fn tenimon_control_activity_begin(assertion: *mut u32) -> i32;
    fn tenimon_control_activity_end(assertion: u32);
    fn tenimon_capture_locked() -> i32;
    fn tenimon_capture_unlock_ready() -> i32;
    fn tenimon_capture_unlock(
        bytes: *const u8,
        len: usize,
        cancelled: Option<extern "C" fn() -> i32>,
    ) -> i32;
}

/// Hold before revealing the login screen, through capture startup and teardown.
pub struct ControlActivity(u32);
impl ControlActivity {
    pub fn begin() -> Result<Self> {
        let mut assertion = 0;
        let status = unsafe { tenimon_control_activity_begin(&mut assertion) };
        ensure!(status == 0, "Cannot keep the display awake for remote control ({status})");
        tracing::info!(assertion, "Mac control wake assertion acquired");
        Ok(Self(assertion))
    }
}
impl Drop for ControlActivity {
    fn drop(&mut self) {
        unsafe { tenimon_control_activity_end(self.0) };
        tracing::info!(assertion = self.0, "Mac control wake assertion released");
    }
}

pub fn locked() -> bool {
    unsafe { tenimon_capture_locked() == 1 }
}
extern "C" fn cancelled() -> i32 {
    i32::from(super::macos::STOP.load(Ordering::Relaxed))
}
struct Prompt {
    mode: libc::termios,
    signals: Vec<(i32, libc::sighandler_t)>,
    output: Box<dyn Write>,
}
impl Prompt {
    fn enter() -> Result<Self> {
        ensure!(
            std::io::stdin().is_terminal()
                && (std::io::stderr().is_terminal() || std::io::stdout().is_terminal()),
            "Mac is locked; unlock requires an interactive SSH terminal (ssh -t)"
        );
        // Capture diagnostics go to a file, but stdout still carries the PTY.
        // Only the fixed prompt goes there; tracing never writes to this channel.
        let output: Box<dyn Write> = if std::io::stderr().is_terminal() {
            Box::new(std::io::stderr())
        } else {
            Box::new(std::io::stdout())
        };
        let mut mode = unsafe { std::mem::zeroed::<libc::termios>() };
        ensure!(
            unsafe { libc::tcgetattr(0, &mut mode) } == 0,
            "Cannot read password terminal mode"
        );
        let mut raw = mode;
        raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN);
        raw.c_iflag &= !(libc::IXON | libc::IXOFF | libc::ICRNL | libc::INLCR | libc::IGNCR);
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 0;
        ensure!(
            unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) } == 0,
            "Cannot disable password echo"
        );
        let signals = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGPIPE]
            .into_iter()
            .map(|s| {
                (s, unsafe {
                    libc::signal(s, super::macos::stop as *const () as libc::sighandler_t)
                })
            })
            .collect();
        unsafe {
            libc::tcflush(0, libc::TCIFLUSH);
        }
        Ok(Self { mode, signals, output })
    }
}
impl Drop for Prompt {
    fn drop(&mut self) {
        unsafe {
            libc::tcflush(0, libc::TCIFLUSH);
            libc::tcsetattr(0, libc::TCSANOW, &self.mode);
            for &(signal, handler) in &self.signals {
                libc::signal(signal, handler);
            }
        }
        let _ = self.output.write_all(b"\r\n");
        let _ = self.output.flush();
    }
}
// Fixed process exit codes carry preparation errors back to the sharing host.
// Never copy PTY output into its log: that channel also handles password input.
#[derive(Debug)]
pub struct PreparationFailure(u32);
impl PreparationFailure {
    pub fn from_exit_code(code: u32) -> Option<Self> {
        matches!(code, 20..=22).then_some(Self(code))
    }
    pub fn exit_code(&self) -> i32 { self.0 as i32 }
}
impl std::fmt::Display for PreparationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            20 => "Cannot unlock this session: run Tenimon as the current logged-in console user, without sudo. No password collected",
            21 => "Cannot unlock this session: Accessibility permission is missing for Tenimon or its launching terminal/SSH service. No password collected",
            _ => "Cannot unlock this session: could not recognize the Apple loginwindow secure password field after waking and revealing the lock screen. No password collected",
        })
    }
}
impl std::error::Error for PreparationFailure {}

pub fn submit_once(read_only: bool) -> Result<()> {
    if !locked() {
        return Ok(());
    }
    let started = Instant::now();
    tracing::info!(read_only, "Mac unlock started");
    let result = submit_password(read_only);
    match &result {
        Ok(()) => tracing::info!(elapsed_ms = started.elapsed().as_millis() as u64, "Mac unlock succeeded"),
        Err(error) => tracing::warn!(elapsed_ms = started.elapsed().as_millis() as u64, %error, "Mac unlock failed or cancelled"),
    }
    result
}

fn submit_password(read_only: bool) -> Result<()> {
    ensure!(
        !read_only,
        "Mac is locked; read-only sharing does not collect an unlock password"
    );
    let _activity = ControlActivity::begin()?;
    let readiness = unsafe { tenimon_capture_unlock_ready() };
    tracing::info!(readiness, "Mac unlock preparation finished");
    if readiness < 0 {
        return Err(PreparationFailure(match readiness {
            -3 => 20,
            -4 => 21,
            _ => 22,
        }).into());
    }
    if !locked() {
        return Ok(());
    }
    let mut prompt = Prompt::enter()?;
    prompt.output.write_all(b"Mac locked. Login password (hidden; Ctrl+] cancels): ")?;
    prompt.output.flush()?;
    tracing::info!("Mac unlock awaiting password");
    let mut password = Zeroizing::new(Vec::new());
    // Display metadata, focus reports and terminal replies can arrive after
    // tcflush, including across multiple reads. Never treat their ESC prefix
    // as cancellation or their remaining bytes as part of the password.
    // Track only framing here: the general input decoder copies text into
    // ordinary strings that are unsuitable for password input.
    let mut escape: Option<(Instant, usize)> = None;
    loop {
        ensure!(cancelled() == 0, "Unlock cancelled");
        if let Some((started, length)) = escape {
            let deadline = if length == 0 { 80 } else { 250 };
            ensure!(
                started.elapsed() < Duration::from_millis(deadline),
                "Unlock cancelled"
            );
        }
        let mut poll = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, if escape.is_some() { 20 } else { 100 }) } < 0 {
            continue;
        }
        ensure!(
            poll.revents & (libc::POLLHUP | libc::POLLERR) == 0,
            "SSH disconnected; unlock cancelled"
        );
        if poll.revents & libc::POLLIN == 0 {
            continue;
        }
        let mut byte = [0];
        if std::io::stdin().read(&mut byte)? == 0 {
            continue;
        }
        if matches!(byte[0], 3 | 29) {
            bail!("Unlock cancelled");
        }
        if let Some((started, length)) = escape {
            if length == 0 {
                ensure!(matches!(byte[0], b'[' | b'O'), "Unlock cancelled");
                escape = Some((started, 1));
            } else if (0x40..=0x7e).contains(&byte[0]) {
                escape = None;
            } else {
                ensure!(
                    length < 128 && (0x20..=0x3f).contains(&byte[0]),
                    "Invalid terminal response during unlock"
                );
                escape = Some((started, length + 1));
            }
            continue;
        }
        match byte[0] {
            27 => escape = Some((Instant::now(), 0)),
            b'\r' | b'\n' => break,
            8 | 127 => {
                if let Some(start) = password.iter().rposition(|b| b & 0xc0 != 0x80) {
                    password[start..].zeroize();
                    password.truncate(start);
                }
            }
            21 => {
                password.zeroize();
                password.clear();
            }
            0 => bail!("Invalid unlock password"),
            b => {
                ensure!(password.len() < 4096, "Unlock password exceeds size limit");
                password.push(b);
            }
        }
    }
    ensure!(
        !password.is_empty() && std::str::from_utf8(&password).is_ok(),
        "Unlock password must be nonempty UTF-8"
    );
    tracing::info!("Mac unlock submission requested");
    let result = unsafe { tenimon_capture_unlock(password.as_ptr(), password.len(), Some(cancelled)) };
    tracing::info!(result, "Mac unlock confirmation finished");
    match result {
        0 => Ok(()),
        1 => bail!("Mac is still locked after waiting 30 seconds. This does not confirm an incorrect password. Check the Mac login screen; password submitted once, no automatic retry"),
        2 => bail!("Mac loginwindow did not confirm the submit action and the session is still locked after 30 seconds. Check the Mac login screen; no automatic retry"),
        -2 => bail!("Unlock rate limit reached; no password resubmitted"),
        _ => bail!("Unlock unavailable or cancelled; no automatic retry"),
    }
}

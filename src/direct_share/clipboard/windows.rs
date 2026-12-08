//! Keep CF_HDROP ownership on a live window with its own message pump.
use anyhow::{Context, Result, ensure};
use clipboard_win::{Clipboard, Getter, Setter, formats::FileList};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};
use windows_sys::Win32::{
    System::DataExchange::GetClipboardSequenceNumber, UI::WindowsAndMessaging::*,
};

const WRITE: u32 = WM_APP + 79;
const STOP: u32 = WM_APP + 80;
struct Request {
    expected: u64,
    paths: Vec<PathBuf>,
    active: Arc<AtomicBool>,
    valid: Arc<AtomicBool>,
    result: mpsc::SyncSender<Result<Option<u64>>>,
}
pub(super) struct Writer {
    window: isize,
    requests: mpsc::SyncSender<Request>,
}
impl Writer {
    pub fn new() -> Result<Self> {
        let (ready, initialized) = mpsc::sync_channel(1);
        let (requests, incoming) = mpsc::sync_channel::<Request>(1);
        std::thread::Builder::new()
            .name("tenimon-clipboard-owner".into())
            .spawn(move || unsafe {
                let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
                let window = CreateWindowExW(
                    0,
                    class.as_ptr(),
                    class.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                );
                if window.is_null() {
                    let _ = ready.send(Err(std::io::Error::last_os_error()));
                    return;
                }
                if ready.send(Ok(window as isize)).is_ok() {
                    let mut message: MSG = std::mem::zeroed();
                    while GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) > 0 {
                        if message.message == STOP {
                            break;
                        }
                        if message.message == WRITE {
                            while let Ok(request) = incoming.try_recv() {
                                let result = write_files(window as isize, &request);
                                let _ = request.result.send(result);
                            }
                        } else {
                            TranslateMessage(&message);
                            DispatchMessageW(&message);
                        }
                    }
                }
                DestroyWindow(window);
            })
            .context("starting the Windows clipboard owner thread")?;
        let window = initialized
            .recv()
            .context("Windows clipboard owner thread ended")?
            .context("creating the Windows clipboard owner window")?;
        Ok(Self { window, requests })
    }
    pub fn write(
        &self,
        expected: u64,
        paths: &[PathBuf],
        active: Arc<AtomicBool>,
    ) -> Result<Option<u64>> {
        let (result, received) = mpsc::sync_channel(1);
        let valid = Arc::new(AtomicBool::new(true));
        self.requests
            .send(Request {
                expected,
                paths: paths.to_vec(),
                active,
                valid: valid.clone(),
                result,
            })
            .context("Windows clipboard owner thread ended")?;
        if unsafe { PostMessageW(self.window as _, WRITE, 0, 0) } == 0 {
            valid.store(false, Ordering::Release);
            anyhow::bail!(
                "cannot notify the Windows clipboard owner: {}",
                std::io::Error::last_os_error()
            );
        }
        received
            .recv()
            .context("Windows clipboard owner thread ended")?
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        unsafe {
            PostMessageW(self.window as _, STOP, 0, 0);
        }
    }
}
fn write_files(window: isize, request: &Request) -> Result<Option<u64>> {
    let paths: Vec<&str> = request
        .paths
        .iter()
        .map(|path| path.to_str().context("clipboard file path is not Unicode"))
        .collect::<Result<_>>()?;
    let clipboard = Clipboard::new_attempts_for(window as _, 5)
        .context("opening Windows file clipboard with an owner window")?;
    if !request.valid.load(Ordering::Acquire)
        || !request.active.load(Ordering::Acquire)
        || !tenimon::screen_share::windows::current_desktop_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("Default"))
        || u64::from(unsafe { GetClipboardSequenceNumber() }) != request.expected
    {
        return Ok(None);
    }
    // FileList's setter does not clear previous formats or establish ownership.
    clipboard_win::raw::empty().context("clearing the previous Windows clipboard formats")?;
    FileList
        .write_clipboard(paths.as_slice())
        .context("writing Windows CF_HDROP file list")?;
    let mut actual: Vec<PathBuf> = Vec::new();
    FileList
        .read_clipboard(&mut actual)
        .context("reading back Windows CF_HDROP file list")?;
    ensure!(
        actual == request.paths,
        "Windows clipboard file list read-back mismatch"
    );
    drop(clipboard);
    tracing::info!(
        files = actual.len(),
        "Windows CF_HDROP file list written and verified with window owner"
    );
    Ok(Some(u64::from(unsafe { GetClipboardSequenceNumber() })))
}

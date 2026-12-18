//! Persistent Tailcat transport with single-use invitations and device authorization.
mod gateway;
mod links;
mod protocol;
mod store;
pub(crate) mod viewer;

pub fn current_link(port: Option<u16>) -> Result<String> {
    links::current(port)
}

use super::*;
use std::{
    io::{BufRead, BufReader, Read},
    process::{Child, ChildStdin, Command, Stdio},
    sync::Mutex,
};

#[derive(serde::Deserialize)]
struct Message {
    url: String,
    rows: Vec<String>,
}
pub struct Invitation {
    pub url: String,
    pub pixels: image::RgbaImage,
    #[cfg(not(target_os = "linux"))]
    pub render: Arc<gpui::RenderImage>,
    #[cfg(target_os = "linux")]
    texture: std::sync::OnceLock<eframe::egui::TextureHandle>,
}
impl Invitation {
    fn parse(message: Message) -> Result<Self> {
        let size = message.rows.len();
        ensure!(
            (21..=200).contains(&size)
                && message
                    .rows
                    .iter()
                    .all(|r| r.len() == size && r.bytes().all(|b| b == b'0' || b == b'1')),
            "Invalid sharing code"
        );
        let url = url::Url::parse(&message.url)?;
        ensure!(
            url.scheme() == "tenimon"
                && ((url.host_str() == Some("connect") && url.path().is_empty())
                    || (url.host_str() == Some("tenimon") && url.path() == "/connect")),
            "Invalid sharing link"
        );
        // Integer scaling keeps every QR module sharp, including its quiet zone.
        let scale = 4;
        let pixels = image::RgbaImage::from_fn(size as u32 * scale, size as u32 * scale, |x, y| {
            let value =
                if message.rows[(y / scale) as usize].as_bytes()[(x / scale) as usize] == b'1' {
                    0
                } else {
                    255
                };
            image::Rgba([value, value, value, 255])
        });
        Ok(Self {
            url: message.url,
            #[cfg(not(target_os = "linux"))]
            render: Arc::new(gpui::RenderImage::new(vec![image::Frame::new(
                pixels.clone(),
            )])),
            pixels,
            #[cfg(target_os = "linux")]
            texture: Default::default(),
        })
    }
    /// Keep whole QR modules at an integer logical scale within the compact card.
    pub fn display_size(&self) -> f32 {
        let modules = self.pixels.width() / 4;
        (modules * (224 / modules).max(1)) as f32
    }
    #[cfg(target_os = "linux")]
    pub fn texture(&self, ctx: &eframe::egui::Context) -> eframe::egui::TextureId {
        self.texture
            .get_or_init(|| {
                ctx.load_texture(
                    "tenimon-pairing",
                    eframe::egui::ColorImage::from_rgba_unmultiplied(
                        [self.pixels.width() as usize, self.pixels.height() as usize],
                        self.pixels.as_raw(),
                    ),
                    eframe::egui::TextureOptions::NEAREST,
                )
            })
            .id()
    }
}
#[derive(Clone)]
pub enum Status {
    Disabled,
    Starting,
    Ready(Arc<Invitation>),
    Used,
    Expired,
    Failed,
}
#[derive(Default)]
struct Export {
    link: Option<links::PublishedLink>,
}
struct Invite {
    id: String,
    secret: Zeroizing<Vec<u8>>,
    expires: u64,
    deadline: std::time::Instant,
    url: String,
}
struct Session {
    id: String,
    device: String,
    cancel: watch::Sender<bool>,
    token: Option<[u8; 32]>,
    clipboard: bool,
}
struct State {
    invite: Option<Invite>,
    used: bool,
    expired: bool,
    address: Option<String>,
    ready: Option<Arc<Invitation>>,
    failed: bool,
    sessions: Vec<Session>,
    export: Export,
}
pub(super) struct Shared {
    store: store::Store,
    state: Mutex<State>,
    command: Mutex<ChildStdin>,
    port: u16,
    upstream: SocketAddr,
    screen: tokio::sync::Mutex<()>,
    fingerprint: String,
}
impl Shared {
    fn send(&self, value: &impl serde::Serialize) -> Result<()> {
        let bytes = Zeroizing::new(serde_json::to_vec(value)?);
        let mut pipe = self.command.lock().unwrap();
        pipe.write_all(&bytes)?;
        pipe.write_all(b"\n")?;
        pipe.flush()?;
        Ok(())
    }
    fn expire(state: &mut State) {
        if state
            .invite
            .as_ref()
            .is_some_and(|i| i.deadline <= std::time::Instant::now() || i.expires <= store::now())
        {
            state.invite = None;
            state.ready = None;
            state.export.link = None;
            state.expired = true;
        }
    }
    fn regenerate(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let Some(address) = &state.address else {
            return Ok(());
        };
        let id = uuid::Uuid::new_v4().to_string();
        let secret = store::random()?;
        let expires = store::now() + 30 * 60;
        let mut url = url::Url::parse("tenimon://connect")?;
        url.query_pairs_mut().extend_pairs([
            ("v", "2"),
            ("address", address),
            ("port", "9443"),
            ("name", &store::Machine::local().name),
            ("mode", "standard"),
            ("invitation", &id),
            ("expires", &expires.to_string()),
            ("secret", &store::encode(&secret)),
            ("fingerprint", &self.fingerprint),
        ]);
        let url = url.to_string();
        state.invite = Some(Invite {
            id,
            secret: Zeroizing::new(secret.to_vec()),
            expires,
            deadline: std::time::Instant::now() + Duration::from_secs(1800),
            url: url.clone(),
        });
        state.used = false;
        state.expired = false;
        state.ready = None;
        state.export.link = None;
        self.send(&serde_json::json!({"url":url}))?;
        Ok(())
    }
}

pub struct Pairing {
    address: SocketAddr,
    child: Option<Child>,
    shared: Option<Arc<Shared>>,
    stop: Option<watch::Sender<bool>>,
    _lease: Option<fs::File>,
    copied: bool,
    error: Option<String>,
    enabled: bool,
}
impl Pairing {
    pub fn start(address: SocketAddr, enabled: bool) -> Self {
        let mut pairing = Self {
            address,
            child: None,
            shared: None,
            stop: None,
            _lease: None,
            copied: false,
            error: None,
            enabled,
        };
        if enabled {
            if let Err(error) = pairing.launch(address) {
                pairing.error = Some(format!("Cannot start authenticated sharing: {error:#}"));
                tracing::warn!(
                    "Cannot start authenticated sharing; inspect sharing panel for details"
                );
            }
        }
        pairing
    }
    fn launch(&mut self, address: SocketAddr) -> Result<()> {
        let store = store::Store::open()?;
        self._lease = Some(store.host_lease()?);
        let (config, fingerprint) = protocol::server_config(&store)?;
        let identity = store.read()?.tailcat;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let local_port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let mut child = helper(false)?;
        let stdin = child.stdin.take().context("Missing helper input")?;
        let stdout = child.stdout.take().context("Missing helper output")?;
        let shared = Arc::new(Shared {
            store,
            port: address.port(),
            fingerprint,
            upstream: SocketAddr::new(
                if address.ip().is_unspecified() {
                    if address.is_ipv4() {
                        std::net::Ipv4Addr::LOCALHOST.into()
                    } else {
                        std::net::Ipv6Addr::LOCALHOST.into()
                    }
                } else {
                    address.ip()
                },
                address.port(),
            ),
            screen: tokio::sync::Mutex::new(()),
            command: Mutex::new(stdin),
            state: Mutex::new(State {
                invite: None,
                used: false,
                expired: false,
                address: None,
                ready: None,
                failed: false,
                sessions: Vec::new(),
                export: Export::default(),
            }),
        });
        self.child = Some(child);
        self.shared = Some(shared.clone());
        shared
            .send(&serde_json::json!({"identity":identity,"port":9443,"local_port":local_port}))?;
        let (stop, stopped) = watch::channel(false);
        self.stop = Some(stop);
        let worker_shared = shared.clone();
        std::thread::Builder::new()
            .name("tenimon-pairing-service".into())
            .spawn(move || {
                let result = (|| -> Result<()> {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    runtime.block_on(gateway::run(
                        listener,
                        config,
                        worker_shared.clone(),
                        stopped,
                    ))
                })();
                if result.is_err() {
                    worker_shared.state.lock().unwrap().failed = true;
                }
                super::super::wake_ui();
            })?;
        std::thread::Builder::new()
            .name("tenimon-pairing-helper".into())
            .spawn(move || {
                let result = (|| -> Result<()> {
                    let mut reader = BufReader::new(stdout);
                    loop {
                        let mut line = Zeroizing::new(String::new());
                        let n = (&mut reader).take(65537).read_line(&mut line)?;
                        ensure!(n > 0 && n <= 65536, "Sharing helper stopped");
                        let message: serde_json::Value =
                            serde_json::from_str(&line).context("Invalid helper response")?;
                        match message["kind"].as_str() {
                            Some("ready") => {
                                let identity = message
                                    .get("identity")
                                    .context("Missing tunnel identity")?
                                    .clone();
                                shared.store.update(|vault| {
                                    vault.tailcat = Some(identity);
                                    Ok(())
                                })?;
                                shared.state.lock().unwrap().address = Some(
                                    message["address"]
                                        .as_str()
                                        .context("Missing tunnel address")?
                                        .to_owned(),
                                );
                                shared.regenerate()?;
                            }
                            Some("qr") => {
                                let invitation = Invitation::parse(
                                    serde_json::from_value(message)
                                        .context("Invalid sharing code")?,
                                )?;
                                let mut state = shared.state.lock().unwrap();
                                Shared::expire(&mut state);
                                if state
                                    .invite
                                    .as_ref()
                                    .is_some_and(|i| i.url == invitation.url)
                                {
                                    state.export.link = Some(links::PublishedLink::new(
                                        shared.port,
                                        &invitation.url,
                                    )?);
                                    state.ready = Some(Arc::new(invitation));
                                }
                            }
                            _ => anyhow::bail!("Invalid helper response"),
                        }
                        super::super::wake_ui();
                    }
                })();
                if result.is_err() {
                    let mut state = shared.state.lock().unwrap();
                    state.failed = true;
                    state.invite = None;
                    state.ready = None;
                    state.export.link = None;
                    for session in &state.sessions {
                        session.cancel.send_replace(true);
                    }
                }
                super::super::wake_ui();
            })?;
        Ok(())
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
    pub fn copied(&self) -> bool {
        self.copied
    }
    pub fn mark_copied(&mut self) {
        self.copied = true;
    }
    pub fn retry(&mut self) {
        let address = self.address;
        let enabled = self.enabled;
        // Drop partial startup resources, including the host lease, before retrying.
        let old = std::mem::replace(self, Self::start(address, false));
        drop(old);
        *self = Self::start(address, enabled);
    }
    pub fn regenerate(&mut self) {
        self.copied = false;
        if matches!(self.status(), Status::Failed) {
            self.retry();
            return;
        }
        if let Some(shared) = &self.shared {
            if let Err(error) = shared.regenerate() {
                self.error = Some(format!("Cannot generate invitation: {error:#}"));
            }
        }
    }
    pub fn remaining(&self) -> u64 {
        self.shared
            .as_ref()
            .and_then(|s| {
                s.state.lock().unwrap().invite.as_ref().map(|i| {
                    i.deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_secs()
                })
            })
            .unwrap_or(0)
    }
    pub fn status(&self) -> Status {
        if !self.enabled {
            return Status::Disabled;
        }
        let Some(shared) = &self.shared else {
            return Status::Failed;
        };
        let mut state = shared.state.lock().unwrap();
        Shared::expire(&mut state);
        if state.failed || self.error.is_some() {
            Status::Failed
        } else if state.used {
            Status::Used
        } else if state.expired {
            Status::Expired
        } else if let Some(invitation) = &state.ready {
            Status::Ready(invitation.clone())
        } else {
            Status::Starting
        }
    }
    pub fn devices(&self) -> Result<Vec<DeviceInfo>> {
        let Some(shared) = &self.shared else {
            return saved_devices();
        };
        let state = shared.state.lock().unwrap();
        Ok(shared
            .store
            .read()?
            .devices
            .into_iter()
            .filter(|d| !d.revoked)
            .map(|d| {
                let connected = state.sessions.iter().any(|s| s.device == d.id);
                device_info(d, connected)
            })
            .collect())
    }
    pub fn manage(&self, id: &str, action: DeviceAction) -> Result<()> {
        let Some(shared) = self.shared.as_ref() else {
            return manage_saved_device(id, action);
        };
        let state = shared.state.lock().unwrap();
        shared
            .store
            .update(|vault| update_device(vault, id, &action))?;
        if !matches!(action, DeviceAction::Note(_)) {
            for session in state.sessions.iter().filter(|s| s.device == id) {
                session.cancel.send_replace(true);
            }
        }
        super::super::wake_ui();
        Ok(())
    }
}
pub fn saved_devices() -> Result<Vec<DeviceInfo>> {
    if !store::Store::has_saved()? {
        return Ok(Vec::new());
    }
    Ok(store::Store::open()?
        .read()?
        .devices
        .into_iter()
        .filter(|d| !d.revoked)
        .map(|d| device_info(d, false))
        .collect())
}
pub fn manage_saved_device(id: &str, action: DeviceAction) -> Result<()> {
    store::Store::open()?.update(|vault| update_device(vault, id, &action))
}
fn update_device(vault: &mut store::Vault, id: &str, action: &DeviceAction) -> Result<()> {
    let device = vault
        .devices
        .iter_mut()
        .find(|d| d.id == id && !d.revoked)
        .context("Device no longer authorized")?;
    match action {
        DeviceAction::Disconnect => {}
        DeviceAction::Remove => {
            device.revoked = true;
            device.credential.clear();
        }
        DeviceAction::Note(note) => device.note = store::display(note),
        DeviceAction::View(view) => device.view = *view,
        DeviceAction::Control(control) => device.control = *control,
    }
    Ok(())
}
fn device_info(d: store::Device, connected: bool) -> DeviceInfo {
    DeviceInfo {
        connected,
        id: d.id,
        name: d.machine.name,
        note: d.note,
        os: d.machine.os,
        version: d.machine.version,
        joined: d.joined,
        last_seen: d.last_seen,
        view: d.view,
        control: d.control,
    }
}
#[derive(Clone)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub note: String,
    pub os: String,
    pub version: String,
    pub joined: u64,
    pub last_seen: u64,
    pub connected: bool,
    pub view: bool,
    pub control: bool,
}
pub enum DeviceAction {
    Disconnect,
    Remove,
    Note(String),
    View(bool),
    Control(bool),
}
impl Drop for Pairing {
    fn drop(&mut self) {
        if let Some(shared) = &self.shared {
            let mut state = shared.state.lock().unwrap();
            state.invite = None;
            state.ready = None;
            state.export.link = None;
            for session in &state.sessions {
                session.cancel.send_replace(true);
            }
        }
        if let Some(stop) = self.stop.take() {
            stop.send_replace(true);
        }
        if let Some(mut child) = self.child.take() {
            // Explicitly terminate before releasing the host lease. No helper
            // survives the owning service, including a partial startup failure.
            let _ = child.kill();
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}
pub(super) fn helper(client: bool) -> Result<Child> {
    let executable = tenimon::installed_executable()?;
    let path = executable
        .parent()
        .context("Cannot locate Tenimon")?
        .join(if cfg!(windows) {
            "tenimon-tailcat.exe"
        } else {
            "tenimon-tailcat"
        });
    let mut command = Command::new(path);
    if client {
        command.arg("--client");
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    Ok(command.spawn()?)
}

pub fn timestamp(seconds: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds as i64)
        .map(|time| time.to_string())
        .unwrap_or_else(|_| "Unknown".into())
}

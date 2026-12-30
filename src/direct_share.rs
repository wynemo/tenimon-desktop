//! TLS transport for Tenimon screen sharing, with raw VT output and framed input.
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub mod host;
pub mod pairing;
mod clipboard;

use anyhow::{Context, Result, ensure};
use portable_pty::PtySize;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::{
    fs,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, oneshot, watch},
    time::{interval, timeout},
};
use zeroize::Zeroizing;
use tenimon::screen_share::ImageCodec;

const ALPN: &[u8] = b"yiterm-screen/4";
const DESKTOP_SIZE: u8 = 4;
const MAX_INPUT: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT: Duration = Duration::from_secs(5);
const INPUT: u8 = 1;
const RESIZE: u8 = 2;
const PING: u8 = 3;
const INPUT_QUEUE_FULL: &str = "Tenimon input queue full; disconnected";

pub const DESKTOP_RESOLUTIONS: [Option<[u16; 3]>; 6] = [
    None,
    Some([1024, 768, 200]),
    Some([1280, 720, 200]),
    Some([1440, 900, 200]),
    Some([1600, 900, 200]),
    Some([1920, 1080, 200]),
];

/// Proxy passwords are kept in memory and never included in saved connections.
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, clap::Args)]
#[serde(default)]
pub struct ProxyOptions {
    /// SOCKS5 proxy HOST:PORT or socks5://HOST:PORT for Tenimon screen viewing.
    #[arg(long = "share-socks5", default_value = "", requires = "share_connect")]
    pub address: String,
    /// Optional SOCKS5 username (must be supplied together with the password).
    #[arg(
        long = "share-socks5-user",
        env = "TENIMON_SOCKS5_USER",
        default_value = "",
        hide_env_values = true
    )]
    pub username: String,
    /// Optional SOCKS5 password; prefer the TENIMON_SOCKS5_PASSWORD environment variable.
    #[arg(
        long = "share-socks5-password",
        env = "TENIMON_SOCKS5_PASSWORD",
        default_value = "",
        hide_env_values = true
    )]
    #[serde(skip)]
    pub password: String,
}

impl ProxyOptions {
    fn endpoint(&self) -> &str {
        self.address
            .trim()
            .strip_prefix("socks5://")
            .unwrap_or(self.address.trim())
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_settings(true)
    }

    fn validate_settings(&self, connecting: bool) -> Result<()> {
        ensure!(
            (!connecting && self.password.is_empty())
                || self.username.is_empty() == self.password.is_empty(),
            "Supply both SOCKS5 username and password, or leave both empty"
        );
        if self.address.trim().is_empty() {
            ensure!(
                self.username.is_empty(),
                "SOCKS5 credentials require a proxy address"
            );
        } else {
            parse_endpoint(self.endpoint()).context("Enter a SOCKS5 proxy HOST:PORT")?;
            ensure!(
                self.username.len() <= 255 && self.password.len() <= 255,
                "SOCKS5 username and password must each be at most 255 bytes"
            );
        }
        Ok(())
    }

    async fn open(&self, target: &str) -> Result<TcpStream> {
        if self.address.trim().is_empty() {
            return TcpStream::connect(target)
                .await
                .context("Direct connection failed");
        }
        use tokio_socks::tcp::Socks5Stream;
        let stream = if self.username.is_empty() {
            Socks5Stream::connect(self.endpoint(), target).await
        } else {
            Socks5Stream::connect_with_password(
                self.endpoint(),
                target,
                &self.username,
                &self.password,
            )
            .await
        }
        .context("SOCKS5 authentication or CONNECT failed")?;
        Ok(stream.into_inner())
    }
}

fn parse_endpoint(address: &str) -> Result<ServerName<'static>> {
    if let Ok(address) = address.parse::<SocketAddr>() {
        ensure!(address.port() != 0, "Enter a port between 1 and 65535");
        return Ok(ServerName::IpAddress(address.ip().into()));
    }
    let (host, port) = address.rsplit_once(':').context("Enter HOST:PORT")?;
    ensure!(
        !host.contains(':'),
        "Enclose IPv6 addresses in brackets, for example [::1]:9443"
    );
    let port: u16 = port.parse().context("Invalid port")?;
    ensure!(port != 0, "Enter a port between 1 and 65535");
    Ok(ServerName::try_from(host.to_owned()).context("Invalid hostname or IP address")?)
}

fn data_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    let path = std::env::var_os("TENIMON_SHARE_IDENTITY_DIR")
        .map(PathBuf::from)
        .unwrap_or(tenimon::logging::config_path()?.with_file_name("direct-share"));
    #[cfg(not(windows))]
    let path = tenimon::logging::config_path()?.with_file_name("direct-share");
    fs::create_dir_all(&path)?;
    Ok(path)
}

/// A saved destination has its own proxy settings; passwords are session-only.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ConnectionProfile {
    pub id: String,
    pub name: String,
    pub address: String,
    #[serde(skip)]
    pub peer_summary: Option<String>,
    #[serde(default)]
    pub virtual_display: bool,
    #[serde(default)]
    pub image_codec: ImageCodec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop_resolution: Option<[u16; 3]>,
    #[serde(default)]
    pub proxy: ProxyOptions,
}

pub fn connection_profiles() -> Result<Vec<ConnectionProfile>> {
    load_profiles(&data_dir()?.join("recent.json"))
}

fn load_profiles(path: &Path) -> Result<Vec<ConnectionProfile>> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum SavedConnection {
        Profile(ConnectionProfile),
        Address(String),
    }
    match fs::read(path) {
        Ok(bytes) => {
            let entries: Vec<SavedConnection> =
                serde_json::from_slice(&bytes).context("Cannot decode Tenimon saved connections")?;
            Ok(entries
                .into_iter()
                .map(|entry| match entry {
                    SavedConnection::Profile(profile) => profile,
                    SavedConnection::Address(address) => ConnectionProfile {
                        id: format!("legacy:{address}"),
                        name: address.clone(),
                        peer_summary: None,
                        address,
                        virtual_display: false,
                        image_codec: ImageCodec::Auto,
                        desktop_resolution: None,
                        proxy: ProxyOptions::default(),
                    },
                })
                .collect())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error).context("Cannot read Tenimon saved connections"),
    }
}

pub fn save_connection(profile: &ConnectionProfile) -> Result<()> {
    if pairing::viewer::is_link(&profile.address) { anyhow::bail!("Connect with the invitation first; it cannot be saved as a destination"); }
    if pairing::viewer::is_paired(&profile.address) {
        pairing::viewer::rename(profile)?;
    } else {
        parse_endpoint(&profile.address)?;
    }
    profile.proxy.validate_settings(false)?;
    update_profiles(&data_dir()?, |profiles| {
        if let Some(saved) = profiles.iter_mut().find(|saved| saved.id == profile.id) {
            // The connection dialog may predate a toolbar selection. Keep the
            // latest on-disk choice when saving its name or proxy settings.
            let desktop_resolution = saved.desktop_resolution;
            *saved = profile.clone();
            saved.desktop_resolution = desktop_resolution;
        } else {
            profiles.insert(0, profile.clone());
        }
    })
}

pub fn forget_connection(id: &str) -> Result<()> {
    if pairing::viewer::is_paired(id) { pairing::viewer::forget(id)?; }
    update_profiles(&data_dir()?, |profiles| {
        profiles.retain(|saved| saved.id != id)
    })
}

fn remember_address(directory: &Path, address: &str, proxy: &ProxyOptions, virtual_display: bool, image_codec: ImageCodec) -> Result<()> {
    update_profiles(directory, |profiles| {
        // Explicitly saved profiles keep their names and independent proxy settings.
        if let Some(index) = profiles.iter().position(|saved| {
            saved.address == address
                && saved.virtual_display == virtual_display
                && saved.proxy.address == proxy.address.trim()
                && saved.proxy.username == proxy.username
        }) {
            let profile = profiles.remove(index);
            profiles.insert(0, profile);
        } else {
            profiles.insert(
                0,
                ConnectionProfile {
                    id: uuid::Uuid::new_v4().to_string(),
                    peer_summary: None,
                    name: address.to_owned(),
                    address: address.to_owned(),
                    virtual_display,
                    image_codec,
                    desktop_resolution: None,
                    proxy: ProxyOptions {
                        address: proxy.address.trim().to_owned(),
                        ..proxy.clone()
                    },
                },
            );
        }
    })
}

fn update_profiles(
    directory: &Path,
    update: impl FnOnce(&mut Vec<ConnectionProfile>),
) -> Result<()> {
    // Keep the lock on a separate file so it survives atomic history replacement.
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("recent.lock"))?;
    lock.lock()?;
    let path = directory.join("recent.json");
    let mut profiles = load_profiles(&path)?;
    update(&mut profiles);
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer_pretty(&mut file, &profiles)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

fn read_saved(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "Invalid direct sharing identity file"
    );
    Ok(Some(bytes))
}

fn save_once(path: &Path, bytes: &[u8]) -> Result<bool> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().context("Missing identity directory")?)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(path) {
        Ok(_) => Ok(true),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error.error.into()),
    }
}

#[derive(Debug)]
struct ServerIdentity {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for ServerIdentity {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Direct sharing encrypts transport without persisting or pinning host identity.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("Tenimon requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub struct Client {
    pub address: String,
    pub title: String,
    pub proxy: ProxyOptions,
    pub virtual_display: bool,
    pub image_codec: ImageCodec,
    input: mpsc::Sender<Zeroizing<Vec<u8>>>,
    size: watch::Sender<PtySize>,
    desktop_size: watch::Sender<Option<[u16; 3]>>,
    stop: Option<oneshot::Sender<StopReason>>,
    clipboard_status: std::sync::mpsc::Receiver<String>,
}

enum StopReason {
    Closed,
    InputQueueFull,
}

type Output = mpsc::Receiver<Vec<u8>>;

impl Client {
    pub fn start(address: String, proxy: ProxyOptions, size: PtySize, virtual_display: bool, image_codec: ImageCodec) -> Result<(Self, Output)> {
        let target = pairing::viewer::prepare(&address)?;
        if target.is_none() { parse_endpoint(&address).context("Enter a host and port, for example 192.168.1.20:9443")?; }
        else { ensure!(proxy.address.trim().is_empty(), "Tailcat connections do not use a SOCKS5 proxy"); }
        let title = target.as_ref().map(|t| t.label.clone()).unwrap_or_else(|| address.clone());
        let address = target.as_ref().map(|t| format!("paired:{}", t.local_id)).unwrap_or(address);
        proxy.validate()?;
        let worker_address = address.clone();
        let worker_proxy = proxy.clone();
        let (input, rx) = mpsc::channel(64);
        let (size, sizes) = watch::channel(size);
        let resolution = if virtual_display {
            match connection_profiles() {
                Ok(profiles) => profiles.into_iter().find(|saved| {
                    saved.address == address && saved.virtual_display
                        && saved.proxy.address == proxy.address.trim()
                        && saved.proxy.username == proxy.username
                }).and_then(|saved| saved.desktop_resolution)
                    .filter(|resolution| DESKTOP_RESOLUTIONS.contains(&Some(*resolution))),
                Err(error) => {
                    tracing::warn!(%error, "Cannot restore virtual screen resolution");
                    None
                }
            }
        } else { None };
        let (desktop_size, desktop_sizes) = watch::channel(resolution);
        let (output, reader) = mpsc::channel(16);
        let (stop, stopped) = oneshot::channel();
        let (clipboard_report, clipboard_status) = std::sync::mpsc::sync_channel(16);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new().name("tenimon-direct-share".into()).spawn(move || {
            let address = worker_address;
            runtime.block_on(async {
                let result = tokio::select! {
                    biased;
                    reason = stopped => match reason {
                        Ok(StopReason::InputQueueFull) => Err(anyhow::anyhow!(INPUT_QUEUE_FULL)),
                        _ => return,
                    },
                    result = connect(&address, &worker_proxy, rx, sizes, desktop_sizes, &output, virtual_display, image_codec, clipboard_report, target) => result,
                };
                let message = match result {
                    Ok(()) => "Tenimon sharing ended".to_owned(),
                    Err(error) => {
                        tracing::warn!(%address, error = %format!("{error:#}"), "Tenimon connection ended");
                        format!("Tenimon direct connection: {error:#}")
                    }
                };
                let message: String = message.chars().filter(|c| !c.is_control()).collect();
                let bytes = format!("\x18\x18\x1b_Ga=d,d=A,q=2;\x1b\\\x1b[?2026l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1016l\x1b[?1004l\x1b[?2004l\x1b[?9006l\x1b[?25h\x1b[?1049l\r\n{message}\r\nUse Pane > Reconnect to try again.\r\n").into_bytes();
                let _ = output.send(bytes).await;
            });
        })?;
        Ok((
            Self {
                address,
                title,
                proxy,
                virtual_display,
                image_codec,
                input,
                size,
                desktop_size,
                stop: Some(stop),
                clipboard_status,
            },
            reader,
        ))
    }

    pub fn clipboard_status(&self) -> Option<String> {
        self.clipboard_status.try_iter().last()
    }

    pub fn paste(&mut self) -> io::Result<()> { self.write_all(clipboard::PASTE) }
    pub fn copy(&mut self) -> io::Result<()> { self.write_all(clipboard::COPY) }

    pub fn desktop_resolution(&self) -> Option<[u16; 3]> {
        *self.desktop_size.borrow()
    }

    pub fn set_desktop_resolution(&self, resolution: Option<[u16; 3]>) -> Result<()> {
        if self.virtual_display {
            ensure!(DESKTOP_RESOLUTIONS.contains(&resolution), "Unsupported virtual screen resolution");
            let directory = data_dir()?;
            update_profiles(&directory, |profiles| {
                let mut found = false;
                for profile in profiles.iter_mut().filter(|saved| {
                    saved.address == self.address && saved.virtual_display
                        && saved.proxy.address == self.proxy.address.trim()
                        && saved.proxy.username == self.proxy.username
                }) {
                    profile.desktop_resolution = resolution;
                    found = true;
                }
                if !found {
                    profiles.insert(0, ConnectionProfile {
                        id: uuid::Uuid::new_v4().to_string(),
                        peer_summary: None,
                        name: self.address.clone(),
                        address: self.address.clone(),
                        virtual_display: true,
                        image_codec: self.image_codec,
                        desktop_resolution: resolution,
                        proxy: self.proxy.clone(),
                    });
                }
            }).context("Cannot save virtual screen resolution")?;
            self.desktop_size.send_replace(resolution);
        }
        Ok(())
    }

    pub fn resize(&self, size: PtySize) {
        self.size.send_replace(size);
    }

    pub fn close(&mut self) {
        self.stop(StopReason::Closed);
    }

    fn stop(&mut self, reason: StopReason) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(reason);
        }
    }
}

impl Write for Client {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = bytes.len().min(MAX_INPUT);
        if n == 0 {
            return Ok(0);
        }
        if self.stop.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Tenimon connection closed",
            ));
        }
        match self.input.try_send(Zeroizing::new(bytes[..n].to_vec())) {
            Ok(()) => Ok(n),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stop(StopReason::InputQueueFull);
                Err(io::Error::new(io::ErrorKind::WouldBlock, INPUT_QUEUE_FULL))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Tenimon connection closed",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}

async fn connect(
    address: &str,
    proxy: &ProxyOptions,
    mut input: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    mut sizes: watch::Receiver<PtySize>,
    mut desktop_sizes: watch::Receiver<Option<[u16; 3]>>,
    output: &mpsc::Sender<Vec<u8>>,
    virtual_display: bool,
    image_codec: ImageCodec,
    status: clipboard::Status,
    target: Option<pairing::viewer::Target>,
) -> Result<()> {
    let directory = data_dir()?;
    let provider = rustls::crypto::ring::default_provider();
    let verifier = ServerIdentity {
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    let paired = target.is_some();
    let (target, tunnel) = if let Some(target) = target {
        let (target, tunnel) = tokio::task::spawn_blocking(move || {
            // Each attempt constructs a fresh Tailcat client and registration.
            let mut result = pairing::viewer::tunnel(&target);
            if result.is_err() { result = pairing::viewer::tunnel(&target); }
            result.map(|tunnel| (target, tunnel))
        }).await??;
        config = pairing::viewer::config(&target)?;
        (Some(target), Some(tunnel))
    } else { (None, None) };
    let endpoint = tunnel.as_ref().map(|t| t.address.as_str()).unwrap_or(address);
    let clipboard_config = config.clone();
    // One deadline covers proxy DNS, TCP, SOCKS negotiation and TLS.
    let mut tls = timeout(IO_TIMEOUT, async {
        let socket = proxy.open(endpoint).await?;
        socket.set_nodelay(true)?;
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(parse_endpoint(endpoint)?, socket)
            .await
            .context("TLS handshake failed")
    })
    .await
    .context("Tenimon connection timed out")??;
    let connection = tls.get_ref().1;
    let certificate = connection.peer_certificates().and_then(|certs| certs.first()).map(|cert| cert.as_ref().to_vec()).context("Missing host certificate")?;
    ensure!(
        connection.alpn_protocol() == Some(if paired { pairing::viewer::screen_alpn() } else { ALPN }),
        "Tenimon protocol mismatch; update both the viewer and sharing process"
    );
    if target.is_none() {
    if let Err(error) = remember_address(&directory, address, proxy, virtual_display, image_codec) {
        tracing::warn!(%error, "Cannot save Tenimon connection history");
    }
    }

    let (remote_mac, clipboard) = {
        let size = *sizes.borrow();
        // Display mode belongs to the common handshake, not a separate protocol.
        let mut frame = vec![u8::from(virtual_display), RESIZE];
        for field in [size.cols, size.rows, size.pixel_width, size.pixel_height] {
            frame.extend_from_slice(&field.to_be_bytes());
        }
        if virtual_display {
            frame.extend_from_slice(&desktop_frame(size, *desktop_sizes.borrow()));
        }
        if let Some(target) = &target {
            timeout(Duration::from_secs(30), pairing::viewer::authenticate(&mut tls, target, &frame)).await??;
        } else {
            timeout(IO_TIMEOUT, tls.write_all(&frame)).await??;
        }
        let mut header = [0; 34];
        timeout(IO_TIMEOUT, tls.read_exact(&mut header)).await??;
        let clipboard = if header[1] == 1 {
            match clipboard::client(endpoint, proxy, clipboard_config, header[2..].try_into()?, certificate, status.clone(), paired).await {
                Ok(running) => Some(running),
                Err(error) => {
                    let _ = status.try_send(format!("Clipboard unavailable: {error:#}"));
                    None
                }
            }
        } else { None };
        (header[0] == 1, clipboard)
    };
    if paired {
        if let Err(error) = remember_address(&directory, address, proxy, virtual_display, image_codec) {
            tracing::warn!(%error, "Cannot save paired viewer image settings");
        }
    }
    tracing::info!(protocol = "yiterm-screen/4", virtual_display, clipboard = clipboard.is_some(), "Tenimon viewer connected");
    let (mut reader, mut writer) = tokio::io::split(tls);
    let receive = async {
        loop {
            let Some(frame) = read_screen_frame(&mut reader).await? else { return Ok(()); };
            if output.send(frame).await.is_err() { return Ok(()); }
        }
    };
    let send = async {
        let mut heartbeat = interval(HEARTBEAT);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut size = *sizes.borrow_and_update();
        let mut pending_paste: Option<std::time::Instant> = None;
        let mut clipboard_tick = interval(Duration::from_millis(50));
        loop {
            let mut frame = [RESIZE; 9];
            for (field, bytes) in [size.cols, size.rows, size.pixel_width, size.pixel_height]
                .into_iter()
                .zip(frame[1..].chunks_exact_mut(2))
            {
                bytes.copy_from_slice(&field.to_be_bytes());
            }
            let resolution = *desktop_sizes.borrow_and_update();
            timeout(IO_TIMEOUT, async {
                writer.write_all(&frame).await?;
                if virtual_display {
                    writer.write_all(&desktop_frame(size, resolution)).await?;
                }
                writer.flush().await
            })
            .await??;
            loop {
                tokio::select! {
                    changed = desktop_sizes.changed(), if virtual_display => {
                        changed?;
                        break;
                    }
                    changed = sizes.changed() => {
                        changed?;
                        size = *sizes.borrow_and_update();
                        break;
                    }
                    _ = clipboard_tick.tick(), if pending_paste.is_some() => {
                        let started = pending_paste.unwrap();
                        // A fresh session reports a cleared unsupported flag only after
                        // it takes its first snapshot, so a paste issued right after
                        // connecting must keep waiting instead of giving up at once.
                        let ready = clipboard.as_ref().is_some_and(|c| c.settled());
                        let failed = clipboard.as_ref().is_none_or(|c| !c.running())
                            || started.elapsed() >= clipboard::exchange::TRANSFER_TIMEOUT
                            || (clipboard.as_ref().is_some_and(|c| c.unsupported())
                                && started.elapsed() >= clipboard::exchange::SETTLE_GRACE);
                        if ready {
                            let bytes: &[u8] = if remote_mac { b"\x1b[?9005;118;8u" } else { b"\x16" };
                            timeout(IO_TIMEOUT, async {
                                writer.write_all(&[INPUT, 0, bytes.len() as u8]).await?;
                                writer.write_all(bytes).await?;
                                writer.flush().await
                            }).await??;
                            let _ = status.try_send("Pasted remote clipboard".into());
                            pending_paste = None;
                        } else if failed {
                            let _ = status.try_send("Paste cancelled: clipboard is unavailable, unsupported, or timed out".into());
                            pending_paste = None;
                        }
                    }
                    bytes = input.recv() => {
                        let Some(bytes) = bytes else { return Ok(()); };
                        let paste = bytes.as_slice() == clipboard::PASTE
                            || bytes.as_slice() == b"\x16";
                        if paste {
                            if let Some(clipboard) = &clipboard {
                                clipboard.request_paste();
                                pending_paste = Some(std::time::Instant::now());
                                let _ = status.try_send("Syncing clipboard before paste…".into());
                            } else {
                                let _ = status.try_send("Clipboard unavailable: enable control on the host and reconnect".into());
                                pending_paste = None;
                            }
                            continue;
                        }
                        // Only an explicit copy action maps to the host's copy shortcut.
                        // Raw Ctrl+C must reach remote terminals as an interrupt.
                        let remote_copy = bytes.as_slice() == clipboard::COPY;
                        let bytes: &[u8] = if remote_copy {
                            pending_paste = None;
                            if remote_mac { b"\x1b[?9005;99;8u" } else { b"\x03" }
                        } else { &bytes };
                        let [hi, lo] = (bytes.len() as u16).to_be_bytes();
                        timeout(IO_TIMEOUT, async {
                            writer.write_all(&[INPUT, hi, lo]).await?;
                            writer.write_all(&bytes).await?;
                            writer.flush().await
                        }).await??;
                    }
                    _ = heartbeat.tick() => timeout(IO_TIMEOUT, async {
                        writer.write_all(&[PING]).await?;
                        writer.flush().await
                    }).await??,
                }
            }
        }
    };
    tokio::select! { result = receive => result, result = send => result }
}

fn desktop_frame(size: PtySize, resolution: Option<[u16; 3]>) -> [u8; 7] {
    let width = if size.pixel_width > 0 { u32::from(size.pixel_width) } else { u32::from(size.cols) * 8 };
    let height = if size.pixel_height > 0 { u32::from(size.pixel_height) } else { u32::from(size.rows) * 16 };
    let factor = 1920.0 / width.max(height).max(1920) as f64;
    let width = ((width as f64 * factor) as u16).clamp(320, 1920);
    let height = ((height as f64 * factor) as u16).clamp(320, 1920);
    let mut frame = [DESKTOP_SIZE; 7];
    for (value, bytes) in resolution.unwrap_or([width, height, 200]).into_iter().zip(frame[1..].chunks_exact_mut(2)) {
        bytes.copy_from_slice(&value.to_be_bytes());
    }
    frame
}

async fn read_screen_frame(reader: &mut (impl AsyncReadExt + Unpin)) -> Result<Option<Vec<u8>>> {
    let mut header = [0; 9];
    // EOF is clean only at the boundary between complete frames.
    if reader.read(&mut header[..1]).await? == 0 { return Ok(None); }
    reader.read_exact(&mut header[1..]).await?;
    let raw = u32::from_be_bytes(header[1..5].try_into()?) as usize;
    let length = u32::from_be_bytes(header[5..9].try_into()?) as usize;
    ensure!((1..=65536).contains(&raw) && (1..=65536).contains(&length), "Invalid screen frame length");
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload).await?;
    match header[0] {
        0 => {
            ensure!(raw == length, "Invalid raw screen frame length");
            Ok(Some(payload))
        }
        1 => {
            let mut decoder = flate2::Decompress::new(true);
            let mut decoded = vec![0; raw + 1];
            let result = decoder.decompress(&payload, &mut decoded, flate2::FlushDecompress::Finish)?;
            ensure!(result == flate2::Status::StreamEnd && decoder.total_in() == length as u64 && decoder.total_out() == raw as u64,
                "Invalid compressed screen frame");
            decoded.truncate(raw);
            Ok(Some(decoded))
        }
        _ => anyhow::bail!("Unknown screen frame codec"),
    }
}

use super::*;
use futures_util::future::{FusedFuture, FutureExt};
use rustls::{
    ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use tokio::net::TcpListener;
use tenimon::screen_share::Options;

#[cfg(target_os = "macos")]
#[path = "host/macos.rs"]
mod platform;
#[cfg(any(target_os = "linux", windows))]
#[path = "host/desktop.rs"]
mod platform;

#[cfg(target_os = "macos")]
#[path = "host/virtual_desktop.rs"]
mod virtual_desktop;
#[cfg(target_os = "macos")]
use virtual_desktop::VirtualDesktop;

mod telemetry;
mod transport;

type ServerStream = tokio_rustls::server::TlsStream<TcpStream>;
type Stop<'a, F> = std::pin::Pin<&'a mut F>;

pub fn run(address: SocketAddr, options: &Options, use_tailcat: bool) -> Result<()> {
    #[cfg(windows)]
    {
        use tenimon::screen_share::windows::{prepare, privilege};
        if privilege::elevated()? && !privilege::effective_system() {
            let process = privilege::launch(std::env::args_os().skip(1).collect(), data_dir()?)?;
            // The replacement owns its console and Ctrl+C handler.
            process.detach();
            return Ok(());
        }
        prepare()?;
    }
    #[cfg(target_os = "linux")]
    tenimon::screen_share::linux::require_desktop(options)?;
    runtime()?.block_on(async {
        #[cfg(unix)]
        let stopped = {
            let mut interrupt =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            async move {
                tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
            }
        };
        #[cfg(windows)]
        let stopped = {
            let mut interrupt = tokio::signal::windows::ctrl_c()?;
            async move {
                let _ = interrupt.recv().await;
            }
        };
        let listener = bind(address)?;
        let address = listener.local_addr()?;
        let pairing = super::pairing::Pairing::start(address, use_tailcat);
        match pairing.error() {
            Some(error) => eprintln!("Tailcat sharing unavailable: {error}"),
            None if use_tailcat => {
                eprintln!("Starting Tailcat; run tenimon --share-link for the invitation link.");
                print_share_link(address.port());
            }
            None => {}
        }
        eprintln!("Tenimon sharing on {address}. Press Ctrl+C to stop.");
        let result = listen(listener, config()?, options, stopped).await;
        drop(pairing);
        result
    })
}

fn print_share_link(port: u16) {
    std::thread::spawn(move || {
        for _ in 0..60 {
            if let Ok(link) = super::pairing::current_link(Some(port)) {
                println!("Tenimon sharing link: {link}");
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    });
}

pub struct Host {
    pub address: SocketAddr,
    pub pairing: super::pairing::Pairing,
    pub pairing_visible: bool,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
    #[cfg(windows)]
    process: Option<tenimon::screen_share::windows::privilege::SharingProcess>,
}

impl Host {
    pub fn start(address: SocketAddr, options: Options, use_tailcat: bool) -> Result<Self> {
        #[cfg(windows)]
        {
            use tenimon::screen_share::windows::{privilege, require_user_desktop};
            if privilege::elevated()? && !privilege::effective_system() {
                // Resolve an ephemeral port before handing the listener to the child.
                let socket = std::net::TcpListener::bind(address)?;
                let address = socket.local_addr()?;
                drop(socket);
                let mut args: Vec<std::ffi::OsString> = vec![
                    "--share-screen".into(),
                    "--share-listen".into(),
                    address.to_string().into(),
                    "--share-width".into(),
                    options.share_width.to_string().into(),
                    "--share-fps".into(),
                    options.share_fps.to_string().into(),
                ];
                for (name, value) in [
                    ("--share-display", options.share_display),
                    ("--share-window", options.share_window),
                ] {
                    if let Some(value) = value {
                        args.extend([name.into(), value.to_string().into()]);
                    }
                }
                if let Some(quality) = &options.share_quality {
                    args.extend(["--share-quality".into(), quality.into()]);
                }
                for (name, enabled) in [
                    ("--share-read-only", options.share_read_only),
                    (
                        "--share-adaptive-resolution",
                        options.share_adaptive_resolution,
                    ),
                    ("--share-fixed-resolution", options.share_fixed_resolution),
                ] {
                    if enabled {
                        args.push(name.into());
                    }
                }
                let process = privilege::launch(args, data_dir()?)?;
                return Ok(Self {
                    address,
                    pairing: super::pairing::Pairing::start(address, use_tailcat),
                    pairing_visible: use_tailcat,
                    stop: None,
                    worker: None,
                    process: Some(process),
                });
            }
            require_user_desktop()?;
        }
        #[cfg(target_os = "linux")]
        tenimon::screen_share::linux::require_desktop(&options)?;
        let config = config()?;
        let runtime = runtime()?;
        let listener = {
            let _runtime = runtime.enter();
            bind(address)?
        };
        let address = listener.local_addr()?;
        let (stop, stopped) = oneshot::channel();
        let worker = std::thread::Builder::new()
            .name("tenimon-share-host".into())
            .spawn(move || {
                let result = runtime.block_on(listen(listener, config, &options, async {
                    let _ = stopped.await;
                }));
                if let Err(error) = result {
                    tracing::warn!(%error, "Tenimon sharing listener stopped");
                }
                super::super::wake_ui();
            })?;
        Ok(Self {
            address,
            pairing: super::pairing::Pairing::start(address, use_tailcat),
            pairing_visible: use_tailcat,
            stop: Some(stop),
            worker: Some(worker),
            #[cfg(windows)]
            process: None,
        })
    }

    pub fn is_finished(&self) -> bool {
        #[cfg(windows)]
        if let Some(process) = &self.process {
            return process.is_finished();
        }
        self.worker
            .as_ref()
            .is_some_and(|worker| worker.is_finished())
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.worker.take() {
            // The macOS listener can be waiting on CoreGraphics work on the
            // AppKit main queue. Keep that queue free while cleanup finishes.
            #[cfg(target_os = "macos")]
            let _ = std::thread::spawn(move || { let _ = worker.join(); });
            #[cfg(not(target_os = "macos"))]
            let _ = worker.join();
        }
    }
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn bind(address: SocketAddr) -> Result<TcpListener> {
    let listener = std::net::TcpListener::bind(address)
        .with_context(|| format!("Cannot listen on {address}"))?;
    listener.set_nonblocking(true)?;
    Ok(TcpListener::from_std(listener)?)
}

async fn listen(
    listener: TcpListener,
    config: ServerConfig,
    options: &Options,
    stop: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let stop = stop.fuse();
    tokio::pin!(stop);
    loop {
        let (socket, peer) = tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            result = listener.accept() => result?,
        };
        let result = serve(socket, &listener, &acceptor, options, stop.as_mut()).await;
        if stop.is_terminated() {
            return Ok(());
        }
        if let Err(error) = result {
            tracing::warn!(%peer, error = %format!("{error:#}"), "Tenimon sharing connection ended");
            eprintln!("Tenimon connection from {peer} ended: {error:#}");
        }
    }
}

fn config() -> Result<ServerConfig> {
    let path = data_dir()?.join("host-identity");
    let load = || -> Result<_> { Ok(read_saved(&path, 8192)?.map(Zeroizing::new)) };
    let saved = if let Some(saved) = load()? {
        saved
    } else {
        let identity = rcgen::generate_simple_self_signed(vec!["tenimon-direct.invalid".into()])?;
        let cert = identity.cert.der();
        let key = Zeroizing::new(identity.signing_key.serialize_der());
        let mut bytes = Zeroizing::new(Vec::with_capacity(2 + cert.len() + key.len()));
        bytes.extend_from_slice(&u16::try_from(cert.len())?.to_be_bytes());
        bytes.extend_from_slice(cert);
        bytes.extend_from_slice(&key);
        if save_once(&path, &bytes)? {
            bytes
        } else {
            load()?.context("Missing Tenimon host identity")?
        }
    };
    let header: [u8; 2] = saved
        .get(..2)
        .context("Invalid Tenimon host identity")?
        .try_into()?;
    let boundary = 2 + usize::from(u16::from_be_bytes(header));
    let cert = saved
        .get(2..boundary)
        .context("Invalid Tenimon host certificate")?;
    let key = saved.get(boundary..).context("Invalid Tenimon host key")?;
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )?;
    config.alpn_protocols = vec![ALPN.to_vec(), clipboard::ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    Ok(config)
}

async fn read_size(reader: &mut (impl AsyncReadExt + Unpin)) -> Result<PtySize> {
    let cols = reader.read_u16().await?;
    let rows = reader.read_u16().await?;
    let pixel_width = reader.read_u16().await?;
    let pixel_height = reader.read_u16().await?;
    ensure!(cols > 0 && rows > 0, "Invalid Tenimon terminal size");
    Ok(PtySize {
        cols,
        rows,
        pixel_width,
        pixel_height,
    })
}

async fn serve(
    socket: TcpStream,
    listener: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    options: &Options,
    mut stop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Result<()> {
    socket.set_nodelay(true)?;
    // Keep TCP's queued old screen data bounded on a slow uplink. Backpressure
    // must reach the existing latest-frame capture slot before seconds pile up.
    if let Err(error) = socket2::SockRef::from(&socket).set_send_buffer_size(256 * 1024) {
        tracing::debug!(%error, "Cannot bound sharing TCP send buffer");
    }
    let setup = async {
        let mut stream = acceptor.accept(socket).await?;
        let protocol = stream.get_ref().1.alpn_protocol();
        ensure!(protocol == Some(ALPN), "Tenimon protocol mismatch; update both endpoints");
        let mode = stream.read_u8().await?;
        ensure!(mode <= 1, "Invalid Tenimon display mode");
        let desktop = mode == 1;
        ensure!(!desktop || cfg!(target_os = "macos"), "Virtual desktop requires macOS");
        ensure!(!desktop || (options.share_window.is_none() && options.share_display.is_none()),
                "Tenimon virtual desktop requires sharing without --share-window or --share-display");
        ensure!(
            stream.read_u8().await? == RESIZE,
            "Missing initial Tenimon terminal size"
        );
        let size = read_size(&mut stream).await?;
        let desktop_size = if desktop {
            ensure!(stream.read_u8().await? == DESKTOP_SIZE, "Missing initial iPad desktop size");
            Some(read_desktop_size(&mut stream).await?)
        } else { None };
        Ok::<_, anyhow::Error>((stream, size, desktop_size))
    };
    let (mut stream, size, desktop_size) = tokio::select! {
        _ = stop.as_mut() => return Ok(()),
        result = timeout(IO_TIMEOUT, setup) => result??,
    };
    let enabled = !options.share_read_only && cfg!(any(target_os = "macos", windows));
    tracing::info!(protocol = "yiterm-screen/4", virtual_display = desktop_size.is_some(), clipboard = enabled, "Tenimon sharing connected");
    let mut token = [0; 32];
    {
        token[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        token[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let mut header = vec![u8::from(cfg!(target_os = "macos")), u8::from(enabled)];
        header.extend_from_slice(&token);
        timeout(IO_TIMEOUT, async {
            stream.write_all(&header).await?;
            stream.flush().await
        }).await??;
    }
    let (clipboard_ready, clipboard_attached) = oneshot::channel();
    let attachment = async {
        if enabled { clipboard::accept(listener, acceptor, token, clipboard_ready).await }
        else { std::future::pending::<Result<()>>().await }
    };
    #[cfg(target_os = "macos")]
    let compressed = transport::negotiated(&stream);
    // Own the display per viewer so every exit (including cancellation by the
    // clipboard attachment) closes the helper and releases the virtual screen.
    #[cfg(target_os = "macos")]
    let mut desktop: Option<VirtualDesktop> = None;
    #[cfg(target_os = "macos")]
    let session = async {
        // loginwindow must see display sleep blocked when authentication ends,
        // not only after the capture child has started. Keep this across child
        // handoffs, virtual-display setup and every later unlock in this viewer.
        let _activity = if options.share_read_only {
            None
        } else {
            Some(tenimon::screen_share::unlock::ControlActivity::begin()?)
        };
        // The virtual display helper waits synchronously for WindowServer.
        // Accept the advertised clipboard socket first, while this runtime can
        // service it; otherwise a failed display setup leaves that socket in
        // the main accept queue, where it looks like a screen protocol mismatch.
        if enabled {
            tokio::select! {
                _ = stop.as_mut() => return Ok(()),
                result = timeout(IO_TIMEOUT, clipboard_attached) => {
                    if !matches!(result, Ok(Ok(()))) {
                        tracing::warn!("Clipboard did not attach before display preparation");
                    }
                }
            }
        }
        let prepared = async {
            if let Some(mut requested) = desktop_size {
                platform::unlock(&mut stream, size, options, &mut requested, stop.as_mut()).await?;
                desktop = Some(VirtualDesktop::create(requested)?);
            }
            Ok::<_, anyhow::Error>(())
        }.await;
        if let Err(error) = prepared {
            let message = format!("\r\nTenimon virtual desktop: {error:#}\r\n");
            let _ = timeout(IO_TIMEOUT, transport::write(&mut stream, compressed, message.as_bytes())).await;
            let _ = timeout(IO_TIMEOUT, stream.shutdown()).await;
            return Err(error);
        }
        platform::session(stream, size, options, stop, desktop.as_mut()).await
    };
    #[cfg(target_os = "macos")]
    let result = tokio::select! { result = session => result, result = attachment => result };
    #[cfg(not(target_os = "macos"))]
    let result = {
        let _ = (desktop_size, clipboard_attached);
        tokio::select! { result = platform::session(stream, size, options, stop) => result, result = attachment => result }
    };
    #[cfg(target_os = "macos")]
    drop(desktop);
    eprintln!("Tenimon viewer disconnected.");
    result
}

async fn read_desktop_size(reader: &mut (impl AsyncReadExt + Unpin)) -> Result<[u16; 3]> {
    let request = [reader.read_u16().await?, reader.read_u16().await?, reader.read_u16().await?];
    ensure!((320..=1920).contains(&request[0]) && (320..=1920).contains(&request[1])
        && (100..=400).contains(&request[2]), "Invalid iPad virtual desktop size");
    Ok(request)
}

#[cfg(any(target_os = "linux", windows))]
async fn receive(
    reader: &mut (impl AsyncReadExt + Unpin),
    input: impl AsyncFnMut(&[u8]) -> Result<()>,
    resize: impl FnMut(PtySize) -> Result<()>,
    probe: impl FnMut(u64),
) -> Result<()> {
    receive_with_desktop(reader, input, resize, |_| anyhow::bail!("This session has no virtual display"), probe).await
}

async fn receive_with_desktop(
    reader: &mut (impl AsyncReadExt + Unpin),
    mut input: impl AsyncFnMut(&[u8]) -> Result<()>,
    mut resize: impl FnMut(PtySize) -> Result<()>,
    mut desktop: impl FnMut([u16; 3]) -> Result<()>,
    mut probe: impl FnMut(u64),
) -> Result<()> {
    use zeroize::Zeroize;

    let mut buffer = Zeroizing::new(vec![0; MAX_INPUT]);
    loop {
        match timeout(HEARTBEAT * 3, reader.read_u8()).await? {
            Ok(INPUT) => {
                timeout(IO_TIMEOUT, async {
                    let n = usize::from(reader.read_u16().await?);
                    ensure!((1..=MAX_INPUT).contains(&n), "Invalid Tenimon input length");
                    reader.read_exact(&mut buffer[..n]).await?;
                    input(&buffer[..n]).await?;
                    buffer[..n].zeroize();
                    Ok::<_, anyhow::Error>(())
                })
                .await??;
            }
            Ok(RESIZE) => resize(timeout(IO_TIMEOUT, read_size(reader)).await??)?,
            Ok(PING) => {}
            Ok(5) => probe(timeout(IO_TIMEOUT, reader.read_u64()).await??),
            Ok(DESKTOP_SIZE) => desktop(timeout(IO_TIMEOUT, read_desktop_size(reader)).await??)?,
            Ok(_) => anyhow::bail!("Unknown Tenimon input frame"),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}

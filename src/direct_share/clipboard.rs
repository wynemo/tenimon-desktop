//! Clipboard transport scoped to one live Tenimon control connection.
//! The exchange, native adapter and bounded file bundle are adapted from myremoteapp.
pub(super) mod exchange;
mod files;
mod native;
mod protocol;
#[cfg(windows)]
mod windows;

use super::*;
use exchange::{Backend, Permissions, Progress};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::TcpListener;

pub(super) const ALPN: &[u8] = b"yiterm-clipboard/1";
pub(super) const PASTE: &[u8] = b"\x1b[?9010v";
pub(super) const COPY: &[u8] = b"\x1b[?9010c";
pub(super) type Status = std::sync::mpsc::SyncSender<String>;

struct ActiveBackend {
    active: Arc<AtomicBool>,
    native: native::Native,
}
impl Backend for ActiveBackend {
    fn available(&self) -> bool {
        self.active.load(Ordering::Acquire) && self.native.available()
    }
    fn version(&self) -> u64 {
        self.native.version()
    }
    fn notice(&self, message: &str) {
        self.native.notice(message);
    }
    fn read(&self) -> Result<Option<exchange::Content>> {
        if self.available() {
            self.native.read()
        } else {
            Ok(None)
        }
    }
    fn write(&self, expected: u64, content: &exchange::Content) -> Result<Option<u64>> {
        self.native
            .write_guarded(expected, content, &|| self.available())
    }
}

pub(super) struct Running {
    task: tokio::task::JoinHandle<()>,
    active: Arc<AtomicBool>,
    pub progress: Arc<Progress>,
    pub backend: Arc<dyn Backend>,
}
impl Running {
    fn start<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
        stream: S,
        server: bool,
        status: Status,
    ) -> Self {
        let active = Arc::new(AtomicBool::new(true));
        let backend: Arc<dyn Backend> = Arc::new(ActiveBackend {
            active: active.clone(),
            native: native::Native::new(status.clone(), active.clone()),
        });
        let progress = Arc::new(Progress::default());
        let native = backend.clone();
        let state = progress.clone();
        let task = tokio::spawn(async move {
            let _ = status.try_send("Clipboard connected: text, images, files and folders".into());
            if let Err(error) = exchange::exchange_with_progress(
                stream,
                native,
                Permissions {
                    send: true,
                    receive: true,
                },
                server,
                Some(state),
            )
            .await
            {
                tracing::warn!(error = %format!("{error:#}"), "Clipboard sharing stopped");
                let _ = status.try_send(format!("Clipboard sharing stopped: {error:#}"));
            }
        });
        Self {
            task,
            active,
            progress,
            backend,
        }
    }

    pub fn request_paste(&self) {
        // Always ask the exchange for a fresh snapshot. A session that has not
        // taken one yet is not synced, so gating on synced would leave the wait
        // without a pending request until the next timer tick.
        self.progress.unsupported.store(false, Ordering::Release);
        self.progress
            .settled_version
            .store(u64::MAX, Ordering::Release);
        self.progress.requested.store(true, Ordering::Release);
    }
    pub fn settled(&self) -> bool {
        self.progress.healthy.load(Ordering::Acquire)
            && self.progress.synced.load(Ordering::Acquire)
            && !self.progress.requested.load(Ordering::Acquire)
            && self.backend.available()
            && self.progress.settled_version.load(Ordering::Acquire) == self.backend.version()
    }
    pub fn healthy(&self) -> bool {
        self.progress.healthy.load(Ordering::Acquire)
    }
    /// True while the exchange task is still alive, even before it settles.
    pub fn running(&self) -> bool {
        !self.task.is_finished()
    }
    pub fn unsupported(&self) -> bool {
        self.progress.unsupported.load(Ordering::Acquire)
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        self.task.abort();
    }
}

pub(super) async fn client(
    address: &str,
    proxy: &ProxyOptions,
    config: ClientConfig,
    token: [u8; 32],
    certificate: Vec<u8>,
    status: Status,
    paired: bool,
) -> Result<Running> {
    let mut config = config;
    let alpn = if paired { super::pairing::viewer::clipboard_alpn() } else { ALPN };
    config.alpn_protocols = vec![alpn.to_vec()];
    let stream = timeout(IO_TIMEOUT, async {
        let socket = proxy.open(address).await?;
        socket.set_nodelay(true)?;
        let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(parse_endpoint(address)?, socket)
            .await?;
        ensure!(
            stream.get_ref().1.alpn_protocol() == Some(alpn),
            "Incompatible clipboard protocol"
        );
        ensure!(
            stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .is_some_and(|cert| cert.as_ref() == certificate),
            "Clipboard identity differs from the screen connection"
        );
        stream.write_all(&token).await?;
        stream.flush().await?;
        ensure!(
            stream.read_u8().await? == 1,
            "Clipboard connection rejected"
        );
        Ok::<_, anyhow::Error>(stream)
    })
    .await??;
    let running = Running::start(stream, false, status);
    timeout(IO_TIMEOUT, async {
        while !running.healthy() && !running.task.is_finished() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    ensure!(running.healthy(), "Clipboard exchange failed to start");
    Ok(running)
}

/// Poll this alongside the capture session. The token is only disclosed through
/// that session's TLS stream, can be attached once, and expires with the session.
pub(super) async fn accept(
    listener: &TcpListener,
    acceptor: &tokio_rustls::TlsAcceptor,
    token: [u8; 32],
    ready: oneshot::Sender<()>,
) -> Result<()> {
    let mut ready = Some(ready);
    let mut running = None;
    loop {
        let (socket, _) = listener.accept().await?;
        if running.is_some() {
            drop(socket);
            continue;
        }
        let result = timeout(IO_TIMEOUT, async {
            socket.set_nodelay(true)?;
            let mut stream = acceptor.accept(socket).await?;
            ensure!(
                stream.get_ref().1.alpn_protocol() == Some(ALPN),
                "A viewer is already connected"
            );
            let mut actual = [0; 32];
            stream.read_exact(&mut actual).await?;
            ensure!(actual == token, "Invalid clipboard capability");
            stream.write_all(&[1]).await?;
            stream.flush().await?;
            Ok::<_, anyhow::Error>(stream)
        })
        .await;
        match result {
            Ok(Ok(stream)) => {
                let (status, _) = std::sync::mpsc::sync_channel(16);
                running = Some(Running::start(stream, true, status));
                if let Some(ready) = ready.take() { let _ = ready.send(()); }
            }
            Ok(Err(error)) => tracing::debug!(%error, "Clipboard attachment rejected"),
            Err(_) => tracing::debug!("Clipboard attachment timed out"),
        }
    }
}

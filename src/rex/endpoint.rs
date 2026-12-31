//! Explicit Rex network endpoints. Never guess or downgrade a transport.
use anyhow::{Context, Result, bail, ensure};
#[cfg(unix)]
use std::{collections::HashSet, path::PathBuf};
use std::{fmt, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Error, client::IntoClientRequest},
};
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    #[cfg(unix)]
    Unix(PathBuf),
    Remote(Url),
}
impl Endpoint {
    pub fn remote(value: &str) -> Result<Self> {
        let url = Url::parse(value.trim()).map_err(|_| {
            anyhow::anyhow!("Enter an explicit http://host:port or https://host address")
        })?;
        ensure!(
            matches!(url.scheme(), "http" | "https") && url.host().is_some(),
            "Rex remote address must use http:// or https://"
        );
        ensure!(
            url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none(),
            "Use a Rex server origin only (no credentials, account selector, path, query or pairing code)"
        );
        Ok(Self::Remote(url))
    }
    pub fn remote_arg(value: &str) -> Result<String, String> {
        Self::remote(value)
            .map(|endpoint| endpoint.to_string())
            .map_err(|e| e.to_string())
    }
    pub fn socket_arg(value: &str) -> Result<String, String> {
        Self::local(value)
            .map(|endpoint| endpoint.to_string())
            .map_err(|e| e.to_string())
    }
    pub fn parse(value: &str) -> Result<Self> {
        if value.starts_with("http://") || value.starts_with("https://") {
            return Self::remote(value);
        }
        Self::local(value)
    }
    fn local(value: &str) -> Result<Self> {
        #[cfg(unix)]
        {
            let path = if let Some(tail) = value.strip_prefix("unix://") {
                ensure!(
                    tail.starts_with('/') && !tail.contains('?') && !tail.contains('#'),
                    "invalid Unix endpoint"
                );
                for part in tail.split('%').skip(1) {
                    ensure!(
                        part.len() >= 2 && part.as_bytes()[..2].iter().all(u8::is_ascii_hexdigit),
                        "invalid percent escape in socket"
                    );
                }
                Url::parse(&format!("file://{tail}"))?
                    .to_file_path()
                    .map_err(|_| anyhow::anyhow!("invalid Unix endpoint"))?
            } else {
                PathBuf::from(value)
            };
            ensure!(
                path.is_absolute(),
                "Use an absolute Unix socket path or an explicit http(s):// Rex server address"
            );
            Ok(Self::Unix(path))
        }
        #[cfg(not(unix))]
        {
            let _ = value;
            bail!(
                "Unix sockets are not supported on Windows; enter an explicit http(s):// Rex address"
            );
        }
    }
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Remote(_))
    }
    pub fn transport(&self) -> &'static str {
        match self {
            #[cfg(unix)]
            Self::Unix(_) => "Unix socket",
            Self::Remote(url) if url.scheme() == "https" => "WebSocket + TLS",
            Self::Remote(_) => "WebSocket (unencrypted TCP)",
        }
    }
}
impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(unix)]
            Self::Unix(path) => write!(f, "{}", path.display()),
            Self::Remote(url) => write!(f, "{}", url.as_str().trim_end_matches('/')),
        }
    }
}
#[cfg(unix)]
pub fn local_candidates() -> Vec<Endpoint> {
    let mut paths = Vec::new();
    for (var, suffix) in [
        ("REX_RUNTIME_DIR", "server.sock"),
        ("XDG_RUNTIME_DIR", "rex/server.sock"),
    ] {
        if let Some(dir) = std::env::var_os(var).filter(|x| !x.is_empty()) {
            paths.push(PathBuf::from(dir).join(suffix));
        }
    }
    #[cfg(target_os = "linux")]
    paths.push(PathBuf::from(format!(
        "/run/user/{}/rex/server.sock",
        unsafe { libc::geteuid() }
    )));
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        #[cfg(target_os = "macos")]
        paths.push(home.join("Library/Application Support/rex/server.sock"));
        paths.push(
            std::env::var_os("XDG_STATE_HOME")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local/state"))
                .join("rex/run/server.sock"),
        );
    }
    paths.push(PathBuf::from("/run/rex/server.sock"));
    let mut seen = HashSet::new();
    paths
        .into_iter()
        .filter(|path| seen.insert(path.canonicalize().unwrap_or_else(|_| path.clone())))
        .map(Endpoint::Unix)
        .collect()
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Socket = WebSocketStream<Box<dyn Io>>;

async fn stream(endpoint: &Endpoint, route: &str) -> Result<(Box<dyn Io>, String)> {
    match endpoint {
        #[cfg(unix)]
        Endpoint::Unix(path) => {
            let stream = tokio::net::UnixStream::connect(path)
                .await
                .with_context(|| format!("Rex socket {}", path.display()))?;
            Ok((Box::new(stream), format!("ws://localhost{route}")))
        }
        Endpoint::Remote(url) => {
            let host = url
                .host_str()
                .context("Rex address has no host")?
                .trim_matches(['[', ']']);
            let port = url
                .port_or_known_default()
                .context("Rex address has no port")?;
            let stream = TcpStream::connect((host, port))
                .await
                .context("Connecting to Rex TCP endpoint")?;
            stream.set_nodelay(true)?;
            let tls = url.scheme() == "https";
            let stream: Box<dyn Io> = if tls {
                let roots = rustls::RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                );
                let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
                let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
                    .context("Invalid Rex TLS server name")?;
                let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                    .connect(server_name, stream)
                    .await;
                match tls {
                    Ok(stream) => Box::new(stream),
                    Err(error) if error.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>())
                        .is_some_and(|e| matches!(e, rustls::Error::InvalidCertificate(_))) => {
                        return Err(super::Permanent(format!("Rex HTTPS certificate validation failed: {error}")).into());
                    }
                    Err(error) => return Err(error).context("Rex HTTPS handshake failed"),
                }
            } else {
                Box::new(stream)
            };
            let mut ws_url = url.clone();
            ws_url
                .set_scheme(if tls { "wss" } else { "ws" })
                .map_err(|_| anyhow::anyhow!("Invalid Rex transport scheme"))?;
            ws_url.set_path(route);
            Ok((stream, ws_url.to_string()))
        }
    }
}

pub async fn socket(endpoint: &Endpoint, route: &str, protocol: &str) -> Result<Socket> {
    tokio::time::timeout(super::TIMEOUT, async {
        let (stream, url) = stream(endpoint, route).await?;
        let mut request = url.into_client_request()?;
        request.headers_mut().insert("Sec-WebSocket-Protocol", protocol.parse()?);
        let (socket, response) = match tokio_tungstenite::client_async(request, stream).await {
            Err(Error::Http(response)) => {
                let status = response.status();
                if status.as_u16() == 401 || status.as_u16() == 403 {
                    return Err(super::Permanent(format!("Rex server denied access ({status}); check the server's Tailscale identity and access policy")).into());
                }
                if status.is_client_error() && status.as_u16() != 408 && status.as_u16() != 429 {
                    return Err(super::Permanent(format!("Rex WebSocket upgrade refused ({status})")).into());
                }
                bail!("Rex WebSocket upgrade refused ({status})");
            }
            other => other?,
        };
        if response.headers().get("Sec-WebSocket-Protocol").and_then(|v| v.to_str().ok()) != Some(protocol) {
            return Err(super::Permanent(format!("Rex rejected WebSocket subprotocol {protocol}")).into());
        }
        Ok(socket)
    }).await.context("Rex connection timed out")?
}

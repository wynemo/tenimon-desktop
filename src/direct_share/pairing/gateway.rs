//! Dedicated authenticated TLS entry. The legacy IP listener remains unchanged.
use super::*;
use tokio::net::TcpListener;

async fn upstream(
    address: SocketAddr,
    clipboard: bool,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let provider = rustls::crypto::ring::default_provider();
    let verifier = ServerIdentity {
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![if clipboard {
        super::super::clipboard::ALPN.to_vec()
    } else {
        ALPN.to_vec()
    }];
    let socket = TcpStream::connect(address).await?;
    socket.set_nodelay(true)?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("tenimon-direct.invalid")?, socket)
        .await?;
    ensure!(
        stream.get_ref().1.alpn_protocol()
            == Some(if clipboard {
                super::super::clipboard::ALPN
            } else {
                ALPN
            }),
        "Incompatible local sharing service"
    );
    Ok(stream)
}

pub async fn run(
    listener: std::net::TcpListener,
    config: rustls::ServerConfig,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let listener = TcpListener::from_std(listener)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let limit = Arc::new(tokio::sync::Semaphore::new(16));
    let mut tasks = tokio::task::JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            _ = tick.tick() => {
                Shared::expire(&mut shared.state.lock().unwrap());
                super::super::super::wake_ui();
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            socket = listener.accept() => {
                let (socket, _) = socket?;
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue; };
                let shared = shared.clone();
                let acceptor = acceptor.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    // Authentication errors must not echo remote frames or secrets.
                    if let Err(error) = handle(socket, acceptor, shared).await {
                        // All protocol parse errors are fixed messages, with no
                        // request payload, invitation, credential or TLS exporter.
                        tracing::warn!(error = %format!("{error:#}"), "Authenticated sharing connection ended or rejected");
                    }
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
async fn handle(
    socket: TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    shared: Arc<Shared>,
) -> Result<()> {
    socket.set_nodelay(true)?;
    tracing::info!("Authenticated sharing transport connected; negotiating TLS");
    let mut stream = timeout(IO_TIMEOUT, acceptor.accept(socket))
        .await
        .context("Pairing TLS handshake timed out")?
        .context("Pairing TLS handshake failed")?;
    tracing::info!("Authenticated sharing TLS handshake completed");
    match stream.get_ref().1.alpn_protocol() {
        Some(protocol::SCREEN) => screen(stream, shared).await,
        Some(protocol::CLIPBOARD) => {
            let token = timeout(IO_TIMEOUT, async {
                let mut token = [0; 32];
                stream.read_exact(&mut token).await?;
                Ok::<_, anyhow::Error>(token)
            })
            .await??;
            let mut cancelled = {
                let mut state = shared.state.lock().unwrap();
                let session = state
                    .sessions
                    .iter_mut()
                    .find(|s| {
                        !*s.cancel.borrow()
                            && !s.clipboard
                            && s.token.as_ref().is_some_and(|t| t == &token)
                    })
                    .context("Clipboard session unavailable")?;
                session.clipboard = true;
                session.cancel.subscribe()
            };
            let exchange = async {
                let mut local = upstream(shared.upstream, true).await?;
                local.write_all(&token).await?;
                local.flush().await?;
                ensure!(local.read_u8().await? == 1, "Local clipboard refused");
                stream.write_u8(1).await?;
                stream.flush().await?;
                tokio::io::copy_bidirectional(&mut stream, &mut local).await?;
                Ok::<_, anyhow::Error>(())
            };
            if *cancelled.borrow() {
                return Ok(());
            }
            tokio::select! { result = exchange => result, _ = cancelled.changed() => Ok(()) }
        }
        _ => anyhow::bail!("Authenticated sharing requires the current protocol"),
    }
}
async fn screen(
    mut stream: tokio_rustls::server::TlsStream<TcpStream>,
    shared: Arc<Shared>,
) -> Result<()> {
    let request = timeout(IO_TIMEOUT, protocol::verify(&mut stream, &shared))
        .await
        .context("Pairing device authentication timed out")?
        .context("Pairing device authentication rejected")?;
    tracing::info!("Authenticated sharing device proof verified");
    let _screen = shared
        .screen
        .try_lock()
        .map_err(|_| anyhow::anyhow!("A viewer is already connected"))?;
    let (local, mut authorization, mut header) = timeout(IO_TIMEOUT, async {
        // Verify the complete legacy setup before consuming an invitation. A busy
        // IP listener or unsupported display mode must leave the invite usable.
        let mode = stream.read_u8().await?;
        ensure!(mode <= 1, "Invalid display mode");
        ensure!(
            stream.read_u8().await? == RESIZE,
            "Missing viewer dimensions"
        );
        let mut size = [0; 8];
        stream.read_exact(&mut size).await?;
        ensure!(
            u16::from_be_bytes(size[..2].try_into()?) > 0
                && u16::from_be_bytes(size[2..4].try_into()?) > 0,
            "Invalid viewer dimensions"
        );
        let mut initial = vec![mode, RESIZE];
        initial.extend_from_slice(&size);
        if mode == 1 {
            ensure!(
                stream.read_u8().await? == DESKTOP_SIZE,
                "Missing virtual display size"
            );
            let mut size = [0; 6];
            stream.read_exact(&mut size).await?;
            initial.push(DESKTOP_SIZE);
            initial.extend_from_slice(&size);
        }
        let mut local = upstream(shared.upstream, false).await?;
        local.write_all(&initial).await?;
        local.flush().await?;
        let mut header = [0; 34];
        local.read_exact(&mut header).await?;
        let authorization = protocol::commit(shared.clone(), request)?;
        Ok::<_, anyhow::Error>((local, authorization, header))
    })
    .await
    .context("Pairing local screen setup timed out")?
    .context("Pairing local screen setup failed")?;
    tracing::info!("Authenticated sharing local screen setup completed");
    let mut cancelled = authorization.cancelled.clone();
    let session = async {
        protocol::write(&mut stream, &authorization.reply).await?;
        ensure!(
            stream.read_u8().await? == 1,
            "Client did not save device authorization"
        );
        // The receipt is deliberately valid only on this TLS pairing connection.
        if !authorization.control {
            header[1] = 0;
            header[2..].fill(0);
        }
        if header[1] == 1 {
            let mut state = authorization.shared.state.lock().unwrap();
            let active = state
                .sessions
                .iter_mut()
                .find(|s| s.id == authorization.session_id && !*s.cancel.borrow())
                .context("Device disconnected")?;
            active.token = Some(header[2..].try_into()?);
        }
        stream.write_all(&header).await?;
        stream.flush().await?;
        Ok::<_, anyhow::Error>(())
    };
    if *cancelled.borrow() {
        return Ok(());
    }
    tokio::select! { result = timeout(IO_TIMEOUT, session) => result??, _ = cancelled.changed() => return Ok(()) }
    tracing::info!("Authenticated sharing device authorization saved by viewer");
    // Do not retain the just-delivered credential in the live session object.
    if let Some(credential) = authorization.reply.credential.as_mut() {
        use zeroize::Zeroize;
        credential.zeroize();
    }
    let (mut remote_read, mut remote_write) = tokio::io::split(stream);
    let (mut local_read, mut local_write) = tokio::io::split(local);
    let output = tokio::io::copy(&mut local_read, &mut remote_write);
    let input = async {
        let mut viewing = ViewingInput::default();
        loop {
            let frame = timeout(HEARTBEAT * 3, remote_read.read_u8()).await??;
            let n = match frame {
                INPUT => {
                    let n = timeout(IO_TIMEOUT, remote_read.read_u16()).await?? as usize;
                    ensure!((1..=MAX_INPUT).contains(&n), "Invalid input size");
                    n
                }
                RESIZE | 5 => 8,
                DESKTOP_SIZE => 6,
                PING => 0,
                _ => anyhow::bail!("Unknown input frame"),
            };
            let mut bytes = Zeroizing::new(vec![0; n]);
            timeout(IO_TIMEOUT, remote_read.read_exact(&mut bytes)).await??;
            if frame == INPUT && !authorization.control {
                let safe = viewing.filter(&bytes);
                if !safe.is_empty() {
                    timeout(IO_TIMEOUT, async {
                        local_write.write_u8(INPUT).await?;
                        local_write.write_u16(safe.len() as u16).await?;
                        local_write.write_all(&safe).await?;
                        local_write.flush().await
                    })
                    .await??;
                }
                continue;
            }
            if frame == DESKTOP_SIZE && !authorization.control {
                continue;
            }
            timeout(IO_TIMEOUT, async {
                local_write.write_u8(frame).await?;
                if frame == INPUT {
                    local_write.write_u16(n as u16).await?;
                }
                local_write.write_all(&bytes).await?;
                local_write.flush().await
            })
            .await??;
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! { _ = cancelled.changed() => Ok(()), result = output => result.map(|_| ()).map_err(Into::into), result = input => result }
}

// Viewing still needs capability replies and frame acknowledgments. Reconstruct
// only complete, strictly recognized CSI replies; never relay surrounding input.
#[derive(Default)]
struct ViewingInput {
    pending: Vec<u8>,
}
impl ViewingInput {
    fn filter(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        for &byte in bytes {
            if byte == 27 {
                self.pending.clear();
                self.pending.push(byte);
                continue;
            }
            if self.pending.is_empty() {
                continue;
            }
            if self.pending.len() == 1 {
                if byte == b'[' {
                    self.pending.push(byte);
                } else {
                    self.pending.clear();
                }
                continue;
            }
            self.pending.push(byte);
            if self.pending.len() > 128 {
                self.pending.clear();
                continue;
            }
            if (0x40..=0x7e).contains(&byte) {
                if Self::safe(&self.pending) {
                    output.extend_from_slice(&self.pending);
                }
                self.pending.clear();
            }
        }
        output
    }
    fn safe(bytes: &[u8]) -> bool {
        let Ok(sequence) = std::str::from_utf8(bytes) else {
            return false;
        };
        for capability in ["9002", "9007", "9010", "9011", "9012"] {
            if [0, 1, 2]
                .iter()
                .any(|state| sequence == format!("\x1b[?{capability};{state}$y"))
            {
                return true;
            }
        }
        if let Some(codec) = sequence.strip_prefix("\x1b[?9013;").and_then(|s| s.strip_suffix('t')) {
            return matches!(codec, "0" | "1" | "2");
        }
        if let Some(number) = sequence
            .strip_prefix("\x1b[?9009;")
            .and_then(|s| s.strip_suffix('t'))
        {
            return !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit())
                && number.parse::<u64>().is_ok();
        }
        if let Some(parameters) = sequence
            .strip_prefix("\x1b[?9008;")
            .and_then(|s| s.strip_suffix('t'))
        {
            let fields: Option<Vec<u32>> = parameters
                .split(';')
                .map(|s| {
                    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                        None
                    } else {
                        s.parse().ok()
                    }
                })
                .collect();
            return fields.as_deref().is_some_and(|f| {
                f.len() == 4
                    && (f[0] == 0 || (320..=1920).contains(&f[0]))
                    && (f[1] == 0 || (3..=30).contains(&f[1]))
                    && f[2] <= 3
                    && f[3] <= 1
            });
        }
        if let Some(parameters) = sequence
            .strip_prefix("\x1b[")
            .and_then(|s| s.strip_suffix('t'))
        {
            let fields: Option<Vec<u16>> = parameters
                .split(';')
                .map(|s| {
                    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                        None
                    } else {
                        s.parse().ok()
                    }
                })
                .collect();
            return fields.as_deref().is_some_and(|f| {
                f.len() == 3 && matches!(f[0], 4 | 6 | 8) && f[1] > 0 && f[2] > 0
            });
        }
        false
    }
}

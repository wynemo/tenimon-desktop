//! Desktop pairing links and persistent destinations. Never expose raw links in history.
use super::*;
use ring::hmac;

pub struct Target {
    pub local_id: String,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub pin: String,
    pub id: String,
    pub secret: Zeroizing<Vec<u8>>,
    pub joining: bool,
}
pub fn is_link(address: &str) -> bool {
    address.starts_with("tenimon:")
}
pub fn is_paired(address: &str) -> bool {
    address.starts_with("paired:")
}
pub fn prepare(address: &str) -> Result<Option<Target>> {
    if is_link(address) {
        let invalid =
            || anyhow::anyhow!("Invalid or unsupported Tenimon invitation; generate a new code");
        let url = url::Url::parse(address).map_err(|_| invalid())?;
        ensure!(
            url.scheme() == "tenimon"
                && ((url.host_str() == Some("connect") && url.path().is_empty())
                    || (url.host_str() == Some("tenimon") && url.path() == "/connect"))
                && url.fragment().is_none(),
            "Invalid Tenimon invitation"
        );
        let mut fields = std::collections::HashMap::new();
        for (key, value) in url.query_pairs() {
            ensure!(
                fields
                    .insert(key.into_owned(), value.into_owned())
                    .is_none(),
                "Duplicate invitation field"
            );
        }
        let field = |name: &str| fields.get(name).map(String::as_str).ok_or_else(invalid);
        ensure!(
            field("v")? == "2",
            "This invitation uses an old protocol; generate a new code"
        );
        let port: u16 = field("port")?.parse().map_err(|_| invalid())?;
        ensure!(port != 0, "Invalid invitation port");
        let secret = Zeroizing::new(store::decode(field("secret")?)?);
        ensure!(
            secret.len() == 32 && store::decode(field("fingerprint")?)?.len() == 32,
            "Invalid invitation identity"
        );
        let expires: u64 = field("expires")?.parse().map_err(|_| invalid())?;
        ensure!(
            expires > store::now(),
            "Invitation has expired; request a new code"
        );
        let address = field("address")?.to_owned();
        ensure!(
            address.len() <= 4096 && address.starts_with("tc"),
            "Invalid tunnel address"
        );
        let id = field("invitation")?.to_owned();
        ensure!(
            uuid::Uuid::parse_str(&id).is_ok(),
            "Invalid invitation identifier"
        );
        Ok(Some(Target {
            local_id: uuid::Uuid::new_v4().to_string(),
            label: fields
                .get("name")
                .map(|name| store::display(name))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Tenimon Server".into()),
            address,
            port,
            pin: field("fingerprint")?.into(),
            id,
            secret,
            joining: true,
        }))
    } else if let Some(id) = address.strip_prefix("paired:") {
        let vault = store::Store::open()?.read()?;
        let server = vault
            .servers
            .into_iter()
            .find(|s| s.id == id)
            .context("Saved Server was removed; pair again")?;
        Ok(Some(Target {
            local_id: server.id,
            label: server.name,
            address: server.address,
            port: server.port,
            pin: server.fingerprint,
            id: server.device_id,
            secret: Zeroizing::new(store::decode(&server.credential)?),
            joining: false,
        }))
    } else {
        Ok(None)
    }
}
pub fn profiles() -> Result<Vec<ConnectionProfile>> {
    if !store::Store::has_saved()? {
        return Ok(Vec::new());
    }
    Ok(store::Store::open()?
        .read()?
        .servers
        .into_iter()
        .map(|s| ConnectionProfile {
            id: format!("paired:{}", s.id),
            name: s.name,
            peer_summary: Some(format!(
                "{} · Tenimon {} · Joined {} · Last connected {}",
                s.machine.os,
                s.machine.version,
                super::timestamp(s.joined),
                super::timestamp(s.last_seen)
            )),
            address: format!("paired:{}", s.id),
            virtual_display: false,
            image_codec: tenimon::screen_share::ImageCodec::Auto,
            desktop_resolution: None,
            proxy: ProxyOptions::default(),
        })
        .collect())
}
pub fn rename(profile: &ConnectionProfile) -> Result<()> {
    let id = profile
        .address
        .strip_prefix("paired:")
        .context("Invalid saved Server")?;
    store::Store::open()?.update(|vault| {
        let server = vault
            .servers
            .iter_mut()
            .find(|s| s.id == id)
            .context("Saved Server no longer exists")?;
        server.name = store::display(&profile.name);
        Ok(())
    })
}
pub fn forget(id: &str) -> Result<()> {
    store::Store::open()?.update(|vault| {
        vault.servers.retain(|s| format!("paired:{}", s.id) != id);
        Ok(())
    })
}

pub struct Tunnel {
    child: Child,
    pub address: String,
}
impl Drop for Tunnel {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
pub fn tunnel(target: &Target) -> Result<Tunnel> {
    let mut child = helper(true)?;
    let result = (|| -> Result<String> {
        let mut stdin = child.stdin.take().context("Missing tunnel input")?;
        let message = Zeroizing::new(serde_json::to_vec(
            &serde_json::json!({"address":target.address,"port":target.port}),
        )?);
        stdin.write_all(&message)?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
        child.stdin = Some(stdin);
        let stdout = child.stdout.take().context("Missing tunnel output")?;
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(stdout)
                .take(65537)
                .read_line(&mut line)
                .map(|_| line);
            let _ = send.send(result);
        });
        let line = receive
            .recv_timeout(Duration::from_secs(20))
            .context("Tunnel startup timed out")??;
        let message: serde_json::Value =
            serde_json::from_str(&line).map_err(|_| anyhow::anyhow!("Tunnel startup failed"))?;
        ensure!(
            message["kind"].as_str() == Some("client"),
            "Tunnel startup failed"
        );
        let port: u16 = message["port"]
            .as_u64()
            .context("Missing local tunnel port")?
            .try_into()?;
        ensure!(port > 0, "Invalid local tunnel port");
        Ok(format!("127.0.0.1:{port}"))
    })();
    match result {
        Ok(address) => Ok(Tunnel { child, address }),
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(error)
        }
    }
}
pub async fn authenticate(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
    target: &Target,
    initial_frame: &[u8],
) -> Result<()> {
    let store = store::Store::open()?; // Fail before consuming an invite if secure storage is unavailable.
    let mut challenge = [0; 32];
    stream.read_exact(&mut challenge).await?;
    let mut request = protocol::Request {
        version: 2,
        kind: if target.joining { "invite" } else { "device" }.into(),
        id: target.id.clone(),
        machine: store::Machine::local(),
        proof: String::new(),
    };
    request.proof = store::encode(
        hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, &target.secret),
            &protocol::transcript(&request, &challenge, &protocol::client_exporter(stream)?),
        )
        .as_ref(),
    );
    protocol::write(stream, &request).await?;
    stream.write_all(initial_frame).await?;
    stream.flush().await?;
    let mut reply: protocol::Reply = protocol::read(stream).await.context(if target.joining { "Pairing rejected: the invitation may be expired, replaced or used, or the Server may be busy" } else { "Server could not authorize this device; check sharing status and device permissions" })?;
    reply.machine.validate()?;
    ensure!(
        reply.version == 2 && uuid::Uuid::parse_str(&reply.device_id).is_ok(),
        "Invalid Server authentication response"
    );
    if target.joining {
        let credential = reply
            .credential
            .as_ref()
            .context("Server did not deliver a device credential")?;
        ensure!(
            store::decode(credential)?.len() == 32,
            "Invalid device credential"
        );
        store.update(|vault| {
            vault.servers.push(store::Server {
                id: target.local_id.clone(),
                name: reply.machine.name.clone(),
                address: target.address.clone(),
                port: target.port,
                fingerprint: target.pin.clone(),
                device_id: reply.device_id.clone(),
                credential: credential.clone(),
                joined: store::now(),
                last_seen: store::now(),
                machine: reply.machine.clone(),
            });
            Ok(())
        })?;
    } else {
        ensure!(
            reply.device_id == target.id && reply.credential.is_none(),
            "Server device identity changed"
        );
        store.update(|vault| {
            let server = vault
                .servers
                .iter_mut()
                .find(|s| s.id == target.local_id)
                .context("Saved Server was removed")?;
            server.last_seen = store::now();
            server.machine = reply.machine.clone();
            Ok(())
        })?;
    }
    if let Some(secret) = reply.credential.as_mut() {
        use zeroize::Zeroize;
        secret.zeroize();
    }
    stream.write_u8(1).await?;
    stream.flush().await?;
    super::super::super::wake_ui();
    Ok(())
}
pub fn config(target: &Target) -> Result<ClientConfig> {
    protocol::client_config(&target.pin)
}
pub fn screen_alpn() -> &'static [u8] {
    protocol::SCREEN
}
pub fn clipboard_alpn() -> &'static [u8] {
    protocol::CLIPBOARD
}

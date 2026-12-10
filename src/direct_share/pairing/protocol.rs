//! Versioned, bounded authentication frames bound to the TLS exporter.
use super::*;
use ring::{digest, hmac};
use rustls::{
    ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use serde::{Deserialize, Serialize};

pub const SCREEN: &[u8] = b"tenimon-screen/5";
pub const CLIPBOARD: &[u8] = b"tenimon-clipboard/2";
const EXPORTER: &[u8] = b"EXPORTER-Tenimon-Pairing-v2";

pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    Arc::new(provider)
}
pub fn fingerprint(cert: &[u8]) -> Result<String> {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert)
        .map_err(|_| anyhow::anyhow!("Invalid sharing certificate"))?;
    Ok(store::encode(
        digest::digest(&digest::SHA256, cert.tbs_certificate.subject_pki.raw).as_ref(),
    ))
}
pub fn server_config(store: &store::Store) -> Result<(ServerConfig, String)> {
    let (certificate, key) = store.update(|vault| {
        // Apple Network.framework clients need a certificate signature algorithm
        // they advertise in TLS. Use the same P-256 identity as IP direct sharing.
        let legacy_identity = if vault.certificate.is_empty() {
            false
        } else {
            use x509_parser::prelude::FromDer;
            let (_, certificate) =
                x509_parser::certificate::X509Certificate::from_der(&vault.certificate)
                    .map_err(|_| anyhow::anyhow!("Invalid sharing certificate"))?;
            certificate
                .tbs_certificate
                .subject_pki
                .algorithm
                .algorithm
                .to_id_string()
                == "1.3.101.112"
        };
        if vault.certificate.is_empty() || legacy_identity {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
            let certificate = rcgen::CertificateParams::new(vec!["tenimon-paired.invalid".into()])?
                .self_signed(&key)?;
            vault.certificate = certificate.der().to_vec();
            vault.private_key = key.serialize_der();
            if legacy_identity {
                // Previously pinned devices must explicitly pair with the new
                // public key; never silently bypass their fingerprint checks.
                vault.devices.clear();
                vault.consumed = None;
                tracing::info!(
                    "Migrated pairing TLS identity to ECDSA P-256; devices must pair again"
                );
            }
        }
        Ok((
            vault.certificate.clone(),
            Zeroizing::new(vault.private_key.clone()),
        ))
    })?;
    let fingerprint = fingerprint(&certificate)?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )?;
    config.alpn_protocols = vec![SCREEN.to_vec(), CLIPBOARD.to_vec()];
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok((config, fingerprint))
}
#[derive(Debug)]
struct Pinned {
    pin: String,
    algorithms: WebPkiSupportedAlgorithms,
}
impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if fingerprint(cert.as_ref()).ok().as_ref() != Some(&self.pin) {
            return Err(Error::General("Server identity changed; pair again".into()));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 required".into()))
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
pub fn client_config(pin: &str) -> Result<ClientConfig> {
    let provider = provider();
    let verifier = Pinned {
        pin: pin.into(),
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![SCREEN.to_vec()];
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u8,
    pub kind: String,
    pub id: String,
    pub machine: store::Machine,
    pub proof: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub version: u8,
    pub device_id: String,
    pub credential: Option<String>,
    pub machine: store::Machine,
}
pub async fn write<T: Serialize>(
    stream: &mut (impl AsyncWriteExt + Unpin),
    value: &T,
) -> Result<()> {
    let data = Zeroizing::new(serde_json::to_vec(value)?);
    ensure!(data.len() <= 8192, "Authentication frame too large");
    stream.write_u32(data.len() as u32).await?;
    stream.write_all(&data).await?;
    stream.flush().await?;
    Ok(())
}
pub async fn read<T: serde::de::DeserializeOwned>(
    stream: &mut (impl AsyncReadExt + Unpin),
) -> Result<T> {
    let n = stream.read_u32().await? as usize;
    ensure!((1..=8192).contains(&n), "Invalid authentication frame");
    let mut bytes = Zeroizing::new(vec![0; n]);
    stream.read_exact(&mut bytes).await?;
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("Invalid authentication frame"))
}
pub fn transcript(request: &Request, challenge: &[u8; 32], exporter: &[u8; 32]) -> Vec<u8> {
    let mut bytes = b"tenimon-auth-v2".to_vec();
    for field in [
        request.kind.as_bytes(),
        request.id.as_bytes(),
        request.machine.name.as_bytes(),
        request.machine.os.as_bytes(),
        request.machine.version.as_bytes(),
        challenge,
        exporter,
        &[request.version],
    ] {
        bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes
}
pub fn server_exporter(stream: &tokio_rustls::server::TlsStream<TcpStream>) -> Result<[u8; 32]> {
    stream
        .get_ref()
        .1
        .export_keying_material([0; 32], EXPORTER, None)
        .map_err(|_| anyhow::anyhow!("Cannot bind authentication to TLS"))
}
pub fn client_exporter(stream: &tokio_rustls::client::TlsStream<TcpStream>) -> Result<[u8; 32]> {
    stream
        .get_ref()
        .1
        .export_keying_material([0; 32], EXPORTER, None)
        .map_err(|_| anyhow::anyhow!("Cannot bind authentication to TLS"))
}
pub async fn verify(
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
    shared: &Shared,
) -> Result<Request> {
    let challenge = store::random()?;
    stream.write_all(&challenge).await?;
    stream.flush().await?;
    let request: Request = read(stream).await?;
    ensure!(
        request.version == 2 && request.id.len() <= 128,
        "Unsupported authentication protocol"
    );
    request.machine.validate()?;
    let mut state = shared.state.lock().unwrap();
    Shared::expire(&mut state);
    let secret = match request.kind.as_str() {
        "invite" => {
            let invite = state
                .invite
                .as_ref()
                .filter(|i| i.id == request.id)
                .context("Invitation expired or already used")?;
            Zeroizing::new(invite.secret.to_vec())
        }
        "device" => {
            let vault = shared.store.read()?;
            let device = vault
                .devices
                .iter()
                .find(|d| d.id == request.id && !d.revoked && d.view)
                .context("Device authorization revoked")?;
            Zeroizing::new(store::decode(&device.credential)?)
        }
        _ => anyhow::bail!("Unknown authentication type"),
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    hmac::verify(
        &key,
        &transcript(&request, &challenge, &server_exporter(stream)?),
        &store::decode(&request.proof)?,
    )
    .map_err(|_| anyhow::anyhow!("Device authentication failed"))?;
    Ok(request)
}

pub struct Authorized {
    pub shared: Arc<Shared>,
    pub session_id: String,
    pub control: bool,
    pub cancelled: watch::Receiver<bool>,
    pub reply: Reply,
}
impl Drop for Authorized {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock().unwrap();
        if let Some(session) = state.sessions.iter().find(|s| s.id == self.session_id) {
            session.cancel.send_replace(true);
        }
        state.sessions.retain(|s| s.id != self.session_id);
        super::super::super::wake_ui();
    }
}
pub fn commit(shared: Arc<Shared>, request: Request) -> Result<Authorized> {
    let mut state = shared.state.lock().unwrap();
    Shared::expire(&mut state);
    let joining = request.kind == "invite";
    if joining {
        ensure!(
            state.invite.as_ref().is_some_and(|i| i.id == request.id),
            "Invitation expired, replaced or already used"
        );
    }
    let (device, credential) = shared.store.update(|vault| {
        let now = store::now();
        if joining {
            ensure!(
                state.invite.as_ref().is_some_and(|i| i.id == request.id
                    && i.deadline > std::time::Instant::now()
                    && i.expires > store::now()),
                "Invitation expired before authorization could be saved"
            );
            ensure!(
                vault.consumed.as_ref() != Some(&request.id),
                "Invitation already consumed"
            );
            let credential = store::encode(&store::random()?);
            let device = store::Device {
                id: uuid::Uuid::new_v4().to_string(),
                machine: request.machine.clone(),
                note: String::new(),
                credential: credential.clone(),
                joined: now,
                last_seen: now,
                view: true,
                control: true,
                revoked: false,
            };
            vault.devices.push(device.clone());
            vault.consumed = Some(request.id.clone());
            Ok((device, Some(credential)))
        } else {
            let device = vault
                .devices
                .iter_mut()
                .find(|d| d.id == request.id && !d.revoked && d.view)
                .context("Device authorization revoked")?;
            device.last_seen = now;
            device.machine = request.machine.clone();
            Ok((device.clone(), None))
        }
    })?;
    if joining {
        state.invite = None;
        state.ready = None;
        state.export.link = None;
        state.used = true;
    }
    let session_id = uuid::Uuid::new_v4().to_string();
    let (cancel, cancelled) = watch::channel(false);
    state.sessions.push(Session {
        id: session_id.clone(),
        device: device.id.clone(),
        cancel,
        token: None,
        clipboard: false,
    });
    drop(state);
    super::super::super::wake_ui();
    Ok(Authorized {
        shared,
        session_id,
        control: device.control,
        cancelled,
        reply: Reply {
            version: 2,
            device_id: device.id,
            credential,
            machine: store::Machine::local(),
        },
    })
}

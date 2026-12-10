//! Private, leased exports of the links currently shown by running Tenimon hosts.
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(serde::Serialize, serde::Deserialize)]
struct Record {
    port: u16,
    address: SocketAddr,
    capability: [u8; 32],
    expires: u64,
}

fn directory() -> Result<PathBuf> {
    let path = crate::logging::data_directory()?.join("sharing-links");
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&path)?;
    super::store::private(&path)?;
    Ok(path)
}

pub(super) struct PublishedLink {
    lease: Option<File>,
    record: PathBuf,
    lock: PathBuf,
    link: Arc<Mutex<Option<zeroize::Zeroizing<String>>>>,
}
impl PublishedLink {
    pub(super) fn new(port: u16, url: &str) -> Result<Self> {
        let directory = directory()?;
        let id = uuid::Uuid::new_v4().to_string();
        let lock = directory.join(format!("{id}.lock"));
        let record = directory.join(format!("{id}.json"));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lease = options.open(&lock)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let capability = super::store::random()?;
        let expires = url::Url::parse(url)?
            .query_pairs()
            .find(|(key, _)| key == "expires")
            .context("Missing invitation expiry")?
            .1
            .parse::<u64>()?;
        let link = Arc::new(Mutex::new(Some(zeroize::Zeroizing::new(url.to_owned()))));
        let published = Self {
            lease: Some(lease),
            record,
            lock,
            link: link.clone(),
        };
        published.lease.as_ref().unwrap().lock()?;
        // NamedTempFile is private and atomic publication never exposes partial links.
        let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(
            &mut temporary,
            &Record {
                port,
                address,
                capability,
                expires,
            },
        )?;
        super::store::private(temporary.path())?;
        temporary
            .persist(&published.record)
            .map_err(|error| error.error)?;
        std::thread::Builder::new()
            .name("tenimon-invitation-export".into())
            .spawn(move || {
                while super::store::now() < expires && link.lock().unwrap().is_some() {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                            let mut supplied = [0; 32];
                            if stream.read_exact(&mut supplied).is_ok() && supplied == capability {
                                let current = link.lock().unwrap();
                                if super::store::now() < expires {
                                    if let Some(url) = current.as_ref() {
                                        let _ = stream.write_all(url.as_bytes());
                                    }
                                }
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(100))
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(published)
    }
}
impl Drop for PublishedLink {
    fn drop(&mut self) {
        *self.link.lock().unwrap() = None;
        let _ = fs::remove_file(&self.record);
        drop(self.lease.take());
        let _ = fs::remove_file(&self.lock);
    }
}

pub(super) fn current(port: Option<u16>) -> Result<String> {
    let mut records = Vec::new();
    for entry in fs::read_dir(directory()?)? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let lock = path.with_extension("lock");
        let Ok(lease) = OpenOptions::new().read(true).write(true).open(&lock) else {
            continue;
        };
        match lease.try_lock() {
            Err(TryLockError::WouldBlock) => {}
            // A crashed GUI releases its lease even if it left a record behind.
            Ok(()) => {
                let _ = fs::remove_file(&path);
                let _ = fs::remove_file(&lock);
                continue;
            }
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let mut bytes = Vec::new();
        file.take(65537).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 65536, "Invalid sharing link record");
        let record: Record = serde_json::from_slice(&bytes)?;
        if port.is_some_and(|port| port != record.port) {
            continue;
        }
        if record.expires <= super::store::now() || !record.address.ip().is_loopback() {
            continue;
        }
        records.push(record);
    }
    match records.len() {
        0 => bail!(
            "No active connection link. Start screen sharing in Tenimon and wait for its QR code, then run this command again."
        ),
        1 => {
            let record = records.remove(0);
            let mut socket = TcpStream::connect_timeout(&record.address, Duration::from_secs(2))?;
            socket.set_read_timeout(Some(Duration::from_secs(2)))?;
            socket.set_write_timeout(Some(Duration::from_secs(2)))?;
            socket.write_all(&record.capability)?;
            let mut url = String::new();
            socket.take(65537).read_to_string(&mut url)?;
            ensure!(
                !url.is_empty() && url.len() <= 65536,
                "Invitation has expired or was used; generate a new code"
            );
            Ok(url)
        }
        _ => {
            records.sort_by_key(|record| record.port);
            let ports = records
                .iter()
                .map(|record| record.port.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "Multiple sharing sessions are active (ports: {ports}). Select one with --share-link --share-link-port PORT."
            )
        }
    }
}

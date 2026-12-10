//! Persistent pairing state, serialized across threads and application processes.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(not(target_os = "macos"))]
use ring::aead;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::{fs::File, sync::Mutex};

#[cfg(target_os = "linux")]
const SERVICE: &str = "com.tenimon.pairing.v2";
#[cfg(not(target_os = "macos"))]
const AAD: &[u8] = b"tenimon-pairing-v2";
#[cfg(target_os = "macos")]
const VAULT_FILE: &str = "pairing.json";
#[cfg(not(target_os = "macos"))]
const VAULT_FILE: &str = "vault.bin";
static LOCAL: Mutex<()> = Mutex::new(());

pub fn random() -> Result<[u8; 32]> {
    let mut value = [0; 32];
    SystemRandom::new()
        .fill(&mut value)
        .map_err(|_| anyhow::anyhow!("Secure randomness unavailable"))?;
    Ok(value)
}
pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn decode(value: &str) -> Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| anyhow::anyhow!("Invalid pairing credential"))?)
}
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Machine {
    pub name: String,
    pub os: String,
    pub version: String,
}
impl Machine {
    pub fn local() -> Self {
        // No subprocess arguments or unbounded remote metadata are stored.
        let name = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| {
                #[cfg(unix)]
                {
                    let mut bytes = [0u8; 256];
                    if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } == 0 {
                        return String::from_utf8_lossy(
                            &bytes[..bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len())],
                        )
                        .into_owned();
                    }
                }
                "Tenimon device".into()
            });
        Self {
            name: display(&name),
            os: format!(
                "{} {}",
                std::env::consts::OS,
                sysinfo::System::os_version().unwrap_or_default()
            ),
            version: env!("CARGO_PKG_VERSION").into(),
        }
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            [&self.name, &self.os, &self.version]
                .iter()
                .all(|s| s.len() <= 512 && !s.chars().any(char::is_control)),
            "Invalid device information"
        );
        Ok(())
    }
}
pub fn display(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(128).collect()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub machine: Machine,
    pub note: String,
    pub credential: String,
    pub joined: u64,
    pub last_seen: u64,
    pub view: bool,
    pub control: bool,
    pub revoked: bool,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Server {
    pub id: String,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub fingerprint: String,
    pub device_id: String,
    pub credential: String,
    pub joined: u64,
    pub last_seen: u64,
    pub machine: Machine,
}
#[derive(Default, Serialize, Deserialize)]
pub struct Vault {
    pub certificate: Vec<u8>,
    pub private_key: Vec<u8>,
    pub tailcat: Option<serde_json::Value>,
    pub devices: Vec<Device>,
    pub servers: Vec<Server>,
    pub consumed: Option<String>,
}

pub struct Store {
    directory: PathBuf,
    #[cfg(not(target_os = "macos"))]
    key: Zeroizing<Vec<u8>>,
}
impl Store {
    pub fn open() -> Result<Self> {
        #[cfg(target_os = "macos")]
        {
            Ok(Self {
                directory: data_dir()?,
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let directory = data_dir()?.join("pairing-v2");
            fs::create_dir_all(&directory)?;
            let directory = fs::canonicalize(directory)?;
            private(&directory)?;
            let _local = LOCAL
                .lock()
                .map_err(|_| anyhow::anyhow!("Pairing storage unavailable"))?;
            let lock = lock(&directory.join("vault.lock"))?;
            lock.lock()?;
            let account = {
                use sha2::{Digest, Sha256};
                encode(&Sha256::digest(directory.to_string_lossy().as_bytes()))
            };
            let key = master_key(&directory, &account, directory.join(VAULT_FILE).exists())?;
            ensure!(key.len() == 32, "Invalid pairing master key");
            Ok(Self {
                directory,
                key: Zeroizing::new(key),
            })
        }
    }
    pub fn has_saved() -> Result<bool> {
        #[cfg(target_os = "macos")]
        let directory = data_dir()?;
        #[cfg(not(target_os = "macos"))]
        let directory = data_dir()?.join("pairing-v2");
        Ok(directory.join(VAULT_FILE).exists())
    }
    pub fn read(&self) -> Result<Vault> {
        self.access(|_| Ok(()), false).map(|(v, ())| v)
    }
    pub fn update<T>(&self, change: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
        self.access(change, true).map(|(_, out)| out)
    }
    fn access<T>(
        &self,
        change: impl FnOnce(&mut Vault) -> Result<T>,
        save: bool,
    ) -> Result<(Vault, T)> {
        let _local = LOCAL
            .lock()
            .map_err(|_| anyhow::anyhow!("Pairing storage unavailable"))?;
        #[cfg(target_os = "macos")]
        let lock_name = "pairing.lock";
        #[cfg(not(target_os = "macos"))]
        let lock_name = "vault.lock";
        let lock = lock(&self.directory.join(lock_name))?;
        lock.lock()?;
        let path = self.directory.join(VAULT_FILE);
        let mut vault = if let Some(bytes) = read_saved(&path, 8 * 1024 * 1024)? {
            #[cfg(target_os = "macos")]
            {
                serde_json::from_slice(&bytes).context("Invalid pairing data")?
            }
            #[cfg(not(target_os = "macos"))]
            {
                ensure!(bytes.len() >= 12 + 16, "Invalid pairing vault");
                let nonce: [u8; 12] = bytes[..12].try_into()?;
                let mut data = Zeroizing::new(bytes[12..].to_vec());
                let cipher = aead::LessSafeKey::new(
                    aead::UnboundKey::new(&aead::AES_256_GCM, &self.key)
                        .map_err(|_| anyhow::anyhow!("Invalid pairing key"))?,
                );
                let clear = cipher
                    .open_in_place(
                        aead::Nonce::assume_unique_for_key(nonce),
                        aead::Aad::from(AAD),
                        &mut data,
                    )
                    .map_err(|_| anyhow::anyhow!("Cannot decrypt pairing vault"))?;
                serde_json::from_slice(clear).context("Invalid pairing vault")?
            }
        } else {
            Vault::default()
        };
        let out = change(&mut vault)?;
        if save {
            #[cfg(target_os = "macos")]
            let data = Zeroizing::new(serde_json::to_vec(&vault)?);
            #[cfg(not(target_os = "macos"))]
            let (nonce, data) = {
                let mut nonce = [0u8; 12];
                SystemRandom::new()
                    .fill(&mut nonce)
                    .map_err(|_| anyhow::anyhow!("Secure randomness unavailable"))?;
                let mut data = Zeroizing::new(serde_json::to_vec(&vault)?);
                let cipher = aead::LessSafeKey::new(
                    aead::UnboundKey::new(&aead::AES_256_GCM, &self.key)
                        .map_err(|_| anyhow::anyhow!("Invalid pairing key"))?,
                );
                cipher
                    .seal_in_place_append_tag(
                        aead::Nonce::assume_unique_for_key(nonce),
                        aead::Aad::from(AAD),
                        &mut *data,
                    )
                    .map_err(|_| anyhow::anyhow!("Cannot encrypt pairing vault"))?;
                (nonce, data)
            };
            let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
            private(file.path())?;
            #[cfg(not(target_os = "macos"))]
            file.write_all(&nonce)?;
            file.write_all(&data)?;
            file.as_file().sync_all()?;
            file.persist(&path).map_err(|e| e.error)?;
        }
        Ok((vault, out))
    }
    pub fn host_lease(&self) -> Result<File> {
        #[cfg(target_os = "macos")]
        let lock_name = "pairing-host.lock";
        #[cfg(not(target_os = "macos"))]
        let lock_name = "host.lock";
        let file = lock(&self.directory.join(lock_name))?;
        file.try_lock().map_err(|_| {
            anyhow::anyhow!("Another authenticated sharing service is already running")
        })?;
        Ok(file)
    }
}
fn lock(path: &Path) -> Result<File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    private(path)?;
    Ok(file)
}
pub(super) fn private(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    let _ = path;
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if path.is_dir() { 0o700 } else { 0o600 }),
        )?;
    }
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{
                Authorization::{
                    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
                },
                DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW,
            },
        };
        let sddl: Vec<u16> = "D:P(A;;FA;;;OW)\0".encode_utf16().collect();
        let mut descriptor = std::ptr::null_mut();
        ensure!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut()
            ) != 0,
            "Cannot protect pairing file"
        );
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = SetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        LocalFree(descriptor);
        ensure!(ok != 0, "Cannot restrict pairing file access");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn master_key(_: &Path, account: &str, exists: bool) -> Result<Vec<u8>> {
    use std::process::{Command, Stdio};
    let output = Command::new("secret-tool")
        .args(["lookup", "service", SERVICE, "account", account])
        .output()
        .context("Pairing requires the system Secret Service and secret-tool")?;
    if output.status.success() {
        return decode(String::from_utf8(output.stdout)?.trim());
    }
    ensure!(
        !exists && output.stdout.is_empty() && output.stderr.is_empty(),
        "Pairing key unavailable in system Secret Service"
    );
    let key = random()?;
    let mut process = Command::new("secret-tool")
        .args([
            "store",
            "--label=Tenimon pairing key",
            "service",
            SERVICE,
            "account",
            account,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    process
        .stdin
        .take()
        .context("Missing secure storage pipe")?
        .write_all(encode(&key).as_bytes())?;
    ensure!(
        process.wait()?.success(),
        "Cannot save pairing key in system Secret Service"
    );
    Ok(key.to_vec())
}

#[cfg(windows)]
fn master_key(directory: &Path, _: &str, exists: bool) -> Result<Vec<u8>> {
    let path = directory.join("master.dpapi");
    if let Some(data) = read_saved(&path, 8192)? {
        return dpapi(&data, false);
    }
    ensure!(!exists, "Pairing master key is missing");
    let key = random()?;
    let encrypted = dpapi(&key, true)?;
    save_once(&path, &encrypted)?;
    private(&path)?;
    dpapi(&fs::read(path)?, false)
}
#[cfg(windows)]
fn dpapi(bytes: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into()?,
        pbData: bytes.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    unsafe {
        let ok = if encrypt {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        ensure!(ok != 0, "System DPAPI key protection unavailable");
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        LocalFree(out.pbData.cast());
        Ok(bytes)
    }
}

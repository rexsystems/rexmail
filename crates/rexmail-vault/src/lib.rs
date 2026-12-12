//! Secrets at rest.
//!
//! Some secrets must be kept in a form the server can use again: the
//! password of a mailbox an IMAP sync job reads from, or the secret key of
//! an S3 bucket backups go to. They are sealed with AES-256-GCM under a key
//! that lives outside the database, in `<data_dir>/vault.key` (owner-only),
//! or in the `REXMAIL_VAULT_KEY` environment variable (base64, 32 bytes).
//! A copy of the database alone, such as a leaked dump, then shows none of
//! them.
//!
//! Each sealed value is bound to its purpose (for example
//! `sync-job/7/password`), so a value copied into another row doesn't open.

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    fmt,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

/// File name of the key in the data directory.
pub const KEY_FILE: &str = "vault.key";
/// Environment variable that, when set, holds the key instead of the file.
pub const KEY_ENV: &str = "REXMAIL_VAULT_KEY";
const PREFIX: &str = "v1.";

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault key: {0}")]
    Io(#[from] io::Error),
    #[error("the vault key is not valid: {0}")]
    BadKey(&'static str),
    #[error("a sealed secret could not be opened (wrong key or changed data)")]
    Open,
    #[error("randomness is not available")]
    Random,
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// The key that seals and opens secrets. Cheap to clone.
#[derive(Clone)]
pub struct Vault {
    key: Arc<LessSafeKey>,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Vault(..)")
    }
}

impl Vault {
    /// Loads the key from `REXMAIL_VAULT_KEY` or `<data_dir>/vault.key`,
    /// making a new key file when neither exists.
    pub fn open(data_dir: &Path) -> Result<Self> {
        if let Ok(v) = std::env::var(KEY_ENV) {
            let raw = Zeroizing::new(
                base64::engine::general_purpose::STANDARD
                    .decode(v.trim())
                    .map_err(|_| VaultError::BadKey("REXMAIL_VAULT_KEY is not base64"))?,
            );
            return Self::from_bytes(&raw);
        }
        Self::open_file(&data_dir.join(KEY_FILE))
    }

    /// Loads the key file, or makes it (owner-only) when it doesn't exist.
    pub fn open_file(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(raw) => {
                let raw = Zeroizing::new(raw);
                Self::from_bytes(&raw)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut raw = Zeroizing::new([0u8; 32]);
                SystemRandom::new()
                    .fill(&mut raw[..])
                    .map_err(|_| VaultError::Random)?;
                write_private(path, &raw[..])?;
                Self::from_bytes(&raw[..])
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() != 32 {
            return Err(VaultError::BadKey("it must be 32 bytes"));
        }
        let key = UnboundKey::new(&AES_256_GCM, raw).map_err(|_| VaultError::BadKey("rejected"))?;
        Ok(Vault {
            key: Arc::new(LessSafeKey::new(key)),
        })
    }

    /// Seals `plain` for `purpose`. The result is printable ASCII.
    pub fn seal(&self, purpose: &str, plain: &[u8]) -> Result<String> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| VaultError::Random)?;
        let mut buf = Zeroizing::new(plain.to_vec());
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(purpose.as_bytes()),
                &mut *buf,
            )
            .map_err(|_| VaultError::Open)?;
        let mut out = Vec::with_capacity(NONCE_LEN + buf.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buf);
        Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(out)))
    }

    /// Opens what [`Vault::seal`] made for the same purpose.
    pub fn open_sealed(&self, purpose: &str, sealed: &str) -> Result<Zeroizing<Vec<u8>>> {
        let body = sealed.strip_prefix(PREFIX).ok_or(VaultError::Open)?;
        let raw = URL_SAFE_NO_PAD.decode(body).map_err(|_| VaultError::Open)?;
        if raw.len() < NONCE_LEN + AES_256_GCM.tag_len() {
            return Err(VaultError::Open);
        }
        let (nonce, ct) = raw.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| VaultError::Open)?;
        let mut buf = Zeroizing::new(ct.to_vec());
        let plain_len = self
            .key
            .open_in_place(nonce, Aad::from(purpose.as_bytes()), &mut buf)
            .map_err(|_| VaultError::Open)?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }

    /// Seals a text secret.
    pub fn seal_secret(&self, purpose: &str, secret: &Secret) -> Result<String> {
        self.seal(purpose, secret.expose().as_bytes())
    }

    /// Opens a text secret.
    pub fn open_secret(&self, purpose: &str, sealed: &str) -> Result<Secret> {
        let raw = self.open_sealed(purpose, sealed)?;
        let s = std::str::from_utf8(&raw).map_err(|_| VaultError::Open)?;
        Ok(Secret::new(s))
    }
}

/// Writes a new file only its owner can read, failing if it exists.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// Where the key file of a data directory is.
pub fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(KEY_FILE)
}

/// A secret in memory: never printed, wiped when dropped.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(s.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_and_bind_to_purpose() {
        let dir = tempfile::tempdir().unwrap();
        let v = Vault::open_file(&dir.path().join(KEY_FILE)).unwrap();
        let sealed = v.seal("job/1/password", b"hunter2").unwrap();
        assert!(sealed.starts_with("v1."));
        assert!(!sealed.contains("hunter2"));
        assert_eq!(
            &*v.open_sealed("job/1/password", &sealed).unwrap(),
            b"hunter2"
        );
        // Another purpose, a changed byte or another key: refused.
        assert!(v.open_sealed("job/2/password", &sealed).is_err());
        let mut bad = sealed.clone();
        bad.pop();
        bad.push(if sealed.ends_with('A') { 'B' } else { 'A' });
        assert!(v.open_sealed("job/1/password", &bad).is_err());
        let other = Vault::from_bytes(&[7u8; 32]).unwrap();
        assert!(other.open_sealed("job/1/password", &sealed).is_err());
        assert!(v.open_sealed("x", "garbage").is_err());
        assert!(v.open_sealed("x", "v1.").is_err());
    }

    #[test]
    fn key_file_is_made_once_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY_FILE);
        let a = Vault::open_file(&path).unwrap();
        let sealed = a.seal("p", b"x").unwrap();
        let b = Vault::open_file(&path).unwrap();
        assert_eq!(&*b.open_sealed("p", &sealed).unwrap(), b"x");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "key file must be owner-only");
        }
        std::fs::write(&path, b"short").unwrap();
        assert!(Vault::open_file(&path).is_err());
    }

    #[test]
    fn secrets_never_print() {
        let s = Secret::new("p4ssw0rd");
        assert_eq!(format!("{s:?} {s}"), "Secret(<redacted>) <redacted>");
        let v = Vault::from_bytes(&[1u8; 32]).unwrap();
        let sealed = v.seal_secret("p", &s).unwrap();
        assert_eq!(v.open_secret("p", &sealed).unwrap().expose(), "p4ssw0rd");
    }
}

//! Content-addressed message storage on disk.
//!
//! Each message body is stored once, named by the SHA-256 of its raw bytes,
//! and compressed with zstd. The same message delivered to 50 people is kept
//! one time.

use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
}

/// A blob id is the lowercase hex SHA-256 of the raw message.
pub type BlobId = String;

impl BlobStore {
    pub fn open(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("tmp"))?;
        Ok(Self { root })
    }

    fn path_for(&self, id: &str) -> io::Result<PathBuf> {
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad blob id"));
        }
        Ok(self.root.join(&id[..2]).join(&id[2..]))
    }

    /// Tries writing a small file, to notice a full or read-only disk.
    pub fn check(&self) -> io::Result<()> {
        let probe = tempfile_in(&self.root.join("tmp"))?;
        let written = fs::write(&probe, [0u8; 4096]);
        let removed = fs::remove_file(&probe);
        written.and(removed)
    }

    /// Stores `data` and returns its id. Writing the same data twice is cheap.
    pub fn put(&self, data: &[u8]) -> io::Result<BlobId> {
        let id = hex::encode(Sha256::digest(data));
        let path = self.path_for(&id)?;
        if path.exists() {
            return Ok(id);
        }
        let compressed = zstd::encode_all(data, 3)?;
        let tmp = tempfile_in(&self.root.join("tmp"))?;
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(&compressed)?;
            f.sync_all()?;
        }
        fs::create_dir_all(path.parent().expect("blob path has a parent"))?;
        fs::rename(&tmp, &path)?;
        Ok(id)
    }

    pub fn get(&self, id: &str) -> io::Result<Vec<u8>> {
        let compressed = fs::read(self.path_for(id)?)?;
        zstd::decode_all(&compressed[..])
    }

    pub fn delete(&self, id: &str) -> io::Result<()> {
        match fs::remove_file(self.path_for(id)?) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

fn tempfile_in(dir: &Path) -> io::Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok(dir.join(format!("{}-{nanos}-{n}", std::process::id())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_get_dedup() {
        let dir = tempfile::tempdir().unwrap();
        let s = BlobStore::open(dir.path()).unwrap();
        let a = s.put(b"hello world").unwrap();
        let b = s.put(b"hello world").unwrap();
        assert_eq!(a, b);
        assert_eq!(s.get(&a).unwrap(), b"hello world");
        assert!(s.get("../../etc/passwd").is_err());
        s.delete(&a).unwrap();
        assert!(s.get(&a).is_err());
    }
}

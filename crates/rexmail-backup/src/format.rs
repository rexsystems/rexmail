//! The archive format: `.rxb` files.
//!
//! ```text
//! magic        8 bytes   "RXMBAK\0\x01"
//! header_len   u32 LE
//! header       JSON      id, kind, parent, time, KDF settings, nonce prefix
//! chunks       ...       u32 LE length (top bit: last chunk), AES-256-GCM ciphertext
//! ```
//!
//! The key comes from the backup passphrase through Argon2id with a salt
//! of its own per archive. The body is cut into chunks of 1 MiB, each
//! sealed with AES-256-GCM (the STREAM construction): the nonce holds a
//! counter and a "last chunk" flag, and every chunk is bound to a hash of
//! the header. Changing, dropping, reordering or cutting off chunks, or
//! changing the header, makes reading fail.
//!
//! Inside, the plain text is a list of entries, each with a path, its
//! bytes and their SHA-256, then an end marker. Paths are checked before
//! anything is written: only `[A-Za-z0-9._-]` parts joined by `/`, no `.`
//! or `..`, nothing absolute. The header itself is not secret but says
//! nothing about the mail: no host name, no addresses.

use crate::error::{BackupError, Result};
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"RXMBAK\x00\x01";
/// Plain-text bytes per chunk.
pub const CHUNK: usize = 1 << 20;
const TAG: usize = 16;
const LAST: u32 = 1 << 31;
/// Largest header accepted.
const MAX_HEADER: u32 = 64 * 1024;
/// Longest entry path.
pub const MAX_PATH: usize = 512;

/// Argon2id settings, stored in each archive's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // 64 MiB, 3 passes: well under a second here, costly to guess.
        KdfParams {
            m: 64 * 1024,
            t: 3,
            p: 1,
        }
    }
}

impl KdfParams {
    /// Cheap settings for tests.
    pub fn insecure_for_tests() -> Self {
        KdfParams { m: 64, t: 1, p: 1 }
    }

    fn check(&self) -> Result<()> {
        // Refuse settings that would take forever or all memory.
        if self.m < 8
            || self.m > 4 * 1024 * 1024
            || self.t == 0
            || self.t > 64
            || self.p == 0
            || self.p > 16
        {
            return Err(BackupError::Format("unsupported key settings".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfHeader {
    pub alg: String,
    #[serde(flatten)]
    pub params: KdfParams,
    pub salt: String,
}

/// What kind of backup an archive holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The whole server: databases, every message, keys and settings.
    Full,
    /// The whole server, with only the messages that are not in `parent`
    /// or the archives before it.
    Incremental,
    /// One mailbox: its account, settings, keys and mail.
    Account,
    /// One domain: its DKIM keys and every mailbox in it.
    Domain,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Full => "full",
            Kind::Incremental => "incremental",
            Kind::Account => "account",
            Kind::Domain => "domain",
        }
    }

    pub fn is_server(self) -> bool {
        matches!(self, Kind::Full | Kind::Incremental)
    }
}

/// The readable start of an archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub format: u32,
    /// 32 hex digits.
    pub id: String,
    pub kind: Kind,
    pub created_at: i64,
    /// The archive this one builds on (incremental backups).
    #[serde(default)]
    pub parent: Option<String>,
    pub kdf: KdfHeader,
    pub cipher: String,
    pub chunk: u32,
    pub nonce: String,
    /// Proves the key: an AES-GCM tag over nothing, under a nonce chunks
    /// never use. A wrong passphrase is told apart from a damaged archive.
    pub check: String,
}

/// A new random archive id.
pub fn new_id() -> Result<String> {
    let mut b = [0u8; 16];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| BackupError::Random)?;
    Ok(hex::encode(b))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn derive(passphrase: &[u8], salt: &[u8], p: KdfParams) -> Result<LessSafeKey> {
    p.check()?;
    let params = argon2::Params::new(p.m, p.t, p.p, Some(32))
        .map_err(|e| BackupError::Format(format!("key settings: {e}")))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, &mut key[..])
        .map_err(|e| BackupError::Format(format!("key: {e}")))?;
    let k =
        UnboundKey::new(&AES_256_GCM, &key[..]).map_err(|_| BackupError::Format("key".into()))?;
    Ok(LessSafeKey::new(k))
}

fn nonce(prefix: &[u8; 7], counter: u32, last: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[..7].copy_from_slice(prefix);
    n[7..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = last as u8;
    Nonce::assume_unique_for_key(n)
}

fn key_check(key: &LessSafeKey, prefix: &[u8; 7]) -> Result<Vec<u8>> {
    let mut n = [0xffu8; 12];
    n[..7].copy_from_slice(prefix);
    n[11] = 2;
    let mut empty = Vec::new();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(n),
        Aad::from(b"rexmail backup key check"),
        &mut empty,
    )
    .map_err(|_| BackupError::Format("key".into()))?;
    Ok(empty)
}

/// Writes an encrypted archive. Call [`EncryptWriter::finish`] at the end;
/// an archive that wasn't finished can't be read.
pub struct EncryptWriter<W: Write> {
    inner: W,
    key: LessSafeKey,
    prefix: [u8; 7],
    aad: [u8; 32],
    counter: u32,
    buf: Vec<u8>,
    written: u64,
}

impl<W: Write> EncryptWriter<W> {
    /// Writes the header and returns the writer and the header.
    pub fn new(
        mut inner: W,
        passphrase: &[u8],
        kind: Kind,
        id: &str,
        parent: Option<&str>,
        kdf: KdfParams,
    ) -> Result<(Self, Header)> {
        let rng = SystemRandom::new();
        let mut salt = [0u8; 16];
        let mut prefix = [0u8; 7];
        rng.fill(&mut salt).map_err(|_| BackupError::Random)?;
        rng.fill(&mut prefix).map_err(|_| BackupError::Random)?;
        let key = derive(passphrase, &salt, kdf)?;
        let check = key_check(&key, &prefix)?;
        let header = Header {
            format: 1,
            id: id.to_owned(),
            kind,
            created_at: rexmail_store::now(),
            parent: parent.map(str::to_owned),
            kdf: KdfHeader {
                alg: "argon2id".into(),
                params: kdf,
                salt: STANDARD.encode(salt),
            },
            cipher: "aes-256-gcm".into(),
            chunk: CHUNK as u32,
            nonce: STANDARD.encode(prefix),
            check: STANDARD.encode(check),
        };
        let json = serde_json::to_vec(&header).map_err(|e| BackupError::Format(e.to_string()))?;
        let mut head = Vec::with_capacity(12 + json.len());
        head.extend_from_slice(MAGIC);
        head.extend_from_slice(&(json.len() as u32).to_le_bytes());
        head.extend_from_slice(&json);
        inner.write_all(&head)?;
        Ok((
            EncryptWriter {
                inner,
                key,
                prefix,
                aad: Sha256::digest(&head).into(),
                counter: 0,
                buf: Vec::with_capacity(CHUNK + TAG),
                written: head.len() as u64,
            },
            header,
        ))
    }

    fn seal_chunk(&mut self, last: bool) -> io::Result<()> {
        let mut chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK + TAG));
        self.key
            .seal_in_place_append_tag(
                nonce(&self.prefix, self.counter, last),
                Aad::from(&self.aad),
                &mut chunk,
            )
            .map_err(|_| io::Error::other("encryption failed"))?;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| io::Error::other("archive too large"))?;
        let mut len = chunk.len() as u32;
        if last {
            len |= LAST;
        }
        self.inner.write_all(&len.to_le_bytes())?;
        self.inner.write_all(&chunk)?;
        self.written += 4 + chunk.len() as u64;
        Ok(())
    }

    /// Seals the last chunk and returns the inner writer and the archive's
    /// size in bytes.
    pub fn finish(mut self) -> io::Result<(W, u64)> {
        self.seal_chunk(true)?;
        self.inner.flush()?;
        Ok((self.inner, self.written))
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let room = CHUNK - self.buf.len();
        let n = room.min(data.len());
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() == CHUNK {
            self.seal_chunk(false)?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Reads only the header of an archive, without the passphrase.
pub fn read_header<R: Read>(r: &mut R) -> Result<(Header, [u8; 32])> {
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)
        .map_err(|_| BackupError::Format("not a rexmail backup".into()))?;
    if &magic != MAGIC {
        return Err(BackupError::Format(
            "not a rexmail backup (or a newer format)".into(),
        ));
    }
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len);
    if len == 0 || len > MAX_HEADER {
        return Err(BackupError::Format("bad header".into()));
    }
    let mut json = vec![0u8; len as usize];
    r.read_exact(&mut json)?;
    let header: Header =
        serde_json::from_slice(&json).map_err(|e| BackupError::Format(format!("header: {e}")))?;
    if header.format != 1 || header.cipher != "aes-256-gcm" || header.kdf.alg != "argon2id" {
        return Err(BackupError::Format("unsupported archive version".into()));
    }
    if !valid_id(&header.id) || header.parent.as_deref().is_some_and(|p| !valid_id(p)) {
        return Err(BackupError::Format("bad archive id".into()));
    }
    if header.chunk as usize != CHUNK {
        return Err(BackupError::Format("unsupported chunk size".into()));
    }
    let mut head = Vec::with_capacity(12 + json.len());
    head.extend_from_slice(MAGIC);
    head.extend_from_slice(&len.to_le_bytes());
    head.extend_from_slice(&json);
    Ok((header, Sha256::digest(&head).into()))
}

/// Reads and checks an encrypted archive.
pub struct DecryptReader<R: Read> {
    inner: R,
    key: LessSafeKey,
    prefix: [u8; 7],
    aad: [u8; 32],
    counter: u32,
    plain: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<R: Read> DecryptReader<R> {
    /// Reads the header and derives the key. A wrong passphrase shows up
    /// as [`BackupError::Passphrase`] on the first read.
    pub fn new(mut inner: R, passphrase: &[u8]) -> Result<(Self, Header)> {
        let (header, aad) = read_header(&mut inner)?;
        let salt = STANDARD
            .decode(&header.kdf.salt)
            .map_err(|_| BackupError::Format("bad salt".into()))?;
        let prefix: [u8; 7] = STANDARD
            .decode(&header.nonce)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| BackupError::Format("bad nonce".into()))?;
        if salt.len() < 16 {
            return Err(BackupError::Format("bad salt".into()));
        }
        let key = derive(passphrase, &salt, header.kdf.params)?;
        let want = STANDARD
            .decode(&header.check)
            .map_err(|_| BackupError::Format("bad key check".into()))?;
        if key_check(&key, &prefix)? != want {
            return Err(BackupError::Passphrase);
        }
        Ok((
            DecryptReader {
                inner,
                key,
                prefix,
                aad,
                counter: 0,
                plain: Vec::new(),
                pos: 0,
                done: false,
            },
            header,
        ))
    }

    fn next_chunk(&mut self) -> io::Result<()> {
        let mut len = [0u8; 4];
        if let Err(e) = self.inner.read_exact(&mut len) {
            return Err(if e.kind() == io::ErrorKind::UnexpectedEof {
                io::Error::new(io::ErrorKind::InvalidData, "the archive is cut short")
            } else {
                e
            });
        }
        let raw = u32::from_le_bytes(len);
        let last = raw & LAST != 0;
        let n = (raw & !LAST) as usize;
        if !(TAG..=CHUNK + TAG).contains(&n) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad chunk length",
            ));
        }
        let mut buf = std::mem::take(&mut self.plain);
        buf.clear();
        buf.resize(n, 0);
        self.inner.read_exact(&mut buf).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                io::Error::new(io::ErrorKind::InvalidData, "the archive is cut short")
            } else {
                e
            }
        })?;
        let plain_len = self
            .key
            .open_in_place(
                nonce(&self.prefix, self.counter, last),
                Aad::from(&self.aad),
                &mut buf,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, CHANGED))?
            .len();
        buf.truncate(plain_len);
        // Only the last chunk may be short.
        if !last && plain_len != CHUNK {
            return Err(io::Error::new(io::ErrorKind::InvalidData, CHANGED));
        }
        self.counter += 1;
        self.plain = buf;
        self.pos = 0;
        if last {
            self.done = true;
            // Nothing may follow the last chunk.
            let mut extra = [0u8; 1];
            if self.inner.read(&mut extra)? != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "data after the end of the archive",
                ));
            }
        }
        Ok(())
    }
}

const CHANGED: &str = "the archive was changed or damaged";

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.plain.len() {
            if self.done {
                return Ok(0);
            }
            self.next_chunk()?;
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Turns an I/O error from a [`DecryptReader`] into a clearer one.
pub fn classify(e: io::Error) -> BackupError {
    if e.kind() == io::ErrorKind::InvalidData {
        return BackupError::Integrity(e.to_string());
    }
    BackupError::Io(e)
}

/// Checks an entry path; see the module docs.
pub fn check_path(p: &str) -> Result<()> {
    let bad = || {
        Err(BackupError::Integrity(format!(
            "unsafe path in archive: {p:?}"
        )))
    };
    if p.is_empty() || p.len() > MAX_PATH || p.starts_with('/') || p.ends_with('/') {
        return bad();
    }
    for part in p.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return bad();
        }
    }
    Ok(())
}

/// Writes entries into a (usually encrypted) stream.
pub struct EntryWriter<W: Write> {
    inner: W,
    entries: u64,
    bytes: u64,
}

const ENTRY_RAW: u8 = b'F';
const ENTRY_ZSTD: u8 = b'Z';
const END: u8 = b'E';

impl<W: Write> EntryWriter<W> {
    pub fn new(inner: W) -> Self {
        EntryWriter {
            inner,
            entries: 0,
            bytes: 0,
        }
    }

    /// Adds an entry of `len` bytes read from `r`. With `compress`, the
    /// bytes are stored zstd-compressed (and must then fit in memory).
    pub fn add<R: Read>(&mut self, path: &str, len: u64, r: R, compress: bool) -> Result<()> {
        check_path(path)?;
        if compress {
            let mut raw = Vec::with_capacity(len as usize);
            r.take(len).read_to_end(&mut raw)?;
            if raw.len() as u64 != len {
                return Err(BackupError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("{path} changed while it was read"),
                )));
            }
            let z = zstd::encode_all(&raw[..], 3)?;
            return self.add_stored(path, ENTRY_ZSTD, z.len() as u64, &z[..]);
        }
        self.add_stored(path, ENTRY_RAW, len, r)
    }

    /// Adds an entry whose `len` bytes from `r` are already zstd-compressed.
    pub fn add_zstd<R: Read>(&mut self, path: &str, len: u64, r: R) -> Result<()> {
        check_path(path)?;
        self.add_stored(path, ENTRY_ZSTD, len, r)
    }

    pub fn add_bytes(&mut self, path: &str, data: &[u8], compress: bool) -> Result<()> {
        self.add(path, data.len() as u64, data, compress)
    }

    fn add_stored<R: Read>(&mut self, path: &str, kind: u8, len: u64, r: R) -> Result<()> {
        let w = &mut self.inner;
        w.write_all(&[kind])?;
        w.write_all(&(path.len() as u16).to_le_bytes())?;
        w.write_all(path.as_bytes())?;
        w.write_all(&len.to_le_bytes())?;
        let mut h = Sha256::new();
        let mut r = r.take(len);
        let mut buf = vec![0u8; 64 * 1024];
        let mut copied = 0u64;
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            w.write_all(&buf[..n])?;
            copied += n as u64;
        }
        if copied != len {
            return Err(BackupError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("{path} changed while it was read"),
            )));
        }
        w.write_all(&h.finalize())?;
        self.entries += 1;
        self.bytes += len;
        Ok(())
    }

    /// Writes the end marker and returns the inner writer.
    pub fn finish(mut self) -> Result<W> {
        let trailer = serde_json::json!({ "entries": self.entries, "bytes": self.bytes });
        let t = serde_json::to_vec(&trailer).map_err(|e| BackupError::Format(e.to_string()))?;
        self.inner.write_all(&[END])?;
        self.inner.write_all(&(t.len() as u32).to_le_bytes())?;
        self.inner.write_all(&t)?;
        Ok(self.inner)
    }
}

/// One entry being read. Its bytes must be read (or skipped) before the
/// next entry.
pub struct Entry {
    pub path: String,
    pub compressed: bool,
    /// Stored length.
    pub len: u64,
}

/// Reads entries back, checking each one's hash.
pub struct EntryReader<R: Read> {
    inner: R,
    finished: bool,
    count: u64,
}

impl<R: Read> EntryReader<R> {
    pub fn new(inner: R) -> Self {
        EntryReader {
            inner,
            finished: false,
            count: 0,
        }
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        self.inner.read_exact(buf).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                BackupError::Integrity("the archive is cut short".into())
            } else {
                classify(e)
            }
        })
    }

    /// The next entry, or `None` after the end marker.
    pub fn next_entry(&mut self) -> Result<Option<Entry>> {
        if self.finished {
            return Ok(None);
        }
        let mut kind = [0u8; 1];
        self.read_exact(&mut kind)?;
        match kind[0] {
            END => {
                let mut len = [0u8; 4];
                self.read_exact(&mut len)?;
                let len = u32::from_le_bytes(len);
                if len > 4096 {
                    return Err(BackupError::Integrity("bad end marker".into()));
                }
                let mut t = vec![0u8; len as usize];
                self.read_exact(&mut t)?;
                let trailer: serde_json::Value = serde_json::from_slice(&t)
                    .map_err(|_| BackupError::Integrity("bad end marker".into()))?;
                if trailer["entries"].as_u64() != Some(self.count) {
                    return Err(BackupError::Integrity("entries are missing".into()));
                }
                // The stream must end here too (the decrypting reader
                // checks that nothing follows its last chunk).
                let mut extra = [0u8; 1];
                if self.inner.read(&mut extra).map_err(classify)? != 0 {
                    return Err(BackupError::Integrity("data after the end marker".into()));
                }
                self.finished = true;
                Ok(None)
            }
            ENTRY_RAW | ENTRY_ZSTD => {
                let mut plen = [0u8; 2];
                self.read_exact(&mut plen)?;
                let plen = u16::from_le_bytes(plen) as usize;
                if plen == 0 || plen > MAX_PATH {
                    return Err(BackupError::Integrity("bad entry".into()));
                }
                let mut p = vec![0u8; plen];
                self.read_exact(&mut p)?;
                let path = String::from_utf8(p)
                    .map_err(|_| BackupError::Integrity("bad entry name".into()))?;
                check_path(&path)?;
                let mut len = [0u8; 8];
                self.read_exact(&mut len)?;
                self.count += 1;
                Ok(Some(Entry {
                    path,
                    compressed: kind[0] == ENTRY_ZSTD,
                    len: u64::from_le_bytes(len),
                }))
            }
            _ => Err(BackupError::Integrity("bad entry".into())),
        }
    }

    /// Copies the current entry's stored bytes to `out` and checks them.
    pub fn copy_to<W: Write>(&mut self, e: &Entry, out: &mut W) -> Result<()> {
        let mut h = Sha256::new();
        let mut left = e.len;
        let mut buf = vec![0u8; 64 * 1024];
        while left > 0 {
            let n = (buf.len() as u64).min(left) as usize;
            self.read_exact(&mut buf[..n])?;
            h.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            left -= n as u64;
        }
        let mut want = [0u8; 32];
        self.read_exact(&mut want)?;
        if h.finalize().as_slice() != want {
            return Err(BackupError::Integrity(format!("{} is damaged", e.path)));
        }
        Ok(())
    }

    /// Reads the current entry into memory, uncompressed. For small
    /// entries only.
    pub fn read_all(&mut self, e: &Entry, limit: u64) -> Result<Vec<u8>> {
        if e.len > limit {
            return Err(BackupError::Integrity(format!("{} is too large", e.path)));
        }
        let mut v = Vec::with_capacity(e.len as usize);
        self.copy_to(e, &mut v)?;
        if e.compressed {
            let mut out = Vec::new();
            zstd::stream::read::Decoder::new(&v[..])?
                .take(limit * 64)
                .read_to_end(&mut out)?;
            return Ok(out);
        }
        Ok(v)
    }

    /// Skips the current entry, still checking it.
    pub fn skip(&mut self, e: &Entry) -> Result<()> {
        self.copy_to(e, &mut io::sink())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(pass: &[u8], entries: &[(&str, Vec<u8>, bool)]) -> Vec<u8> {
        let (w, _) = EncryptWriter::new(
            Vec::new(),
            pass,
            Kind::Full,
            &new_id().unwrap(),
            None,
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
        let mut ew = EntryWriter::new(w);
        for (p, d, z) in entries {
            ew.add_bytes(p, d, *z).unwrap();
        }
        ew.finish().unwrap().finish().unwrap().0
    }

    fn read_back(pass: &[u8], data: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
        let (r, _) = DecryptReader::new(data, pass)?;
        let mut er = EntryReader::new(r);
        let mut out = Vec::new();
        while let Some(e) = er.next_entry()? {
            let d = er.read_all(&e, 1 << 30)?;
            out.push((e.path, d));
        }
        Ok(out)
    }

    #[test]
    fn round_trip_large_and_small() {
        let big: Vec<u8> = (0..(3 * CHUNK + 123)).map(|i| (i % 251) as u8).collect();
        let data = archive(
            b"correct horse",
            &[
                ("db/rexmail.db", big.clone(), true),
                ("blobs/ab/cd", b"x".to_vec(), false),
                ("empty", vec![], false),
            ],
        );
        // The passphrase and contents don't show in the file.
        assert!(!data.windows(13).any(|w| w == b"correct horse"));
        let got = read_back(b"correct horse", &data).unwrap();
        assert_eq!(got[0], ("db/rexmail.db".into(), big));
        assert_eq!(got[1].1, b"x");
        assert_eq!(got[2].1, b"");
    }

    #[test]
    fn rejects_wrong_key_and_tampering() {
        let big: Vec<u8> = vec![7u8; 2 * CHUNK + 10];
        let data = archive(b"pw", &[("a", big, false)]);
        assert!(matches!(
            read_back(b"other", &data),
            Err(BackupError::Passphrase)
        ));
        // A flipped bit anywhere in the body.
        for at in [60usize, CHUNK, data.len() - 5] {
            let mut bad = data.clone();
            bad[at] ^= 1;
            assert!(read_back(b"pw", &bad).is_err(), "flip at {at}");
        }
        // Cut short at a chunk boundary, or anywhere.
        let (_, hdr_len) = {
            let mut r = &data[..];
            let (h, _) = read_header(&mut r).unwrap();
            (h, data.len() - r.len())
        };
        let first_chunk_end = hdr_len + 4 + CHUNK + TAG;
        assert!(matches!(
            read_back(b"pw", &data[..first_chunk_end]),
            Err(BackupError::Integrity(_))
        ));
        assert!(read_back(b"pw", &data[..data.len() - 1]).is_err());
        // Something added at the end.
        let mut longer = data.clone();
        longer.push(0);
        assert!(read_back(b"pw", &longer).is_err());
        // A changed header (here, the parent) breaks every chunk.
        let mut r = &data[..];
        let (mut h, _) = read_header(&mut r).unwrap();
        h.parent = Some("0".repeat(32));
        let json = serde_json::to_vec(&h).unwrap();
        let mut forged = MAGIC.to_vec();
        forged.extend_from_slice(&(json.len() as u32).to_le_bytes());
        forged.extend_from_slice(&json);
        forged.extend_from_slice(r);
        assert!(read_back(b"pw", &forged).is_err());
        // Not an archive at all.
        assert!(matches!(
            read_back(b"pw", b"hello world, not a backup"),
            Err(BackupError::Format(_))
        ));
    }

    #[test]
    fn paths_are_checked() {
        for ok in [
            "db/rexmail.db",
            "blobs/ab/0123",
            "files/acme/account.json",
            "config/rexmail.toml",
        ] {
            assert!(check_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a//b",
            "a/./b",
            "a\\b",
            "a b",
            "a/",
            "x/\u{0}",
            "ü",
        ] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
        // A writer refuses them too, so they can't get into an archive.
        let (w, _) = EncryptWriter::new(
            Vec::new(),
            b"p",
            Kind::Full,
            &new_id().unwrap(),
            None,
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
        let mut ew = EntryWriter::new(w);
        assert!(ew.add_bytes("../evil", b"x", false).is_err());
    }

    #[test]
    fn reader_refuses_unsafe_paths_written_by_hand() {
        // Build an archive whose entry path skips the writer's check.
        let (w, _) = EncryptWriter::new(
            Vec::new(),
            b"p",
            Kind::Full,
            &new_id().unwrap(),
            None,
            KdfParams::insecure_for_tests(),
        )
        .unwrap();
        let mut w = w;
        let path = b"../../etc/cron.d/x";
        w.write_all(b"F").unwrap();
        w.write_all(&(path.len() as u16).to_le_bytes()).unwrap();
        w.write_all(path).unwrap();
        w.write_all(&1u64.to_le_bytes()).unwrap();
        w.write_all(b"x").unwrap();
        w.write_all(&Sha256::digest(b"x")).unwrap();
        let data = w.finish().unwrap().0;
        let err = read_back(b"p", &data).unwrap_err();
        assert!(matches!(err, BackupError::Integrity(_)), "{err:?}");
    }
}

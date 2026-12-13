//! Making archives.
//!
//! A server archive holds, in this order:
//! - `manifest.json`: what it is and where it came from;
//! - `db/<name>.db`: a consistent copy of every database in the data
//!   directory (the store, sync jobs, backup settings...), compressed;
//! - `files/...`: the other files of the data directory: the vault key,
//!   ACME account and certificates;
//! - `config/rexmail.toml`: the config file, when known;
//! - `blobs/xx/...`: the message files the store points at, as stored
//!   (already compressed). An incremental archive leaves out those its
//!   chain already has;
//! - `report.json`: message files that disappeared while the backup ran
//!   (deleted meanwhile), so restores can leave them out cleanly.
//!
//! A mailbox or domain archive holds `manifest.json`, `export.json` (see
//! [`crate::export`]) and the message files it points at.

use crate::{
    error::{BackupError, Result},
    export::{self, Export, Scope},
    format::{EncryptWriter, EntryWriter, KdfParams, Kind, new_id},
    schema,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

/// Files in the data directory that are never backed up as files.
const SKIP_SUFFIXES: &[&str] = &[
    ".db",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".partial",
    ".tmp",
];
/// Largest plain file copied from the data directory.
const MAX_FILE: u64 = 64 * 1024 * 1024;
/// Work directory for backups and restores, inside the data directory.
pub const WORK_DIR: &str = ".backup-work";

/// What an archive says about itself, inside the encryption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub id: String,
    pub kind: Kind,
    #[serde(default)]
    pub parent: Option<String>,
    pub created_at: i64,
    pub hostname: String,
    pub rexmail_version: String,
    pub schema_version: i64,
    #[serde(default)]
    pub databases: Vec<String>,
    /// Message files in this archive.
    pub blobs: u64,
    /// Message files the backed-up data points at, here or in the chain.
    pub blobs_total: u64,
    pub messages: u64,
    #[serde(default)]
    pub accounts: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// Messages a backup couldn't find, written at the end of the archive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    #[serde(default)]
    pub missing_blobs: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// What making an archive produced.
#[derive(Debug, Clone)]
pub struct Written {
    pub manifest: Manifest,
    pub size: u64,
    /// SHA-256 of the whole archive file, to check copies later.
    pub sha256: String,
    /// Message files this archive holds.
    pub blobs: Vec<String>,
    pub warnings: Vec<String>,
}

/// Counts and hashes everything written through it.
struct Hashing<W: Write> {
    inner: W,
    hash: Sha256,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(b)?;
        self.hash.update(&b[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The path of a message file in the data directory.
pub fn blob_path(data_dir: &Path, id: &str) -> PathBuf {
    data_dir.join("blobs").join(&id[..2]).join(&id[2..])
}

/// Entry name of a message file.
pub fn blob_entry(id: &str) -> String {
    format!("blobs/{}/{}", &id[..2], &id[2..])
}

/// The blob id an entry name stands for.
pub fn entry_blob(path: &str) -> Option<String> {
    let rest = path.strip_prefix("blobs/")?;
    let (a, b) = rest.split_once('/')?;
    let id = format!("{a}{b}");
    (a.len() == 2 && schema::is_blob_id(&id)).then_some(id)
}

/// A new, empty, private work directory.
pub fn work_dir(data_dir: &Path, name: &str) -> Result<PathBuf> {
    let base = data_dir.join(WORK_DIR);
    fs::create_dir_all(&base)?;
    private_dir(&base)?;
    let dir = base.join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    private_dir(&dir)?;
    Ok(dir)
}

pub fn private_dir(p: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    }
    let _ = p;
    Ok(())
}

/// Creates a new file only the owner can read.
pub fn create_private(path: &Path) -> io::Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// How to back up a whole server.
pub struct ServerSource<'a> {
    pub data_dir: &'a Path,
    pub config_file: Option<&'a Path>,
    /// Directories inside the data directory to leave out (a local backup
    /// folder there, for instance).
    pub exclude: Vec<PathBuf>,
    pub hostname: String,
}

/// An archive being written: entries, encrypted, hashed, to a file.
type Out = EntryWriter<EncryptWriter<Hashing<io::BufWriter<fs::File>>>>;

/// Opens the archive file and its encryption.
fn begin(
    out: &Path,
    passphrase: &[u8],
    kind: Kind,
    parent: Option<&str>,
    kdf: KdfParams,
) -> Result<(Out, String)> {
    let id = new_id()?;
    let f = create_private(out)?;
    let hashing = Hashing {
        inner: io::BufWriter::with_capacity(1 << 20, f),
        hash: Sha256::new(),
    };
    let (enc, _) = EncryptWriter::new(hashing, passphrase, kind, &id, parent, kdf)?;
    Ok((EntryWriter::new(enc), id))
}

fn end(w: Out) -> Result<(u64, String)> {
    let enc = w.finish()?;
    let (hashing, size) = enc.finish()?;
    let sha = hex::encode(hashing.hash.finalize());
    let f = hashing
        .inner
        .into_inner()
        .map_err(|e| BackupError::Io(e.into_error()))?;
    f.sync_all()?;
    Ok((size, sha))
}

fn json(v: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| BackupError::Format(e.to_string()))
}

/// Backs up a whole server into `out`. With `parent`, only message files
/// for which `in_chain` is false are included (an incremental backup).
pub fn write_server(
    src: &ServerSource<'_>,
    out: &Path,
    passphrase: &[u8],
    kdf: KdfParams,
    parent: Option<&str>,
    in_chain: &dyn Fn(&str) -> bool,
) -> Result<Written> {
    let kind = if parent.is_some() {
        Kind::Incremental
    } else {
        Kind::Full
    };
    let work = work_dir(src.data_dir, &format!("snap-{}", new_id()?))?;
    let res = write_server_in(src, out, passphrase, kdf, parent, in_chain, kind, &work);
    let _ = fs::remove_dir_all(&work);
    if res.is_err() {
        let _ = fs::remove_file(out);
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn write_server_in(
    src: &ServerSource<'_>,
    out: &Path,
    passphrase: &[u8],
    kdf: KdfParams,
    parent: Option<&str>,
    in_chain: &dyn Fn(&str) -> bool,
    kind: Kind,
    work: &Path,
) -> Result<Written> {
    let data = src.data_dir;
    if !data.join("rexmail.db").exists() {
        return Err(BackupError::NotFound(format!(
            "no rexmail data in {}",
            data.display()
        )));
    }
    // 1. Consistent copies of every database.
    let mut dbs = Vec::new();
    for e in fs::read_dir(data)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".db")
            && e.file_type()?.is_file()
            && crate::format::check_path(&name).is_ok()
        {
            dbs.push(name);
        }
    }
    dbs.sort();
    for name in &dbs {
        schema::snapshot(&data.join(name), &work.join(name))?;
    }
    let (referenced, messages, version) = {
        let conn = rusqlite::Connection::open(work.join("rexmail.db"))?;
        let messages: i64 = conn
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
            .unwrap_or(0);
        (
            schema::referenced_blobs(&conn)?,
            messages as u64,
            schema::version(&conn)?,
        )
    };
    let to_add: Vec<&String> = referenced.iter().filter(|b| !in_chain(b)).collect();

    let (mut w, id) = begin(out, passphrase, kind, parent, kdf)?;
    let manifest = Manifest {
        id: id.clone(),
        kind,
        parent: parent.map(str::to_owned),
        created_at: rexmail_store::now(),
        hostname: src.hostname.clone(),
        rexmail_version: env!("CARGO_PKG_VERSION").into(),
        schema_version: version,
        databases: dbs.clone(),
        blobs: to_add.len() as u64,
        blobs_total: referenced.len() as u64,
        messages,
        accounts: Vec::new(),
        domains: Vec::new(),
    };
    w.add_bytes("manifest.json", &json(&manifest)?, false)?;
    for name in &dbs {
        let p = work.join(name);
        // Compressed through a stream: databases can be large.
        let z = work.join(format!("{name}.zst"));
        {
            let mut zf = create_private(&z)?;
            zstd::stream::copy_encode(fs::File::open(&p)?, &mut zf, 3)?;
            zf.sync_all()?;
        }
        let zlen = fs::metadata(&z)?.len();
        w.add_zstd(&format!("db/{name}"), zlen, fs::File::open(&z)?)?;
        let _ = fs::remove_file(&z);
    }

    // 2. The other files of the data directory.
    let mut report = Report::default();
    let mut skip_dirs: Vec<PathBuf> = vec![data.join("blobs"), data.join(WORK_DIR)];
    skip_dirs.extend(src.exclude.iter().cloned());
    let mut stack = vec![data.to_path_buf()];
    let mut files = Vec::new();
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let ft = e.file_type()?;
            if ft.is_symlink() {
                report
                    .warnings
                    .push(format!("left out the link {}", p.display()));
                continue;
            }
            if ft.is_dir() {
                if !skip_dirs.iter().any(|s| s == &p)
                    && !name.starts_with(".before-restore")
                    && !name.starts_with(".restore")
                {
                    stack.push(p);
                }
                continue;
            }
            if !ft.is_file() || (dir == data && SKIP_SUFFIXES.iter().any(|s| name.ends_with(s))) {
                continue;
            }
            let Ok(rel) = p.strip_prefix(data) else {
                continue;
            };
            let rel = rel.to_string_lossy().replace('\\', "/");
            let entry = format!("files/{rel}");
            if crate::format::check_path(&entry).is_err() {
                report
                    .warnings
                    .push(format!("left out {rel}: its name has unusual characters"));
                continue;
            }
            let len = e.metadata()?.len();
            if len > MAX_FILE {
                report
                    .warnings
                    .push(format!("left out {rel}: larger than 64 MB"));
                continue;
            }
            files.push((entry, p, len));
        }
    }
    files.sort();
    for (entry, p, len) in files {
        let f = match fs::File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        w.add(&entry, len, f, false)?;
    }
    if let Some(cfg) = src.config_file.filter(|c| c.is_file()) {
        let raw = fs::read(cfg)?;
        w.add_bytes("config/rexmail.toml", &raw, false)?;
    }

    // 3. Message files, as stored.
    let mut added = Vec::with_capacity(to_add.len());
    for b in to_add {
        let p = blob_path(data, b);
        let f = match fs::File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                report.missing_blobs.push(b.clone());
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let len = f.metadata()?.len();
        w.add(&blob_entry(b), len, f, false)?;
        added.push(b.clone());
    }
    if !report.missing_blobs.is_empty() {
        report.warnings.push(format!(
            "{} messages were deleted while the backup ran and are left out",
            report.missing_blobs.len()
        ));
    }
    w.add_bytes("report.json", &json(&report)?, false)?;
    let (size, sha256) = end(w)?;
    Ok(Written {
        manifest,
        size,
        sha256,
        blobs: added,
        warnings: report.warnings,
    })
}

/// Backs up some accounts or a domain from a live store into `out`.
pub fn write_items(
    data_dir: &Path,
    scope: &Scope,
    out: &Path,
    passphrase: &[u8],
    kdf: KdfParams,
    hostname: &str,
) -> Result<Written> {
    let mut conn = rusqlite::Connection::open(data_dir.join("rexmail.db"))?;
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    let mut e = export::export(&mut conn, scope)?;
    export::add_dav(&mut e, data_dir)?;
    let res = write_export(
        &e,
        |id| Ok(fs::File::open(blob_path(data_dir, id)).ok()),
        scope,
        out,
        passphrase,
        kdf,
        hostname,
    );
    if res.is_err() {
        let _ = fs::remove_file(out);
    }
    res
}

/// Writes an [`Export`] and its message files.
pub fn write_export(
    e: &Export,
    open_blob: impl Fn(&str) -> Result<Option<fs::File>>,
    scope: &Scope,
    out: &Path,
    passphrase: &[u8],
    kdf: KdfParams,
    hostname: &str,
) -> Result<Written> {
    let kind = match scope {
        Scope::Accounts(_) => Kind::Account,
        Scope::Domain(_) => Kind::Domain,
    };
    let blobs: BTreeSet<String> = export::blobs_of(e);
    let messages = e
        .accounts
        .iter()
        .filter_map(|a| a.tables.get("messages"))
        .map(|r| r.rows.len() as u64)
        .sum();
    let (mut w, id) = begin(out, passphrase, kind, None, kdf)?;
    let manifest = Manifest {
        id,
        kind,
        parent: None,
        created_at: rexmail_store::now(),
        hostname: hostname.to_owned(),
        rexmail_version: env!("CARGO_PKG_VERSION").into(),
        schema_version: e.schema_version,
        databases: Vec::new(),
        blobs: blobs.len() as u64,
        blobs_total: blobs.len() as u64,
        messages,
        accounts: e.accounts.iter().map(|a| a.address.clone()).collect(),
        domains: e.domains.iter().map(|d| d.name.clone()).collect(),
    };
    w.add_bytes("manifest.json", &json(&manifest)?, false)?;
    w.add_bytes("export.json", &json(e)?, true)?;
    let mut report = Report::default();
    let mut added = Vec::new();
    for b in &blobs {
        match open_blob(b)? {
            Some(f) => {
                let len = f.metadata()?.len();
                w.add(&blob_entry(b), len, f, false)?;
                added.push(b.clone());
            }
            None => report.missing_blobs.push(b.clone()),
        }
    }
    if !report.missing_blobs.is_empty() {
        report.warnings.push(format!(
            "{} messages were deleted while the backup ran and are left out",
            report.missing_blobs.len()
        ));
    }
    w.add_bytes("report.json", &json(&report)?, false)?;
    let (size, sha256) = end(w)?;
    Ok(Written {
        manifest,
        size,
        sha256,
        blobs: added,
        warnings: report.warnings,
    })
}

/// The file name for a new archive.
pub fn archive_name(kind: Kind, id: &str, at: i64) -> String {
    let days = at.div_euclid(86_400);
    let secs = at.rem_euclid(86_400);
    let (y, m, d) = rexmail_store::time::civil_from_days(days);
    format!(
        "rexmail-{y:04}{m:02}{d:02}-{:02}{:02}{:02}-{}-{id}.rxb",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
        kind.as_str()
    )
}

/// The archive id in a file name made by [`archive_name`].
pub fn id_of_name(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(".rxb")?;
    let id = stem.rsplit('-').next()?;
    (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let id = "0123456789abcdef0123456789abcdef";
        let n = archive_name(Kind::Incremental, id, 1_800_000_000);
        assert_eq!(n, format!("rexmail-20270115-080000-incremental-{id}.rxb"));
        assert_eq!(id_of_name(&n), Some(id));
        assert_eq!(id_of_name("other.rxb"), None);
        let b = "ab".repeat(32);
        assert_eq!(entry_blob(&blob_entry(&b)), Some(b));
        assert_eq!(entry_blob("blobs/zz/x"), None);
    }
}

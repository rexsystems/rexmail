//! Reading archives back: checking them, restoring a whole server into an
//! empty data directory (a new machine, or after a disaster), and putting
//! single mailboxes or domains back into a running server.
//!
//! Everything read is checked: the encryption authenticates every chunk,
//! every entry has a SHA-256, every message file must decompress to the
//! content its name promises, and restored databases must pass SQLite's
//! own check. Paths come only from validated entry names and are written
//! under a fresh work directory first; nothing is moved into place until
//! all of it has been read and checked.

use crate::{
    archive::{self, Manifest, Report, create_private, entry_blob, private_dir, work_dir},
    error::{BackupError, Result},
    export::{self, Export, ImportReport, Mode, Scope},
    format::{DecryptReader, Entry, EntryReader, Header, Kind, read_header},
    schema,
};
use rexmail_store::Store;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

/// Largest manifest, report or export accepted, uncompressed.
const MAX_JSON: u64 = 4 << 30;

pub fn header_of(path: &Path) -> Result<Header> {
    let mut f = io::BufReader::new(fs::File::open(path)?);
    Ok(read_header(&mut f)?.0)
}

/// The archives a restore from `newest` needs, newest first: for an
/// incremental backup, its parents down to the full one.
pub fn chain(
    newest: &Path,
    find: &dyn Fn(&str) -> Result<Option<PathBuf>>,
) -> Result<Vec<(PathBuf, Header)>> {
    let mut out: Vec<(PathBuf, Header)> = Vec::new();
    let mut path = newest.to_path_buf();
    loop {
        let h = header_of(&path)?;
        if out.iter().any(|(_, x)| x.id == h.id) || out.len() > 1000 {
            return Err(BackupError::Integrity("the archives form a loop".into()));
        }
        if let Some((_, child)) = out.last()
            && child.parent.as_deref() != Some(h.id.as_str())
        {
            return Err(BackupError::Integrity(
                "an archive in the chain is not the one expected".into(),
            ));
        }
        let parent = h.parent.clone();
        let kind = h.kind;
        out.push((path, h));
        match (kind, parent) {
            (Kind::Incremental, Some(p)) => {
                path = find(&p)?.ok_or_else(|| {
                    BackupError::NotFound(format!(
                        "the archive {p} that this incremental backup builds on"
                    ))
                })?;
            }
            (Kind::Incremental, None) => {
                return Err(BackupError::Format(
                    "an incremental backup without a parent".into(),
                ));
            }
            _ => return Ok(out),
        }
    }
}

/// Finds archives by id in a folder, by name first, then by header.
pub fn find_in_dir(dir: &Path) -> impl Fn(&str) -> Result<Option<PathBuf>> + '_ {
    move |id: &str| {
        let mut others = Vec::new();
        for e in fs::read_dir(dir)? {
            let p = e?.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".rxb") {
                continue;
            }
            if archive::id_of_name(name) == Some(id) {
                return Ok(Some(p));
            }
            others.push(p);
        }
        for p in others {
            if header_of(&p).is_ok_and(|h| h.id == id) {
                return Ok(Some(p));
            }
        }
        Ok(None)
    }
}

struct HashW(Sha256);

impl Write for HashW {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.update(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The SHA-256 of a whole file, in hex.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut h = HashW(Sha256::new());
    io::copy(&mut fs::File::open(path)?, &mut h)?;
    Ok(hex::encode(h.0.finalize()))
}

/// Checks that stored (compressed) message bytes hold the message `id`.
fn check_blob(stored: impl Read, id: &str) -> Result<()> {
    let mut h = HashW(Sha256::new());
    let mut dec = zstd::stream::read::Decoder::new(stored)
        .map_err(|_| BackupError::Integrity(format!("message {id} is damaged")))?;
    io::copy(&mut dec, &mut h)
        .map_err(|_| BackupError::Integrity(format!("message {id} is damaged")))?;
    if hex::encode(h.0.finalize()) != id {
        return Err(BackupError::Integrity(format!(
            "message {id} doesn't match its name"
        )));
    }
    Ok(())
}

struct Reading {
    entries: EntryReader<DecryptReader<io::BufReader<fs::File>>>,
    header: Header,
}

fn open(path: &Path, passphrase: &[u8]) -> Result<Reading> {
    let f = io::BufReader::with_capacity(1 << 20, fs::File::open(path)?);
    let (r, header) = DecryptReader::new(f, passphrase)?;
    Ok(Reading {
        entries: EntryReader::new(r),
        header,
    })
}

fn parse<T: serde::de::DeserializeOwned>(r: &mut Reading, e: &Entry) -> Result<T> {
    let raw = r.entries.read_all(e, MAX_JSON)?;
    serde_json::from_slice(&raw).map_err(|err| BackupError::Integrity(format!("{}: {err}", e.path)))
}

/// What a check of an archive found.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub header: Header,
    pub manifest: Option<Manifest>,
    pub entries: u64,
    pub blobs: u64,
    pub bytes: u64,
    pub report: Report,
}

/// Reads a whole archive and checks everything in it, message files and
/// databases included.
pub fn verify(path: &Path, passphrase: &[u8], work: &Path) -> Result<VerifyReport> {
    let mut r = open(path, passphrase)?;
    let mut rep = VerifyReport {
        header: r.header.clone(),
        manifest: None,
        entries: 0,
        blobs: 0,
        bytes: 0,
        report: Report::default(),
    };
    while let Some(e) = r.entries.next_entry()? {
        rep.entries += 1;
        rep.bytes += e.len;
        if e.path == "manifest.json" {
            let m: Manifest = parse(&mut r, &e)?;
            if m.id != r.header.id || m.kind != r.header.kind {
                return Err(BackupError::Integrity(
                    "the manifest doesn't match the archive".into(),
                ));
            }
            rep.manifest = Some(m);
        } else if e.path == "report.json" {
            rep.report = parse(&mut r, &e)?;
        } else if let Some(id) = entry_blob(&e.path) {
            let mut buf = Vec::with_capacity(e.len as usize);
            r.entries.copy_to(&e, &mut buf)?;
            check_blob(&buf[..], &id)?;
            rep.blobs += 1;
        } else if let Some(name) = e.path.strip_prefix("db/") {
            let p = work.join(format!("verify-{name}"));
            let _ = fs::remove_file(&p);
            {
                let mut f = create_private(&p)?;
                extract(&mut r.entries, &e, &mut f)?;
            }
            let res = schema::integrity_check(&p);
            let _ = fs::remove_file(&p);
            res?;
        } else {
            r.entries.skip(&e)?;
        }
    }
    if rep.manifest.is_none() {
        return Err(BackupError::Integrity("the archive has no manifest".into()));
    }
    Ok(rep)
}

/// Writes an entry's content, uncompressed, to `out`.
fn extract<W: Write>(
    r: &mut EntryReader<DecryptReader<io::BufReader<fs::File>>>,
    e: &Entry,
    out: &mut W,
) -> Result<()> {
    if e.compressed {
        // Decompress while reading: write the stored bytes into a decoder.
        let mut dec = zstd::stream::write::Decoder::new(out)?;
        r.copy_to(e, &mut dec)?;
        dec.flush()?;
    } else {
        r.copy_to(e, out)?;
    }
    Ok(())
}

/// Writes a file from an entry under `root`, at the entry's (checked)
/// relative path, creating its folders.
fn write_under(
    root: &Path,
    rel: &str,
    r: &mut EntryReader<DecryptReader<io::BufReader<fs::File>>>,
    e: &Entry,
) -> Result<PathBuf> {
    crate::format::check_path(rel)?;
    let mut p = root.to_path_buf();
    let parts: Vec<&str> = rel.split('/').collect();
    for part in &parts[..parts.len() - 1] {
        p.push(part);
        if !p.exists() {
            fs::create_dir(&p)?;
            private_dir(&p)?;
        }
    }
    p.push(parts[parts.len() - 1]);
    let mut f = create_private(&p)?;
    extract(r, e, &mut f)?;
    f.sync_all()?;
    Ok(p)
}

/// How to restore a whole server.
#[derive(Debug, Clone, Default)]
pub struct ServerOptions {
    /// Move what is in the data directory aside instead of refusing.
    pub force: bool,
    /// Where to write the backed-up config file, if anywhere.
    pub config_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerReport {
    pub manifest: Manifest,
    pub archives: usize,
    pub databases: Vec<String>,
    pub files: u64,
    pub blobs: u64,
    pub moved_aside: Option<PathBuf>,
    pub config_written: Option<PathBuf>,
    pub warnings: Vec<String>,
}

fn has_data(dir: &Path) -> Result<bool> {
    if !dir.exists() {
        return Ok(false);
    }
    for e in fs::read_dir(dir)? {
        let n = e?.file_name().to_string_lossy().into_owned();
        if n != "lost+found" && n != archive::WORK_DIR && !n.starts_with(".before-restore") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Restores a whole server into `data_dir`, which must be empty unless
/// `force` is set (then its contents are moved into a
/// `.before-restore-<time>` folder inside it). The server must not be
/// running.
pub fn restore_server(
    chain: &[(PathBuf, Header)],
    passphrase: &[u8],
    data_dir: &Path,
    opts: &ServerOptions,
) -> Result<ServerReport> {
    let (newest, head) = chain
        .first()
        .ok_or_else(|| BackupError::Invalid("no archive given".into()))?;
    if !head.kind.is_server() {
        return Err(BackupError::Invalid(
            "this is a mailbox or domain backup; restore it into a running server instead".into(),
        ));
    }
    if chain.last().map(|(_, h)| h.kind) != Some(Kind::Full) {
        return Err(BackupError::Integrity(
            "the chain doesn't start with a full backup".into(),
        ));
    }
    fs::create_dir_all(data_dir)?;
    let mut moved_aside = None;
    if has_data(data_dir)? {
        if !opts.force {
            return Err(BackupError::Conflict(format!(
                "{} already holds data; stop the server and restore with --force to move it aside",
                data_dir.display()
            )));
        }
        let aside = data_dir.join(format!(".before-restore-{}", rexmail_store::now()));
        fs::create_dir(&aside)?;
        private_dir(&aside)?;
        for e in fs::read_dir(data_dir)? {
            let e = e?;
            let n = e.file_name().to_string_lossy().into_owned();
            if n == "lost+found" || n.starts_with(".before-restore") {
                continue;
            }
            fs::rename(e.path(), aside.join(&n))?;
        }
        moved_aside = Some(aside);
    }
    let staging = work_dir(data_dir, &format!("restore-{}", head.id))?;
    let res = restore_server_in(chain, newest, passphrase, data_dir, &staging, opts);
    let _ = fs::remove_dir_all(&staging);
    let _ = fs::remove_dir(data_dir.join(archive::WORK_DIR));
    res.map(|mut r| {
        r.moved_aside = moved_aside;
        r
    })
}

fn restore_server_in(
    chain: &[(PathBuf, Header)],
    newest: &Path,
    passphrase: &[u8],
    data_dir: &Path,
    staging: &Path,
    opts: &ServerOptions,
) -> Result<ServerReport> {
    for d in ["db", "files", "blobs", "config"] {
        fs::create_dir(staging.join(d))?;
    }
    let mut manifest = None;
    let mut report = Report::default();
    let mut databases = Vec::new();
    let mut files = 0u64;
    let mut have: BTreeSet<String> = BTreeSet::new();
    let mut needed: Option<BTreeSet<String>> = None;
    let mut warnings = Vec::new();

    let blob_needed = |needed: &mut Option<BTreeSet<String>>, staging: &Path| -> Result<()> {
        if needed.is_none() {
            let db = staging.join("db").join("rexmail.db");
            if !db.exists() {
                return Err(BackupError::Integrity(
                    "the archive has no store database".into(),
                ));
            }
            let conn = rusqlite::Connection::open_with_flags(
                &db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            *needed = Some(schema::referenced_blobs(&conn)?);
        }
        Ok(())
    };

    for (i, (path, h)) in chain.iter().enumerate() {
        let mut r = open(path, passphrase)?;
        if r.header.id != h.id {
            return Err(BackupError::Integrity(format!(
                "{} changed while it was read",
                path.display()
            )));
        }
        while let Some(e) = r.entries.next_entry()? {
            if let Some(id) = entry_blob(&e.path) {
                blob_needed(&mut needed, staging)?;
                let want = needed.as_ref().is_some_and(|n| n.contains(&id)) && !have.contains(&id);
                if !want {
                    r.entries.skip(&e)?;
                    continue;
                }
                let p = write_under(staging, &e.path, &mut r.entries, &e)?;
                check_blob(io::BufReader::new(fs::File::open(&p)?), &id)?;
                have.insert(id);
                continue;
            }
            if i > 0 {
                // From older archives only message files are needed.
                r.entries.skip(&e)?;
                continue;
            }
            match e.path.as_str() {
                "manifest.json" => {
                    let m: Manifest = parse(&mut r, &e)?;
                    if m.id != h.id || m.kind != h.kind {
                        return Err(BackupError::Integrity(
                            "the manifest doesn't match the archive".into(),
                        ));
                    }
                    manifest = Some(m);
                }
                "report.json" => report = parse(&mut r, &e)?,
                "config/rexmail.toml" => {
                    write_under(staging, "config/rexmail.toml", &mut r.entries, &e)?;
                }
                p if p.starts_with("db/") && p.ends_with(".db") && p.matches('/').count() == 1 => {
                    write_under(staging, p, &mut r.entries, &e)?;
                    databases.push(p[3..].to_owned());
                }
                p if p.starts_with("files/") => {
                    write_under(staging, p, &mut r.entries, &e)?;
                    files += 1;
                }
                _ => {
                    warnings.push(format!("skipped an unknown entry {}", e.path));
                    r.entries.skip(&e)?;
                }
            }
        }
        if i == 0 {
            blob_needed(&mut needed, staging)?;
        }
    }
    let _ = newest;
    let manifest =
        manifest.ok_or_else(|| BackupError::Integrity("the archive has no manifest".into()))?;
    let needed = needed.unwrap_or_default();
    let missing: Vec<String> = needed.difference(&have).cloned().collect();
    if !missing.is_empty() {
        let known: BTreeSet<&String> = report.missing_blobs.iter().collect();
        if let Some(m) = missing.iter().find(|m| !known.contains(m)) {
            return Err(BackupError::Integrity(format!(
                "message {m} is missing from the backup chain"
            )));
        }
        // Deleted while the backup ran: leave them out of the database too.
        let conn = rusqlite::Connection::open(staging.join("db").join("rexmail.db"))?;
        let tables = schema::tables(&conn)?;
        for t in schema::blob_tables(&tables) {
            for m in &missing {
                conn.execute(
                    &format!("DELETE FROM {} WHERE blob = ?1", schema::quote(&t)),
                    [m],
                )?;
            }
        }
        warnings.push(format!(
            "{} messages deleted during the backup are left out",
            missing.len()
        ));
    }
    for name in &databases {
        schema::integrity_check(&staging.join("db").join(name))?;
    }

    // All read and checked: move it into place.
    for name in &databases {
        fs::rename(staging.join("db").join(name), data_dir.join(name))?;
    }
    fs::rename(staging.join("blobs"), data_dir.join("blobs"))?;
    fs::create_dir_all(data_dir.join("blobs").join("tmp"))?;
    for e in fs::read_dir(staging.join("files"))? {
        let e = e?;
        let dest = data_dir.join(e.file_name());
        if dest.exists() {
            return Err(BackupError::Conflict(format!(
                "{} already exists",
                dest.display()
            )));
        }
        fs::rename(e.path(), dest)?;
    }
    let mut config_written = None;
    let cfg = staging.join("config").join("rexmail.toml");
    if let Some(out) = &opts.config_out {
        if !cfg.exists() {
            warnings.push("the backup has no config file".into());
        } else if out.exists() {
            warnings.push(format!("kept the existing config file {}", out.display()));
        } else {
            if let Some(dir) = out.parent() {
                fs::create_dir_all(dir)?;
            }
            fs::copy(&cfg, out)?;
            config_written = Some(out.clone());
        }
    }
    Ok(ServerReport {
        manifest,
        archives: chain.len(),
        databases,
        files,
        blobs: have.len() as u64,
        moved_aside: None,
        config_written,
        warnings,
    })
}

/// Restores mailboxes or a domain into a running server, from a mailbox
/// or domain archive or from a whole-server chain. `select` picks what to
/// restore; a server chain needs it.
pub fn restore_items(
    chain: &[(PathBuf, Header)],
    passphrase: &[u8],
    store: &Store,
    data_dir: &Path,
    select: Option<&Scope>,
    mode: Mode,
) -> Result<ImportReport> {
    let (_, head) = chain
        .first()
        .ok_or_else(|| BackupError::Invalid("no archive given".into()))?;
    if head.kind.is_server() && select.is_none() {
        return Err(BackupError::Invalid(
            "choose the mailboxes or the domain to restore".into(),
        ));
    }
    let work = work_dir(data_dir, &format!("items-{}", head.id))?;
    let res = restore_items_in(chain, passphrase, store, data_dir, select, mode, &work);
    let _ = fs::remove_dir_all(&work);
    let _ = fs::remove_dir(data_dir.join(archive::WORK_DIR));
    res
}

fn select_export(e: &mut Export, select: Option<&Scope>) -> Result<Option<Vec<String>>> {
    match select {
        None => Ok(None),
        Some(Scope::Accounts(list)) => {
            let list: Vec<String> = list
                .iter()
                .map(|a| rexmail_store::normalize_address(a))
                .collect::<std::result::Result<_, _>>()?;
            for a in &list {
                if !e.accounts.iter().any(|x| &x.address == a) {
                    return Err(BackupError::NotFound(format!("{a} in this backup")));
                }
            }
            e.accounts.retain(|x| list.contains(&x.address));
            e.domains.clear();
            Ok(Some(list))
        }
        Some(Scope::Domain(d)) => {
            let d = d.trim().to_lowercase();
            if !e.domains.iter().any(|x| x.name == d) {
                return Err(BackupError::NotFound(format!(
                    "the domain {d} in this backup"
                )));
            }
            Ok(None)
        }
    }
}

/// Drops rows pointing at message files that aren't available.
fn drop_missing(e: &mut Export, missing: &BTreeSet<String>) {
    for a in &mut e.accounts {
        for rows in a.tables.values_mut() {
            if let Some(i) = rows.columns.iter().position(|c| c == "blob") {
                rows.rows.retain(|r| {
                    r.get(i)
                        .and_then(|v| v.as_str())
                        .is_none_or(|b| !missing.contains(b))
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn restore_items_in(
    chain: &[(PathBuf, Header)],
    passphrase: &[u8],
    store: &Store,
    data_dir: &Path,
    select: Option<&Scope>,
    mode: Mode,
    work: &Path,
) -> Result<ImportReport> {
    let mut export_data: Option<Export> = None;
    let mut only: Option<Vec<String>> = None;
    let mut needed: BTreeSet<String> = BTreeSet::new();
    let mut have: BTreeSet<String> = BTreeSet::new();
    let mut report = Report::default();
    let mut server_dav = false;

    // Settles what to restore once the data is known, before any message
    // file is written: a conflict is found before anything changes.
    let settle = |mut e: Export| -> Result<(Export, Option<Vec<String>>, BTreeSet<String>)> {
        let o = select_export(&mut e, select)?;
        if mode == Mode::New {
            for a in &e.accounts {
                if store.account_by_address(&a.address)?.is_some() {
                    return Err(BackupError::Conflict(format!(
                        "{} already exists; choose replace or merge",
                        a.address
                    )));
                }
            }
        }
        let n = export::blobs_of(&e);
        Ok((e, o, n))
    };

    for (i, (path, h)) in chain.iter().enumerate() {
        let mut r = open(path, passphrase)?;
        if r.header.id != h.id {
            return Err(BackupError::Integrity(format!(
                "{} changed while it was read",
                path.display()
            )));
        }
        while let Some(e) = r.entries.next_entry()? {
            if let Some(id) = entry_blob(&e.path) {
                if !needed.contains(&id) || have.contains(&id) {
                    r.entries.skip(&e)?;
                    continue;
                }
                let mut stored = Vec::with_capacity(e.len as usize);
                r.entries.copy_to(&e, &mut stored)?;
                let raw = zstd::decode_all(&stored[..])
                    .map_err(|_| BackupError::Integrity(format!("message {id} is damaged")))?;
                let got = store.put_blob(&raw)?;
                if got != id {
                    return Err(BackupError::Integrity(format!(
                        "message {id} doesn't match its name"
                    )));
                }
                have.insert(id);
                continue;
            }
            if i > 0 {
                r.entries.skip(&e)?;
                continue;
            }
            match e.path.as_str() {
                "export.json" if !h.kind.is_server() => {
                    let ex: Export = parse(&mut r, &e)?;
                    let (ex, o, n) = settle(ex)?;
                    export_data = Some(ex);
                    only = o;
                    needed = n;
                }
                "db/rexmail.db" if h.kind.is_server() => {
                    let p = work.join("rexmail.db");
                    {
                        let mut f = create_private(&p)?;
                        extract(&mut r.entries, &e, &mut f)?;
                    }
                    schema::integrity_check(&p)?;
                    let mut conn = rusqlite::Connection::open(&p)?;
                    let scope = select
                        .ok_or_else(|| BackupError::Invalid("choose what to restore".into()))?;
                    let ex = export::export(&mut conn, scope)?;
                    let (ex, o, n) = settle(ex)?;
                    export_data = Some(ex);
                    only = o;
                    needed = n;
                }
                "db/dav.db" if h.kind.is_server() => {
                    let mut f = create_private(&work.join("dav.db"))?;
                    extract(&mut r.entries, &e, &mut f)?;
                    server_dav = true;
                }
                "report.json" => report = parse(&mut r, &e)?,
                _ => r.entries.skip(&e)?,
            }
        }
    }
    let mut ex = export_data
        .ok_or_else(|| BackupError::Integrity("the archive holds no mailbox data".into()))?;
    let missing: BTreeSet<String> = needed.difference(&have).cloned().collect();
    let mut warnings = Vec::new();
    if !missing.is_empty() {
        let known: BTreeSet<&String> = report.missing_blobs.iter().collect();
        if let Some(m) = missing.iter().find(|m| !known.contains(m)) {
            return Err(BackupError::Integrity(format!(
                "message {m} is missing from the backup"
            )));
        }
        drop_missing(&mut ex, &missing);
        warnings.push(format!(
            "{} messages deleted during the backup are left out",
            missing.len()
        ));
    }
    let mut conn = rusqlite::Connection::open(data_dir.join("rexmail.db"))?;
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    if server_dav {
        schema::integrity_check(&work.join("dav.db"))?;
        export::add_dav(&mut ex, work)?;
    }
    let mut rep = export::import(store, &mut conn, &ex, mode, only.as_deref())?;
    drop(conn);
    export::import_dav(store, data_dir, &ex, &mut rep)?;
    rep.warnings.extend(warnings);
    Ok(rep)
}

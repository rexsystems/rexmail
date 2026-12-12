//! The backups of one server: passphrase, storage, schedules, and the
//! operations the panel and the command line start.
//!
//! One backup, check or restore runs at a time. Scheduled whole-server
//! backups are incremental between full ones: each holds the databases
//! and settings in full, but only the messages its chain doesn't have yet.

use crate::{
    archive::{self, Written, work_dir},
    catalog::{ArchiveRow, Catalog, RunRow, Schedule, ScheduleSettings, TargetRow},
    error::{BackupError, Result},
    export::{ImportReport, Mode, Scope},
    format::{Header, KdfParams, Kind},
    restore::{self, VerifyReport},
    s3::S3Config,
    target::{self, Target},
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rexmail_store::Store;
use rexmail_vault::{Secret, Vault};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Notify;

const PASSPHRASE_SETTING: &str = "passphrase";
const PASSPHRASE_PURPOSE: &str = "backup/passphrase";
/// Overrides the stored passphrase (for restores on a new machine).
pub const PASSPHRASE_ENV: &str = "REXMAIL_BACKUP_PASSPHRASE";
/// Shortest passphrase people may choose.
pub const MIN_PASSPHRASE: usize = 12;

fn secret_purpose(target: i64) -> String {
    format!("backup-target/{target}/secret")
}

/// What a backup covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupScope {
    Server,
    Domain(String),
    Account(String),
}

impl BackupScope {
    pub fn parse(s: &str) -> Result<Self> {
        if s == "server" {
            return Ok(BackupScope::Server);
        }
        if let Some(d) = s.strip_prefix("domain:") {
            let d = d.trim().trim_end_matches('.').to_lowercase();
            if d.is_empty() || !d.contains('.') {
                return Err(BackupError::Invalid("enter a domain".into()));
            }
            return Ok(BackupScope::Domain(d));
        }
        if let Some(a) = s.strip_prefix("account:") {
            return Ok(BackupScope::Account(rexmail_store::normalize_address(a)?));
        }
        Err(BackupError::Invalid(
            "back up the server, a domain or an account".into(),
        ))
    }

    pub fn as_string(&self) -> String {
        match self {
            BackupScope::Server => "server".into(),
            BackupScope::Domain(d) => format!("domain:{d}"),
            BackupScope::Account(a) => format!("account:{a}"),
        }
    }

    fn items(&self) -> Option<Scope> {
        match self {
            BackupScope::Server => None,
            BackupScope::Domain(d) => Some(Scope::Domain(d.clone())),
            BackupScope::Account(a) => Some(Scope::Accounts(vec![a.clone()])),
        }
    }
}

/// A new storage place.
#[derive(Debug, Clone)]
pub struct TargetInput {
    pub name: String,
    /// `local` or `s3`.
    pub kind: String,
    pub path: String,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key: String,
    pub secret_key: Secret,
    pub path_style: bool,
}

/// What is running now.
#[derive(Debug, Clone, Serialize)]
pub struct Activity {
    pub action: String,
    pub scope: String,
    pub started_at: i64,
}

/// What a scan of a storage place found.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanReport {
    pub found: usize,
    pub added: usize,
    pub missing: usize,
}

pub struct BackupService {
    store: Store,
    data_dir: PathBuf,
    config_file: Option<PathBuf>,
    hostname: String,
    catalog: Catalog,
    vault: Vault,
    /// Key derivation settings for new archives.
    pub kdf: KdfParams,
    busy: tokio::sync::Mutex<()>,
    activity: Mutex<Option<Activity>>,
    wake: Notify,
}

impl std::fmt::Debug for BackupService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupService")
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

/// Clears the activity when an operation ends, however it ends.
struct Doing<'a>(&'a Mutex<Option<Activity>>);

impl Drop for Doing<'_> {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// A passphrase people can write down: 6 groups of 5 letters and digits
/// without look-alikes, about 147 bits.
pub fn generate_passphrase() -> Result<Secret> {
    const SET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let rng = SystemRandom::new();
    let mut out = String::with_capacity(35);
    let mut b = [0u8; 1];
    let mut n = 0;
    while n < 30 {
        rng.fill(&mut b).map_err(|_| BackupError::Random)?;
        // Rejection sampling keeps every character equally likely.
        if (b[0] as usize) >= 256 - 256 % SET.len() {
            continue;
        }
        if n > 0 && n % 5 == 0 {
            out.push('-');
        }
        out.push(SET[b[0] as usize % SET.len()] as char);
        n += 1;
    }
    Ok(Secret::new(out))
}

impl BackupService {
    pub fn open(
        store: Store,
        data_dir: &Path,
        config_file: Option<PathBuf>,
        hostname: &str,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(BackupService {
            store,
            data_dir: data_dir.to_path_buf(),
            config_file,
            hostname: hostname.to_owned(),
            catalog: Catalog::open_in(data_dir)?,
            vault: Vault::open(data_dir)?,
            kdf: KdfParams::default(),
            busy: tokio::sync::Mutex::new(()),
            activity: Mutex::new(None),
            wake: Notify::new(),
        }))
    }

    /// Like [`BackupService::open`] with other key settings (tests).
    pub fn with_kdf(mut self: Arc<Self>, kdf: KdfParams) -> Arc<Self> {
        if let Some(s) = Arc::get_mut(&mut self) {
            s.kdf = kdf;
        }
        self
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn activity(&self) -> Option<Activity> {
        self.activity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    async fn begin(
        &self,
        action: &str,
        scope: &str,
        wait: bool,
    ) -> Result<(tokio::sync::MutexGuard<'_, ()>, Doing<'_>)> {
        let guard = if wait {
            self.busy.lock().await
        } else {
            self.busy.try_lock().map_err(|_| {
                BackupError::Conflict(
                    "another backup or restore is running; try again when it ends".into(),
                )
            })?
        };
        *self.activity.lock().unwrap_or_else(|e| e.into_inner()) = Some(Activity {
            action: action.into(),
            scope: scope.into(),
            started_at: rexmail_store::now(),
        });
        Ok((guard, Doing(&self.activity)))
    }

    // ----- passphrase -----

    pub fn has_passphrase(&self) -> bool {
        std::env::var(PASSPHRASE_ENV).is_ok_and(|v| !v.is_empty())
            || self
                .catalog
                .setting(PASSPHRASE_SETTING)
                .ok()
                .flatten()
                .is_some()
    }

    /// The passphrase new archives are made with.
    pub fn passphrase(&self) -> Result<Secret> {
        if let Ok(v) = std::env::var(PASSPHRASE_ENV)
            && !v.is_empty()
        {
            return Ok(Secret::new(v));
        }
        let sealed = self
            .catalog
            .setting(PASSPHRASE_SETTING)?
            .ok_or(BackupError::NoPassphrase)?;
        Ok(self.vault.open_secret(PASSPHRASE_PURPOSE, &sealed)?)
    }

    /// Sets the passphrase. Replacing one needs `replace`: archives made
    /// before can then only be opened with the old one.
    pub fn set_passphrase(&self, p: &Secret, replace: bool) -> Result<()> {
        if p.expose().chars().count() < MIN_PASSPHRASE || p.expose().len() > 1024 {
            return Err(BackupError::Invalid(format!(
                "the passphrase needs at least {MIN_PASSPHRASE} characters"
            )));
        }
        if !replace && self.catalog.setting(PASSPHRASE_SETTING)?.is_some() {
            return Err(BackupError::Conflict("a passphrase is already set".into()));
        }
        let sealed = self.vault.seal_secret(PASSPHRASE_PURPOSE, p)?;
        self.catalog.set_setting(PASSPHRASE_SETTING, Some(&sealed))
    }

    /// Makes and stores a new passphrase, to show once.
    pub fn new_passphrase(&self, replace: bool) -> Result<Secret> {
        let p = generate_passphrase()?;
        self.set_passphrase(&p, replace)?;
        Ok(p)
    }

    // ----- storage -----

    pub fn add_target(&self, t: &TargetInput) -> Result<TargetRow> {
        let name = t.name.trim();
        if name.is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
            return Err(BackupError::Invalid("give the storage a name".into()));
        }
        match t.kind.as_str() {
            "local" => {
                let p = PathBuf::from(t.path.trim());
                target::check_local(&p, &self.data_dir)?;
                Target::local(p.clone()).ensure()?;
                self.catalog.add_target(
                    name,
                    "local",
                    &p.to_string_lossy(),
                    "",
                    "",
                    "",
                    "",
                    "",
                    true,
                    |_| Ok(String::new()),
                )
            }
            "s3" => {
                let cfg = target::s3_config(S3Config {
                    endpoint: t.endpoint.trim().to_owned(),
                    region: t.region.trim().to_owned(),
                    bucket: t.bucket.trim().to_owned(),
                    prefix: t.prefix.trim().trim_matches('/').to_owned(),
                    access_key: t.access_key.trim().to_owned(),
                    secret_key: t.secret_key.clone(),
                    path_style: t.path_style,
                })?;
                let vault = self.vault.clone();
                self.catalog.add_target(
                    name,
                    "s3",
                    "",
                    &cfg.endpoint,
                    &cfg.region,
                    &cfg.bucket,
                    &cfg.prefix,
                    &cfg.access_key,
                    cfg.path_style,
                    |id| Ok(vault.seal_secret(&secret_purpose(id), &t.secret_key)?),
                )
            }
            _ => Err(BackupError::Invalid("storage is local or s3".into())),
        }
    }

    pub fn open_target(&self, row: &TargetRow) -> Result<Target> {
        match row.kind.as_str() {
            "local" => Ok(Target::local(PathBuf::from(&row.path))),
            "s3" => Target::s3(S3Config {
                endpoint: row.endpoint.clone(),
                region: row.region.clone(),
                bucket: row.bucket.clone(),
                prefix: row.prefix.clone(),
                access_key: row.access_key.clone(),
                secret_key: self
                    .vault
                    .open_secret(&secret_purpose(row.id), &row.secret_sealed)?,
                path_style: row.path_style,
            }),
            k => Err(BackupError::Invalid(format!("unknown storage kind {k}"))),
        }
    }

    fn target(&self, id: i64) -> Result<(TargetRow, Target)> {
        let row = self
            .catalog
            .target(id)?
            .ok_or_else(|| BackupError::NotFound(format!("storage {id}")))?;
        let t = self.open_target(&row)?;
        Ok((row, t))
    }

    pub async fn test_target(&self, id: i64) -> Result<()> {
        let (_, t) = self.target(id)?;
        let work = work_dir(&self.data_dir, &format!("test-{id}"))?;
        let r = t.test(&work).await;
        let _ = std::fs::remove_dir_all(&work);
        r
    }

    pub fn delete_target(&self, id: i64) -> Result<()> {
        self.catalog.delete_target(id)
    }

    // ----- schedules -----

    fn check_schedule(&self, s: &ScheduleSettings) -> Result<()> {
        self.catalog
            .target(s.target_id)?
            .ok_or_else(|| BackupError::Invalid("pick where the backups go".into()))?;
        let scope = BackupScope::parse(&s.scope)?;
        match &scope {
            BackupScope::Domain(d) if !self.store.is_local_domain(d)? => {
                return Err(BackupError::NotFound(format!("domain {d}")));
            }
            BackupScope::Account(a) if self.store.account_by_address(a)?.is_none() => {
                return Err(BackupError::NotFound(format!("account {a}")));
            }
            _ => {}
        }
        if !matches!(s.every.as_str(), "hourly" | "daily" | "weekly") {
            return Err(BackupError::Invalid("run hourly, daily or weekly".into()));
        }
        if s.at_minute >= 1440 || s.weekday > 6 {
            return Err(BackupError::Invalid("the time is not valid".into()));
        }
        if !(1..=365).contains(&s.keep) || s.full_every > 365 {
            return Err(BackupError::Invalid(
                "keep between 1 and 365 backups".into(),
            ));
        }
        if s.name.len() > 100 {
            return Err(BackupError::Invalid("the name is too long".into()));
        }
        Ok(())
    }

    pub fn add_schedule(&self, s: &ScheduleSettings) -> Result<Schedule> {
        self.check_schedule(s)?;
        let r = self.catalog.add_schedule(s)?;
        self.wake.notify_one();
        Ok(r)
    }

    pub fn update_schedule(&self, id: i64, s: &ScheduleSettings) -> Result<Schedule> {
        self.check_schedule(s)?;
        let r = self.catalog.update_schedule(id, s)?;
        self.wake.notify_one();
        Ok(r)
    }

    pub fn run_schedule_now(&self, id: i64) -> Result<()> {
        self.catalog.request_schedule(id)?;
        self.wake.notify_one();
        Ok(())
    }

    // ----- backing up -----

    /// Local backup folders inside the data directory, to leave out of
    /// whole-server backups.
    fn excluded(&self) -> Vec<PathBuf> {
        self.catalog
            .targets()
            .unwrap_or_default()
            .into_iter()
            .filter(|t| t.kind == "local")
            .map(|t| PathBuf::from(t.path))
            .filter(|p| p.starts_with(&self.data_dir))
            .collect()
    }

    /// Makes an archive of `scope` in the storage `target_id`. A schedule
    /// makes incremental whole-server backups between full ones.
    pub async fn backup(
        self: &Arc<Self>,
        target_id: i64,
        scope: &BackupScope,
        schedule: Option<&Schedule>,
        actor: &str,
    ) -> Result<ArchiveRow> {
        let scope_s = scope.as_string();
        let (_g, _doing) = self.begin("backup", &scope_s, schedule.is_some()).await?;
        let run = self.catalog.start_run(
            schedule.map(|s| s.id),
            "backup",
            &scope_s,
            Some(target_id),
            actor,
        )?;
        let res = self.backup_in(target_id, scope, schedule).await;
        match &res {
            Ok((row, warnings)) => {
                let detail =
                    serde_json::json!({ "warnings": warnings, "size": row.size, "kind": row.kind })
                        .to_string();
                self.catalog
                    .end_run(run, "ok", Some(&row.id), &detail, "")?;
            }
            Err(e) => self
                .catalog
                .end_run(run, "error", None, "", &e.to_string())?,
        }
        res.map(|(row, _)| row)
    }

    async fn backup_in(
        self: &Arc<Self>,
        target_id: i64,
        scope: &BackupScope,
        schedule: Option<&Schedule>,
    ) -> Result<(ArchiveRow, Vec<String>)> {
        let pass = self.passphrase()?;
        let (_, target) = self.target(target_id)?;
        target.ensure()?;

        // An incremental backup builds on the newest archive of the
        // schedule's chain, while that chain is short enough and its
        // newest archive is still there.
        let mut parent: Option<ArchiveRow> = None;
        if let (BackupScope::Server, Some(s)) = (scope, schedule)
            && s.full_every > 0
            && let Some(latest) = self.catalog.schedule_archives(s.id)?.into_iter().next()
            && (latest.kind == "full" || latest.kind == "incremental")
            && latest.target_id == Some(target_id)
        {
            let in_chain = self
                .catalog
                .schedule_archives(s.id)?
                .into_iter()
                .filter(|a| a.chain == latest.chain && a.kind == "incremental")
                .count();
            if (in_chain as u32) < s.full_every
                && target.exists(&latest.name).await.unwrap_or(false)
            {
                parent = Some(latest);
            }
        }
        let chain_blobs: HashSet<String> = match &parent {
            Some(p) => self.catalog.chain_blobs(&p.chain)?,
            None => HashSet::new(),
        };

        let work = work_dir(
            &self.data_dir,
            &format!("backup-{}", crate::format::new_id()?),
        )?;
        let tmp = match target.local_path("x.rxb") {
            Some(p) => p.with_file_name(format!(".rexmail-{}.partial", crate::format::new_id()?)),
            None => work.join("archive.partial"),
        };
        let this = self.clone();
        let scope2 = scope.clone();
        let tmp2 = tmp.clone();
        let parent_id = parent.as_ref().map(|p| p.id.clone());
        let written: Result<Written> = tokio::task::spawn_blocking(move || {
            let pass = pass.expose().as_bytes();
            match scope2.items() {
                None => {
                    let src = archive::ServerSource {
                        data_dir: &this.data_dir,
                        config_file: this.config_file.as_deref(),
                        exclude: this.excluded(),
                        hostname: this.hostname.clone(),
                    };
                    archive::write_server(&src, &tmp2, pass, this.kdf, parent_id.as_deref(), &|b| {
                        chain_blobs.contains(b)
                    })
                }
                Some(items) => archive::write_items(
                    &this.data_dir,
                    &items,
                    &tmp2,
                    pass,
                    this.kdf,
                    &this.hostname,
                ),
            }
        })
        .await
        .map_err(|e| BackupError::Io(std::io::Error::other(e.to_string())))?;
        let written = match written {
            Ok(w) => w,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&work);
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        };
        let m = &written.manifest;
        let name = archive::archive_name(m.kind, &m.id, m.created_at);
        let put = target.put(&name, &tmp).await;
        let _ = std::fs::remove_dir_all(&work);
        if let Err(e) = put {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        let row = ArchiveRow {
            id: m.id.clone(),
            target_id: Some(target_id),
            schedule_id: schedule.map(|s| s.id),
            name,
            kind: m.kind.as_str().into(),
            scope: scope.as_string(),
            parent: m.parent.clone(),
            chain: parent
                .as_ref()
                .map(|p| p.chain.clone())
                .unwrap_or_else(|| m.id.clone()),
            created_at: m.created_at,
            size: written.size,
            sha256: written.sha256.clone(),
            blobs: written.blobs.len() as u64,
            messages: m.messages,
            status: "ok".into(),
            verified_at: 0,
            note: String::new(),
        };
        self.catalog.add_archive(&row, &written.blobs)?;
        if let Some(s) = schedule
            && let Err(e) = self.prune(s, &target).await
        {
            tracing::warn!("backup: removing old archives failed: {e}");
        }
        Ok((row, written.warnings))
    }

    /// Keeps a schedule's newest archives: for the whole server, its
    /// newest `keep` full backups with their incrementals.
    async fn prune(&self, s: &Schedule, target: &Target) -> Result<()> {
        let archives = self.catalog.schedule_archives(s.id)?;
        let doomed: Vec<ArchiveRow> = if s.scope == "server" {
            let mut chains: Vec<String> = Vec::new();
            for a in &archives {
                if !chains.contains(&a.chain) {
                    chains.push(a.chain.clone());
                }
            }
            let gone: HashSet<&String> = chains.iter().skip(s.keep as usize).collect();
            archives
                .iter()
                .filter(|a| gone.contains(&a.chain))
                .cloned()
                .collect()
        } else {
            archives.iter().skip(s.keep as usize).cloned().collect()
        };
        for a in &doomed {
            target.delete(&a.name).await?;
            self.catalog
                .set_archive_status(&a.id, "deleted", "removed by the schedule")?;
            if a.kind == "full" {
                self.catalog.forget_chain(&a.chain)?;
            }
        }
        Ok(())
    }

    // ----- reading archives back -----

    /// Gets an archive and the ones it builds on into files, newest first.
    async fn fetch_chain(&self, id: &str, work: &Path) -> Result<Vec<(PathBuf, Header)>> {
        let mut files: HashMap<String, PathBuf> = HashMap::new();
        let mut next = Some(id.to_owned());
        let mut first = None;
        while let Some(id) = next.take() {
            if files.len() > 1000 {
                return Err(BackupError::Integrity("the chain is too long".into()));
            }
            let row = self
                .catalog
                .archive(&id)?
                .ok_or_else(|| BackupError::NotFound(format!("archive {id}")))?;
            let tid = row
                .target_id
                .ok_or_else(|| BackupError::NotFound(format!("the storage of {}", row.name)))?;
            let (_, target) = self.target(tid)?;
            let p = target
                .fetch(&row.name, &work.join(&row.name))
                .await
                .map_err(|e| match e {
                    BackupError::NotFound(_) => {
                        let _ = self.catalog.set_archive_status(
                            &row.id,
                            "missing",
                            "not found in its storage",
                        );
                        BackupError::NotFound(format!("{} in its storage", row.name))
                    }
                    e => e,
                })?;
            files.insert(row.id.clone(), p.clone());
            first.get_or_insert(p);
            next = row.parent.clone();
        }
        let newest = first.ok_or_else(|| BackupError::NotFound(id.to_owned()))?;
        restore::chain(&newest, &|id| Ok(files.get(id).cloned()))
    }

    fn pass_or(&self, given: Option<&Secret>) -> Result<Secret> {
        match given.filter(|p| !p.is_empty()) {
            Some(p) => Ok(p.clone()),
            None => self.passphrase(),
        }
    }

    /// Reads an archive and everything in it; checks its file hash too.
    pub async fn verify(
        self: &Arc<Self>,
        id: &str,
        passphrase: Option<&Secret>,
        actor: &str,
    ) -> Result<VerifyReport> {
        let (_g, _doing) = self.begin("verify", id, false).await?;
        let run = self.catalog.start_run(None, "verify", "", None, actor)?;
        let res = self.verify_in(id, passphrase).await;
        match &res {
            Ok(_) => self.catalog.end_run(run, "ok", Some(id), "", "")?,
            Err(e) => self
                .catalog
                .end_run(run, "error", Some(id), "", &e.to_string())?,
        }
        res
    }

    async fn verify_in(
        self: &Arc<Self>,
        id: &str,
        passphrase: Option<&Secret>,
    ) -> Result<VerifyReport> {
        let pass = self.pass_or(passphrase)?;
        let row = self
            .catalog
            .archive(id)?
            .ok_or_else(|| BackupError::NotFound(format!("archive {id}")))?;
        let work = work_dir(&self.data_dir, &format!("verify-{id}"))?;
        let res = async {
            let chain = self.fetch_chain(id, &work).await?;
            let path = chain[0].0.clone();
            let want = row.sha256.clone();
            let w2 = work.clone();
            tokio::task::spawn_blocking(move || -> Result<VerifyReport> {
                if !want.is_empty() && restore::sha256_file(&path)? != want {
                    return Err(BackupError::Integrity(
                        "the file is not the one that was made".into(),
                    ));
                }
                restore::verify(&path, pass.expose().as_bytes(), &w2)
            })
            .await
            .map_err(|e| BackupError::Io(std::io::Error::other(e.to_string())))?
        }
        .await;
        let _ = std::fs::remove_dir_all(&work);
        match &res {
            Ok(_) => self.catalog.set_verified(id)?,
            Err(BackupError::Integrity(m)) => self.catalog.set_archive_status(id, "damaged", m)?,
            Err(_) => {}
        }
        res
    }

    /// Restores mailboxes or a domain from an archive into this server.
    pub async fn restore(
        self: &Arc<Self>,
        id: &str,
        select: Option<Scope>,
        mode: Mode,
        passphrase: Option<&Secret>,
        actor: &str,
    ) -> Result<ImportReport> {
        let (_g, _doing) = self.begin("restore", id, false).await?;
        let scope_s = match &select {
            Some(Scope::Accounts(a)) => a.join(", "),
            Some(Scope::Domain(d)) => d.clone(),
            None => String::new(),
        };
        let run = self
            .catalog
            .start_run(None, "restore", &scope_s, None, actor)?;
        let res = self.restore_in(id, select, mode, passphrase).await;
        match &res {
            Ok(r) => {
                let detail = serde_json::to_string(r).unwrap_or_default();
                self.catalog.end_run(run, "ok", Some(id), &detail, "")?
            }
            Err(e) => self
                .catalog
                .end_run(run, "error", Some(id), "", &e.to_string())?,
        }
        res
    }

    async fn restore_in(
        self: &Arc<Self>,
        id: &str,
        select: Option<Scope>,
        mode: Mode,
        passphrase: Option<&Secret>,
    ) -> Result<ImportReport> {
        let pass = self.pass_or(passphrase)?;
        let work = work_dir(&self.data_dir, &format!("fetch-{id}"))?;
        let res = async {
            let chain = self.fetch_chain(id, &work).await?;
            let this = self.clone();
            tokio::task::spawn_blocking(move || {
                restore::restore_items(
                    &chain,
                    pass.expose().as_bytes(),
                    &this.store,
                    &this.data_dir,
                    select.as_ref(),
                    mode,
                )
            })
            .await
            .map_err(|e| BackupError::Io(std::io::Error::other(e.to_string())))?
        }
        .await;
        let _ = std::fs::remove_dir_all(&work);
        res
    }

    /// Deletes an archive from its storage. Archives others build on must
    /// go after them.
    pub async fn delete_archive(&self, id: &str) -> Result<()> {
        let row = self
            .catalog
            .archive(id)?
            .ok_or_else(|| BackupError::NotFound(format!("archive {id}")))?;
        if !self.catalog.children(id)?.is_empty() {
            return Err(BackupError::Conflict(
                "newer incremental backups build on this one; delete those first".into(),
            ));
        }
        if let Some(tid) = row.target_id
            && let Ok((_, t)) = self.target(tid)
        {
            t.delete(&row.name).await?;
        }
        self.catalog
            .set_archive_status(id, "deleted", "deleted by hand")?;
        if row.kind == "full" {
            self.catalog.forget_chain(&row.chain)?;
        }
        Ok(())
    }

    /// Where to read an archive for a download: its own file for a local
    /// folder, or a temporary copy (the second value is true then).
    pub async fn download(&self, id: &str) -> Result<(ArchiveRow, PathBuf, bool)> {
        let row = self
            .catalog
            .archive(id)?
            .ok_or_else(|| BackupError::NotFound(format!("archive {id}")))?;
        let tid = row
            .target_id
            .ok_or_else(|| BackupError::NotFound("its storage".into()))?;
        let (_, t) = self.target(tid)?;
        if let Some(p) = t.local_path(&row.name) {
            return Ok((row, p, false));
        }
        let work = work_dir(
            &self.data_dir,
            &format!("download-{}", crate::format::new_id()?),
        )?;
        let p = t.fetch(&row.name, &work.join(&row.name)).await?;
        Ok((row, p, true))
    }

    /// Looks through a storage place: archives made elsewhere (another
    /// server, an older install) are added to the list, and archives the
    /// list has but the storage lost are marked missing.
    pub async fn scan(&self, target_id: i64) -> Result<ScanReport> {
        let (_, t) = self.target(target_id)?;
        let stored = t.list().await?;
        let mut rep = ScanReport {
            found: stored.len(),
            ..Default::default()
        };
        let names: HashSet<&str> = stored.iter().map(|s| s.name.as_str()).collect();
        let known: BTreeMap<String, ArchiveRow> = self
            .catalog
            .archives(false)?
            .into_iter()
            .filter(|a| a.target_id == Some(target_id))
            .map(|a| (a.name.clone(), a))
            .collect();
        for (name, a) in &known {
            if !names.contains(name.as_str()) && a.status == "ok" {
                self.catalog
                    .set_archive_status(&a.id, "missing", "not found in its storage")?;
                rep.missing += 1;
            }
        }
        for s in &stored {
            if known.contains_key(&s.name) {
                continue;
            }
            let Ok(h) = t.header(&s.name).await else {
                continue;
            };
            if self.catalog.archive(&h.id)?.is_some() {
                continue;
            }
            let chain = match h.kind {
                Kind::Incremental => h
                    .parent
                    .as_deref()
                    .and_then(|p| self.catalog.archive(p).ok().flatten())
                    .map(|p| p.chain)
                    .unwrap_or_else(|| h.parent.clone().unwrap_or_default()),
                _ => h.id.clone(),
            };
            self.catalog.add_archive(
                &ArchiveRow {
                    id: h.id.clone(),
                    target_id: Some(target_id),
                    schedule_id: None,
                    name: s.name.clone(),
                    kind: h.kind.as_str().into(),
                    scope: if h.kind.is_server() {
                        "server".into()
                    } else {
                        String::new()
                    },
                    parent: h.parent.clone(),
                    chain,
                    created_at: h.created_at,
                    size: s.size,
                    sha256: String::new(),
                    blobs: 0,
                    messages: 0,
                    status: "ok".into(),
                    verified_at: 0,
                    note: "found in the storage".into(),
                },
                &[],
            )?;
            rep.added += 1;
        }
        Ok(rep)
    }

    pub fn runs(&self, limit: u32) -> Result<Vec<RunRow>> {
        self.catalog.runs(limit)
    }

    // ----- schedule runner -----

    /// Removes work folders a crash left behind (older than a day, so a
    /// backup another process is making right now is left alone).
    pub fn clean_work(&self) -> usize {
        let dir = self.data_dir.join(archive::WORK_DIR);
        let Ok(rd) = std::fs::read_dir(&dir) else {
            return 0;
        };
        let mut n = 0;
        for e in rd.flatten() {
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > Duration::from_secs(24 * 3600));
            if old
                && std::fs::remove_dir_all(e.path())
                    .or_else(|_| std::fs::remove_file(e.path()))
                    .is_ok()
            {
                n += 1;
            }
        }
        // Unfinished archives in local backup folders.
        for t in self
            .catalog
            .targets()
            .unwrap_or_default()
            .into_iter()
            .filter(|t| t.kind == "local")
        {
            let Ok(rd) = std::fs::read_dir(&t.path) else {
                continue;
            };
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let old = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > Duration::from_secs(24 * 3600));
                if old
                    && name.starts_with(".rexmail-")
                    && name.ends_with(".partial")
                    && std::fs::remove_file(e.path()).is_ok()
                {
                    n += 1;
                }
            }
        }
        n
    }

    /// Runs due schedules until the process ends.
    pub async fn scheduler(self: Arc<Self>) {
        let cleaned = self.clean_work();
        if cleaned > 0 {
            tracing::info!("backup: removed {cleaned} unfinished work folders");
        }
        if let Ok(n) = self.catalog.close_stale_runs()
            && n > 0
        {
            tracing::info!("backup: {n} runs were interrupted by a restart");
        }
        loop {
            tokio::select! {
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
            let due = match self.catalog.due_schedules(rexmail_store::now()) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("backup: cannot read schedules: {e}");
                    continue;
                }
            };
            for id in due {
                let Ok(Some(s)) = self.catalog.schedule(id) else {
                    continue;
                };
                let res = match BackupScope::parse(&s.scope) {
                    Ok(scope) => {
                        self.backup(s.target_id, &scope, Some(&s), "backup schedule")
                            .await
                    }
                    Err(e) => Err(e),
                };
                let (status, err) = match &res {
                    Ok(a) => {
                        tracing::info!(
                            "backup: {} archive {} made ({} bytes)",
                            a.kind,
                            a.name,
                            a.size
                        );
                        let _ = self.store.audit(
                            "backup schedule",
                            "backup.created",
                            &format!("{} {}", a.kind, a.name),
                            "",
                        );
                        ("ok", String::new())
                    }
                    Err(e) => {
                        tracing::warn!("backup schedule {id} failed: {e}");
                        let _ = self.store.audit(
                            "backup schedule",
                            "backup.failed",
                            &e.to_string(),
                            "",
                        );
                        ("error", e.to_string())
                    }
                };
                if let Err(e) = self.catalog.schedule_done(id, status, &err) {
                    tracing::warn!("backup: {e}");
                }
            }
        }
    }

    pub fn start(self: &Arc<Self>) {
        tokio::spawn(self.clone().scheduler());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrases_and_scopes() {
        let p = generate_passphrase().unwrap();
        assert_eq!(p.expose().len(), 35);
        assert_eq!(p.expose().matches('-').count(), 5);
        assert_ne!(p, generate_passphrase().unwrap());
        assert_eq!(BackupScope::parse("server").unwrap(), BackupScope::Server);
        assert_eq!(
            BackupScope::parse("domain:Example.COM.").unwrap(),
            BackupScope::Domain("example.com".into())
        );
        assert_eq!(
            BackupScope::parse("account:Bob@Example.com")
                .unwrap()
                .as_string(),
            "account:bob@example.com"
        );
        assert!(BackupScope::parse("everything").is_err());
        assert!(BackupScope::parse("domain:").is_err());
    }
}

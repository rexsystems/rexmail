//! IMAP import and sync jobs.
//!
//! A job copies mail from a mailbox on another IMAP server into one
//! account here, like mailcow's sync jobs or imapsync. It can run once
//! (an import when moving to rexmail) or keep running on an interval while
//! people move over. Jobs remember what they copied, so they resume after
//! any interruption and never copy a message twice; they can follow flag
//! changes and, if asked, deletions on the other side. The other mailbox
//! is only ever read.
//!
//! Security:
//! - Passwords are sealed with the vault key (`rexmail-vault`) and are
//!   never logged or sent back to the panel.
//! - Connections use TLS with a checked certificate, or a pinned
//!   fingerprint for self-signed servers. Plain IMAP is only possible to
//!   this machine itself.
//! - Jobs made by people for themselves may only reach public addresses
//!   on the usual IMAP ports, so the server can't be used to probe its own
//!   network. Admins can make jobs for any address.
//! - Every response from the other server is size-limited.

pub mod cli;
pub mod client;
pub mod db;
pub mod engine;
pub mod error;
pub mod folders;
pub mod ratelimit;

pub use db::{Counts, Job, JobDb, JobSettings, LogLine, Run};
pub use engine::Live;
pub use error::{Result, SyncError};
pub use folders::{FolderRules, Planned};

use client::{Client, tls::format_fingerprint};
use rexmail_store::Store;
use rexmail_vault::{Secret, Vault};
use serde::Serialize;
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

/// Setting keys in `sync.db`.
pub const SETTING_USERS_ALLOWED: &str = "users_allowed";
pub const SETTING_CONCURRENCY: &str = "concurrency";
/// Jobs one account may have.
pub const MAX_JOBS_PER_ACCOUNT: u32 = 20;
/// Shortest interval for repeating jobs, in minutes.
pub const MIN_INTERVAL: u32 = 5;
/// Ports people may use for their own jobs.
pub const USER_PORTS: &[u16] = &[143, 993];

/// Who asks for a change, and what they may do.
#[derive(Debug, Clone)]
pub struct Actor {
    pub address: String,
    pub account_id: i64,
    pub admin: bool,
}

/// Checks job settings before they are saved.
pub fn validate(s: &JobSettings, admin: bool) -> Result<()> {
    let bad = |m: &str| Err(SyncError::Invalid(m.to_owned()));
    let host = s.host.trim();
    if host.is_empty()
        || host.len() > 253
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/@?#\\".contains(c))
    {
        return bad("enter the other server's name, like imap.example.net");
    }
    // A literal private address is refused now; names are checked again
    // when the job connects.
    if !admin
        && let Ok(ip) = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
        && !client::is_public(ip)
    {
        return bad("that is a private or local address; only an admin can set up jobs for those");
    }
    if s.port == 0 {
        return bad("the port must be between 1 and 65535");
    }
    if !admin && !USER_PORTS.contains(&s.port) {
        return bad("use port 993 (TLS) or 143 (STARTTLS); other ports need an admin");
    }
    let Some(security) = client::Security::parse(&s.security) else {
        return bad("security is tls, starttls or plain");
    };
    if security == client::Security::Plain && !admin {
        return bad("only admins can make jobs without TLS");
    }
    if !s.fingerprint.trim().is_empty() && client::tls::parse_fingerprint(&s.fingerprint).is_none()
    {
        return bad("the certificate fingerprint must be 64 hex digits (SHA-256)");
    }
    if s.username.trim().is_empty()
        || s.username.len() > 320
        || s.username.chars().any(char::is_control)
    {
        return bad("enter the user name for the other server");
    }
    if s.name.len() > 100 || s.name.chars().any(char::is_control) {
        return bad("the name is too long");
    }
    if !matches!(s.mode.as_str(), "once" | "sync") {
        return bad("mode is once or sync");
    }
    if s.mode == "sync" && !(MIN_INTERVAL..=7 * 24 * 60).contains(&s.interval_minutes) {
        return bad("the interval must be between 5 minutes and a week");
    }
    if s.max_age_days > 36_500 || s.max_message_mb > 2048 {
        return bad("limits are out of range");
    }
    if s.rate_messages > 100_000 || s.rate_kbps > 10_000_000 {
        return bad("rate limits are out of range");
    }
    s.folders.validate().map_err(SyncError::Invalid)?;
    Ok(())
}

/// What a connection test found.
#[derive(Debug, Clone, Serialize)]
pub struct TestReport {
    pub capabilities: Vec<String>,
    pub folders: Vec<Planned>,
}

/// The sync jobs of one server: storage, scheduler and live progress.
pub struct SyncService {
    store: Store,
    db: JobDb,
    vault: Vault,
    progress: engine::Progress,
    running: Mutex<HashMap<i64, Arc<AtomicBool>>>,
    wake: Notify,
    owner: String,
    /// How long to wait for the other server.
    pub timeout: Duration,
}

impl std::fmt::Debug for SyncService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncService")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

fn owner_id(kind: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{kind}-{}-{nanos:x}", std::process::id())
}

/// How a run ended, in one word.
fn status_of(o: &engine::Outcome) -> &'static str {
    match &o.error {
        None if o.complete => "ok",
        None => "partial",
        Some(SyncError::Cancelled) => "stopped",
        Some(_) => "error",
    }
}

impl SyncService {
    /// Opens the jobs of the server whose data is in `data_dir`.
    pub fn open(store: Store, data_dir: &Path, kind: &str) -> Result<Arc<Self>> {
        let db = JobDb::open_in(data_dir)?;
        let vault = Vault::open(data_dir)?;
        Ok(Arc::new(SyncService {
            store,
            db,
            vault,
            progress: Default::default(),
            running: Mutex::new(HashMap::new()),
            wake: Notify::new(),
            owner: owner_id(kind),
            timeout: Duration::from_secs(120),
        }))
    }

    pub fn db(&self) -> &JobDb {
        &self.db
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Whether people may make jobs for themselves (on by default).
    pub fn users_allowed(&self) -> bool {
        self.db
            .setting(SETTING_USERS_ALLOWED)
            .ok()
            .flatten()
            .is_none_or(|v| v != "0")
    }

    /// Jobs that may run at the same time (2 by default).
    pub fn concurrency(&self) -> usize {
        self.db
            .setting(SETTING_CONCURRENCY)
            .ok()
            .flatten()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2usize)
            .clamp(1, 16)
    }

    pub fn set_settings(&self, users_allowed: bool, concurrency: usize) -> Result<()> {
        if !(1..=16).contains(&concurrency) {
            return Err(SyncError::Invalid("concurrency is 1 to 16".into()));
        }
        self.db
            .set_setting(SETTING_USERS_ALLOWED, if users_allowed { "1" } else { "0" })?;
        self.db
            .set_setting(SETTING_CONCURRENCY, &concurrency.to_string())?;
        self.wake.notify_one();
        Ok(())
    }

    /// A job, if `actor` may see it.
    pub fn job_for(&self, actor: &Actor, id: i64) -> Result<Job> {
        match self.db.get(id)? {
            Some(j) if actor.admin || j.account_id == actor.account_id => Ok(j),
            _ => Err(SyncError::NotFound(format!("sync job {id}"))),
        }
    }

    fn may_manage(&self, actor: &Actor) -> Result<()> {
        if !actor.admin && !self.users_allowed() {
            return Err(SyncError::Policy(
                "sync jobs are turned off for this server; ask an admin".into(),
            ));
        }
        Ok(())
    }

    /// Makes a job for `address` (an account of this server).
    pub fn create_job(
        &self,
        actor: &Actor,
        address: &str,
        s: &JobSettings,
        password: &Secret,
    ) -> Result<Job> {
        self.may_manage(actor)?;
        validate(s, actor.admin)?;
        let acc = self
            .store
            .account_by_address(address)?
            .ok_or_else(|| SyncError::NotFound(format!("account {address}")))?;
        if !actor.admin && acc.id != actor.account_id {
            return Err(SyncError::Policy(
                "you can only make jobs for your own account".into(),
            ));
        }
        if password.is_empty() || password.expose().len() > 1024 {
            return Err(SyncError::Invalid(
                "enter the password for the other server".into(),
            ));
        }
        if self.db.count_for(acc.id)? >= MAX_JOBS_PER_ACCOUNT {
            return Err(SyncError::Invalid(format!(
                "an account can have at most {MAX_JOBS_PER_ACCOUNT} sync jobs"
            )));
        }
        let vault = self.vault.clone();
        let job = self
            .db
            .create(acc.id, &acc.address, s, actor.admin, &actor.address, |id| {
                Ok(vault.seal_secret(&db::password_purpose(id), password)?)
            })?;
        self.wake.notify_one();
        Ok(job)
    }

    /// Changes a job; a new password replaces the old one when given.
    pub fn update_job(
        &self,
        actor: &Actor,
        id: i64,
        s: &JobSettings,
        password: Option<&Secret>,
    ) -> Result<Job> {
        self.may_manage(actor)?;
        let job = self.job_for(actor, id)?;
        // A job an admin made may reach private addresses; only an admin
        // may point it somewhere else.
        validate(s, actor.admin)?;
        if job.allow_private && !actor.admin && (s.host != job.host || s.port != job.port) {
            return Err(SyncError::Policy(
                "an admin set up where this job connects; ask them to change it".into(),
            ));
        }
        if let Some(p) = password.filter(|p| !p.is_empty()) {
            if p.expose().len() > 1024 {
                return Err(SyncError::Invalid("the password is too long".into()));
            }
            let sealed = self.vault.seal_secret(&db::password_purpose(id), p)?;
            self.db.set_password(id, &sealed)?;
        }
        let job = self.db.update(id, s)?;
        self.wake.notify_one();
        Ok(job)
    }

    pub fn delete_job(&self, actor: &Actor, id: i64) -> Result<()> {
        self.job_for(actor, id)?;
        self.cancel(id);
        self.db.delete(id)
    }

    /// Runs a job as soon as a slot is free.
    pub fn request_run(&self, actor: &Actor, id: i64) -> Result<()> {
        self.may_manage(actor)?;
        self.job_for(actor, id)?;
        self.db.request_run(id)?;
        self.wake.notify_one();
        Ok(())
    }

    /// Asks a running job to stop after the message it is copying.
    pub fn cancel(&self, id: i64) -> bool {
        match self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
        {
            Some(flag) => {
                flag.store(true, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    pub fn live(&self, id: i64) -> Option<Live> {
        self.progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
    }

    /// Logs in with the given settings and shows which folders would go
    /// where, without saving or copying anything.
    pub async fn test(
        &self,
        actor: &Actor,
        s: &JobSettings,
        password: &Secret,
    ) -> Result<TestReport> {
        self.may_manage(actor)?;
        validate(s, actor.admin)?;
        let job = Job {
            id: 0,
            account_id: actor.account_id,
            account: actor.address.clone(),
            name: s.name.clone(),
            host: s.host.trim().to_owned(),
            port: s.port,
            security: s.security.clone(),
            fingerprint: s.fingerprint.clone(),
            username: s.username.clone(),
            password_sealed: String::new(),
            folders: s.folders.clone(),
            mode: s.mode.clone(),
            interval_minutes: s.interval_minutes,
            enabled: true,
            sync_flags: s.sync_flags,
            mirror_deletes: s.mirror_deletes,
            max_age_days: s.max_age_days,
            max_message_mb: s.max_message_mb,
            rate_messages: 0,
            rate_kbps: 0,
            allow_private: actor.admin,
            created_by: actor.address.clone(),
            created_at: 0,
            updated_at: 0,
            next_run_at: 0,
            run_now: false,
            last_run_at: 0,
            last_status: String::new(),
            last_error: String::new(),
        };
        self.test_job(&job, password).await
    }

    /// Like [`SyncService::test`] for a saved job and its stored password.
    pub async fn test_saved(&self, actor: &Actor, id: i64) -> Result<TestReport> {
        let job = self.job_for(actor, id)?;
        let pw = engine::password(&self.vault, &job)?;
        self.test_job(&job, &pw).await
    }

    async fn test_job(&self, job: &Job, password: &Secret) -> Result<TestReport> {
        let ep = engine::endpoint(job, Duration::from_secs(30))?;
        let mut c = Client::connect(&ep, &job.username, password).await?;
        let folders = c.list().await?;
        let caps = c.capabilities().to_vec();
        c.logout().await;
        Ok(TestReport {
            capabilities: caps,
            folders: folders::plan(&folders, &job.folders),
        })
    }

    /// Runs one job now, in this task, unless something else holds it.
    pub async fn run_job(self: &Arc<Self>, id: i64, trigger: &str) -> Result<Run> {
        let lease = rexmail_store::now() + engine::LEASE_SECONDS;
        if !self.db.claim(id, &self.owner, lease)? {
            return Err(SyncError::Policy(format!("job {id} is already running")));
        }
        let job = match self.db.get(id)? {
            Some(j) => j,
            None => return Err(SyncError::NotFound(format!("job {id}"))),
        };
        // The scheduler may have put a flag here already; keep it, so a
        // stop asked for while the run was starting still counts.
        let cancel = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(id)
            .or_insert_with(|| Arc::new(AtomicBool::new(false)))
            .clone();
        let run_id = self.db.start_run(id, trigger)?;
        {
            let mut p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
            p.insert(
                id,
                Live {
                    run_id,
                    started_at: rexmail_store::now(),
                    ..Default::default()
                },
            );
        }
        // Keep the lease while the run goes on.
        let heartbeat = {
            let this = self.clone();
            tokio::spawn(async move {
                let mut t = tokio::time::interval(Duration::from_secs(60));
                t.tick().await;
                loop {
                    t.tick().await;
                    let _ = this.db.extend(
                        id,
                        &this.owner,
                        rexmail_store::now() + engine::LEASE_SECONDS,
                    );
                }
            })
        };
        let ctx = engine::RunCtx {
            store: &self.store,
            db: &self.db,
            vault: &self.vault,
            progress: &self.progress,
            cancel: &cancel,
            run: run_id,
            owner: &self.owner,
            timeout: self.timeout,
        };
        let outcome = engine::run(&ctx, &job).await;
        heartbeat.abort();
        let status = status_of(&outcome);
        let error = outcome
            .error
            .as_ref()
            .map(|e| e.to_string())
            .unwrap_or_default();
        if let Some(e) = &outcome.error {
            let _ = self.db.log(run_id, "error", &error);
            if let SyncError::Tls {
                fingerprint: Some(fp),
                ..
            } = e
            {
                let _ = self.db.log(
                    run_id,
                    "info",
                    &format!("the server's certificate fingerprint is {fp}; pin it in the job if you trust that server"),
                );
            }
        }
        // Repeating jobs come back after their interval; a one-time import
        // turns itself off once everything is in, or retries otherwise.
        let gone = matches!(outcome.error, Some(SyncError::NotFound(_)));
        let enabled = !gone && job.enabled && !(job.mode == "once" && status == "ok");
        let next = rexmail_store::now() + job.interval_minutes.max(MIN_INTERVAL) as i64 * 60;
        self.db.end_run(run_id, status, &outcome.counts, &error)?;
        self.db
            .finish(id, &self.owner, status, &error, next, enabled)?;
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        self.progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        tracing::info!(
            "sync job {id} for {}: {status}, {} copied, {} already there",
            job.account,
            outcome.counts.copied,
            outcome.counts.duplicates
        );
        self.db
            .run(run_id)?
            .ok_or_else(|| SyncError::NotFound(format!("run {run_id}")))
    }

    /// Runs due jobs until the process ends.
    pub async fn scheduler(self: Arc<Self>) {
        match self.db.close_stale_runs() {
            Ok(n) if n > 0 => tracing::info!("sync: {n} runs were interrupted by a restart"),
            Err(e) => tracing::warn!("sync: {e}"),
            _ => {}
        }
        loop {
            tokio::select! {
                _ = self.wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(20)) => {}
            }
            let due = match self.db.due(rexmail_store::now()) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("sync: cannot read jobs: {e}");
                    continue;
                }
            };
            for id in due {
                let busy = {
                    let r = self.running.lock().unwrap_or_else(|e| e.into_inner());
                    if r.contains_key(&id) {
                        continue;
                    }
                    r.len()
                };
                if busy >= self.concurrency() {
                    break;
                }
                let trigger = match self.db.get(id) {
                    Ok(Some(j)) if j.run_now => "manual",
                    Ok(Some(_)) => "schedule",
                    _ => continue,
                };
                let this = self.clone();
                // Mark it running before the task starts, so the next loop
                // doesn't start it twice.
                this.running
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(id, Arc::new(AtomicBool::new(false)));
                tokio::spawn(async move {
                    if let Err(e) = this.run_job(id, trigger).await {
                        tracing::debug!("sync job {id}: {e}");
                    }
                    this.running
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id);
                    this.wake.notify_one();
                });
            }
        }
    }

    /// Starts the scheduler in the background.
    pub fn start(self: &Arc<Self>) {
        tokio::spawn(self.clone().scheduler());
    }
}

/// The fingerprint of a certificate, as shown to people.
pub fn fingerprint_of(der: &[u8]) -> String {
    use sha2::Digest;
    format_fingerprint(&sha2::Sha256::digest(der))
}

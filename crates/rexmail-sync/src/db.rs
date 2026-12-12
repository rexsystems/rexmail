//! Where sync jobs, their progress and their history are kept: a small
//! SQLite database of its own, `<data_dir>/sync.db`, next to the store's.
//!
//! Job passwords are stored sealed with the vault key, never in the clear.

use crate::{
    error::{Result, SyncError},
    folders::FolderRules,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::{
    path::Path,
    sync::{Mutex, MutexGuard},
};

/// File name in the data directory.
pub const DB_FILE: &str = "sync.db";
/// Log lines kept per run; later lines are dropped (the counts stay).
pub const MAX_LOG_LINES: i64 = 500;
/// Runs kept per job.
pub const KEEP_RUNS: i64 = 30;

const MIGRATIONS: &[&str] = &[r#"
    CREATE TABLE jobs (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL,
        account TEXT NOT NULL,
        name TEXT NOT NULL DEFAULT '',
        host TEXT NOT NULL,
        port INTEGER NOT NULL,
        security TEXT NOT NULL,
        fingerprint TEXT NOT NULL DEFAULT '',
        username TEXT NOT NULL,
        password TEXT NOT NULL,
        folders TEXT NOT NULL DEFAULT '{}',
        mode TEXT NOT NULL DEFAULT 'sync',
        interval_minutes INTEGER NOT NULL DEFAULT 60,
        enabled INTEGER NOT NULL DEFAULT 1,
        sync_flags INTEGER NOT NULL DEFAULT 1,
        mirror_deletes INTEGER NOT NULL DEFAULT 0,
        max_age_days INTEGER NOT NULL DEFAULT 0,
        max_message_mb INTEGER NOT NULL DEFAULT 0,
        rate_messages INTEGER NOT NULL DEFAULT 0,
        rate_kbps INTEGER NOT NULL DEFAULT 0,
        allow_private INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        next_run_at INTEGER NOT NULL DEFAULT 0,
        run_now INTEGER NOT NULL DEFAULT 0,
        last_run_at INTEGER NOT NULL DEFAULT 0,
        last_status TEXT NOT NULL DEFAULT 'never',
        last_error TEXT NOT NULL DEFAULT '',
        lease_owner TEXT NOT NULL DEFAULT '',
        lease_until INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX jobs_account ON jobs(account_id);
    CREATE TABLE folders (
        job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
        remote TEXT NOT NULL,
        uid_validity INTEGER NOT NULL,
        last_uid INTEGER NOT NULL DEFAULT 0,
        local TEXT NOT NULL,
        messages INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (job_id, remote)
    );
    CREATE TABLE seen (
        job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
        remote TEXT NOT NULL,
        uid INTEGER NOT NULL,
        blob TEXT NOT NULL,
        mailbox_id INTEGER NOT NULL,
        local_uid INTEGER NOT NULL,
        flags TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (job_id, remote, uid)
    ) WITHOUT ROWID;
    CREATE TABLE runs (
        id INTEGER PRIMARY KEY,
        job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
        started_at INTEGER NOT NULL,
        finished_at INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'running',
        trigger TEXT NOT NULL DEFAULT '',
        counts TEXT NOT NULL DEFAULT '{}',
        error TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX runs_job ON runs(job_id, id);
    CREATE TABLE run_log (
        id INTEGER PRIMARY KEY,
        run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
        at INTEGER NOT NULL,
        level TEXT NOT NULL,
        message TEXT NOT NULL
    );
    CREATE INDEX run_log_run ON run_log(run_id, id);
    CREATE TABLE settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
"#];

/// A job copies or keeps copying mail from one mailbox elsewhere into one
/// account here.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Job {
    pub id: i64,
    pub account_id: i64,
    pub account: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub security: String,
    /// Pinned certificate fingerprint, or empty.
    pub fingerprint: String,
    pub username: String,
    #[serde(skip)]
    pub password_sealed: String,
    pub folders: FolderRules,
    /// `once` runs until everything is copied, then turns itself off;
    /// `sync` keeps running on its interval.
    pub mode: String,
    pub interval_minutes: u32,
    pub enabled: bool,
    pub sync_flags: bool,
    pub mirror_deletes: bool,
    pub max_age_days: u32,
    pub max_message_mb: u32,
    pub rate_messages: u32,
    pub rate_kbps: u32,
    pub allow_private: bool,
    pub created_by: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub next_run_at: i64,
    pub run_now: bool,
    pub last_run_at: i64,
    pub last_status: String,
    pub last_error: String,
}

/// Everything about a job that can be set, except the password.
#[derive(Debug, Clone, PartialEq)]
pub struct JobSettings {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub security: String,
    pub fingerprint: String,
    pub username: String,
    pub folders: FolderRules,
    pub mode: String,
    pub interval_minutes: u32,
    pub enabled: bool,
    pub sync_flags: bool,
    pub mirror_deletes: bool,
    pub max_age_days: u32,
    pub max_message_mb: u32,
    pub rate_messages: u32,
    pub rate_kbps: u32,
}

/// What one run did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Counts {
    pub folders: u64,
    pub folders_total: u64,
    pub copied: u64,
    pub skipped: u64,
    pub duplicates: u64,
    pub failed: u64,
    pub bytes: u64,
    pub flags_updated: u64,
    pub deleted: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Run {
    pub id: i64,
    pub job_id: i64,
    pub started_at: i64,
    pub finished_at: i64,
    pub status: String,
    pub trigger: String,
    pub counts: Counts,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogLine {
    pub at: i64,
    pub level: String,
    pub message: String,
}

/// One message this job copied, to follow its flags and deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub uid: u32,
    pub blob: String,
    pub mailbox_id: i64,
    pub local_uid: u32,
    pub flags: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderState {
    pub uid_validity: u32,
    pub last_uid: u32,
    pub local: String,
}

pub struct JobDb {
    conn: Mutex<Connection>,
}

const JOB_COLS: &str = "id, account_id, account, name, host, port, security, fingerprint, username,
    password, folders, mode, interval_minutes, enabled, sync_flags, mirror_deletes, max_age_days,
    max_message_mb, rate_messages, rate_kbps, allow_private, created_by, created_at, updated_at,
    next_run_at, run_now, last_run_at, last_status, last_error";

fn row_to_job(r: &rusqlite::Row<'_>) -> rusqlite::Result<Job> {
    let folders: String = r.get(10)?;
    Ok(Job {
        id: r.get(0)?,
        account_id: r.get(1)?,
        account: r.get(2)?,
        name: r.get(3)?,
        host: r.get(4)?,
        port: r.get(5)?,
        security: r.get(6)?,
        fingerprint: r.get(7)?,
        username: r.get(8)?,
        password_sealed: r.get(9)?,
        folders: serde_json::from_str(&folders).unwrap_or_default(),
        mode: r.get(11)?,
        interval_minutes: r.get(12)?,
        enabled: r.get(13)?,
        sync_flags: r.get(14)?,
        mirror_deletes: r.get(15)?,
        max_age_days: r.get(16)?,
        max_message_mb: r.get(17)?,
        rate_messages: r.get(18)?,
        rate_kbps: r.get(19)?,
        allow_private: r.get(20)?,
        created_by: r.get(21)?,
        created_at: r.get(22)?,
        updated_at: r.get(23)?,
        next_run_at: r.get(24)?,
        run_now: r.get(25)?,
        last_run_at: r.get(26)?,
        last_status: r.get(27)?,
        last_error: r.get(28)?,
    })
}

fn row_to_run(r: &rusqlite::Row<'_>) -> rusqlite::Result<Run> {
    let counts: String = r.get(6)?;
    Ok(Run {
        id: r.get(0)?,
        job_id: r.get(1)?,
        started_at: r.get(2)?,
        finished_at: r.get(3)?,
        status: r.get(4)?,
        trigger: r.get(5)?,
        counts: serde_json::from_str(&counts).unwrap_or_default(),
        error: r.get(7)?,
    })
}

/// The purpose a job's password is sealed for.
pub fn password_purpose(job_id: i64) -> String {
    format!("sync-job/{job_id}/password")
}

impl JobDb {
    pub fn open_in(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir).map_err(rexmail_store::StoreError::from)?;
        Self::open(&data_dir.join(DB_FILE))
    }

    pub fn open(path: &Path) -> Result<Self> {
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;",
        )?;
        let done: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(done.max(0) as usize) {
            let tx = conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", i as i64 + 1)?;
            tx.commit()?;
        }
        Ok(JobDb {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ----- jobs -----

    /// Adds a job. `seal` turns the new job's id into its sealed password.
    pub fn create(
        &self,
        account_id: i64,
        account: &str,
        s: &JobSettings,
        allow_private: bool,
        created_by: &str,
        seal: impl FnOnce(i64) -> Result<String>,
    ) -> Result<Job> {
        let now = rexmail_store::now();
        let folders = serde_json::to_string(&s.folders).unwrap_or_else(|_| "{}".into());
        let id = {
            let mut conn = self.conn();
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO jobs(account_id, account, name, host, port, security, fingerprint,
                    username, password, folders, mode, interval_minutes, enabled, sync_flags,
                    mirror_deletes, max_age_days, max_message_mb, rate_messages, rate_kbps,
                    allow_private, created_by, created_at, updated_at, next_run_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '', ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19, ?20, ?21, ?21, ?21)",
                params![
                    account_id,
                    account,
                    s.name,
                    s.host,
                    s.port,
                    s.security,
                    s.fingerprint,
                    s.username,
                    folders,
                    s.mode,
                    s.interval_minutes,
                    s.enabled,
                    s.sync_flags,
                    s.mirror_deletes,
                    s.max_age_days,
                    s.max_message_mb,
                    s.rate_messages,
                    s.rate_kbps,
                    allow_private,
                    created_by,
                    now
                ],
            )?;
            let id = tx.last_insert_rowid();
            let sealed = seal(id)?;
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE id = ?1",
                params![id, sealed],
            )?;
            tx.commit()?;
            id
        };
        self.get(id)?
            .ok_or_else(|| SyncError::NotFound(format!("job {id}")))
    }

    /// Changes a job's settings. Folder progress is kept: changing where
    /// folders go only affects mail copied from now on.
    pub fn update(&self, id: i64, s: &JobSettings) -> Result<Job> {
        let folders = serde_json::to_string(&s.folders).unwrap_or_else(|_| "{}".into());
        let n = self.conn().execute(
            "UPDATE jobs SET name = ?2, host = ?3, port = ?4, security = ?5, fingerprint = ?6,
                username = ?7, folders = ?8, mode = ?9, interval_minutes = ?10, enabled = ?11,
                sync_flags = ?12, mirror_deletes = ?13, max_age_days = ?14, max_message_mb = ?15,
                rate_messages = ?16, rate_kbps = ?17, updated_at = ?18,
                next_run_at = CASE WHEN ?11 AND NOT enabled THEN ?18 ELSE next_run_at END
             WHERE id = ?1",
            params![
                id,
                s.name,
                s.host,
                s.port,
                s.security,
                s.fingerprint,
                s.username,
                folders,
                s.mode,
                s.interval_minutes,
                s.enabled,
                s.sync_flags,
                s.mirror_deletes,
                s.max_age_days,
                s.max_message_mb,
                s.rate_messages,
                s.rate_kbps,
                rexmail_store::now()
            ],
        )?;
        if n == 0 {
            return Err(SyncError::NotFound(format!("job {id}")));
        }
        self.get(id)?
            .ok_or_else(|| SyncError::NotFound(format!("job {id}")))
    }

    pub fn set_password(&self, id: i64, sealed: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE jobs SET password = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, sealed, rexmail_store::now()],
        )?;
        Ok(())
    }

    pub fn get(&self, id: i64) -> Result<Option<Job>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {JOB_COLS} FROM jobs WHERE id = ?1"),
                [id],
                row_to_job,
            )
            .optional()?)
    }

    /// Jobs of one account, or of everyone.
    pub fn list(&self, account_id: Option<i64>) -> Result<Vec<Job>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {JOB_COLS} FROM jobs WHERE ?1 IS NULL OR account_id = ?1 ORDER BY account, id"
        ))?;
        let rows = st.query_map([account_id], row_to_job)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn count_for(&self, account_id: i64) -> Result<u32> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM jobs WHERE account_id = ?1",
            [account_id],
            |r| r.get(0),
        )?)
    }

    pub fn delete(&self, id: i64) -> Result<()> {
        let n = self
            .conn()
            .execute("DELETE FROM jobs WHERE id = ?1", [id])?;
        if n == 0 {
            return Err(SyncError::NotFound(format!("job {id}")));
        }
        Ok(())
    }

    /// Jobs whose turn has come, oldest first.
    pub fn due(&self, now: i64) -> Result<Vec<i64>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id FROM jobs
             WHERE lease_until < ?1 AND (run_now OR (enabled AND next_run_at <= ?1))
             ORDER BY run_now DESC, next_run_at",
        )?;
        let rows = st.query_map([now], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Asks for a run as soon as possible, even for a job that is off.
    pub fn request_run(&self, id: i64) -> Result<()> {
        let n = self
            .conn()
            .execute("UPDATE jobs SET run_now = 1 WHERE id = ?1", [id])?;
        if n == 0 {
            return Err(SyncError::NotFound(format!("job {id}")));
        }
        Ok(())
    }

    /// Takes the job for `until`, unless someone else holds it. The lease
    /// keeps the server and a command-line run from working on one job at
    /// the same time.
    pub fn claim(&self, id: i64, owner: &str, until: i64) -> Result<bool> {
        let n = self.conn().execute(
            "UPDATE jobs SET lease_owner = ?2, lease_until = ?3, run_now = 0
             WHERE id = ?1 AND (lease_until < ?4 OR lease_owner = ?2)",
            params![id, owner, until, rexmail_store::now()],
        )?;
        Ok(n == 1)
    }

    pub fn extend(&self, id: i64, owner: &str, until: i64) -> Result<()> {
        self.conn().execute(
            "UPDATE jobs SET lease_until = ?3 WHERE id = ?1 AND lease_owner = ?2",
            params![id, owner, until],
        )?;
        Ok(())
    }

    /// Records how a run ended and frees the job.
    pub fn finish(
        &self,
        id: i64,
        owner: &str,
        status: &str,
        error: &str,
        next_run_at: i64,
        enabled: bool,
    ) -> Result<()> {
        self.conn().execute(
            "UPDATE jobs SET last_status = ?3, last_error = ?4, last_run_at = ?5,
                next_run_at = ?6, enabled = ?7, lease_owner = '', lease_until = 0
             WHERE id = ?1 AND lease_owner = ?2",
            params![
                id,
                owner,
                status,
                error,
                rexmail_store::now(),
                next_run_at,
                enabled
            ],
        )?;
        Ok(())
    }

    /// Runs a crash left open are marked as interrupted.
    pub fn close_stale_runs(&self) -> Result<usize> {
        let now = rexmail_store::now();
        let conn = self.conn();
        conn.execute(
            "UPDATE jobs SET last_status = 'interrupted', lease_owner = '', lease_until = 0
             WHERE lease_until != 0 AND lease_until < ?1",
            [now],
        )?;
        Ok(conn.execute(
            "UPDATE runs SET status = 'interrupted', finished_at = ?1
             WHERE status = 'running' AND job_id IN
                (SELECT id FROM jobs WHERE lease_until < ?1)",
            [now],
        )?)
    }

    // ----- folder progress -----

    pub fn folder_state(&self, job: i64, remote: &str) -> Result<Option<FolderState>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT uid_validity, last_uid, local FROM folders WHERE job_id = ?1 AND remote = ?2",
                params![job, remote],
                |r| {
                    Ok(FolderState {
                        uid_validity: r.get(0)?,
                        last_uid: r.get(1)?,
                        local: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn set_folder_state(&self, job: i64, remote: &str, st: &FolderState) -> Result<()> {
        self.conn().execute(
            "INSERT INTO folders(job_id, remote, uid_validity, last_uid, local)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(job_id, remote) DO UPDATE SET uid_validity = ?3, last_uid = ?4, local = ?5",
            params![job, remote, st.uid_validity, st.last_uid, st.local],
        )?;
        Ok(())
    }

    /// Forgets a folder's progress, when the other server renumbered it.
    pub fn reset_folder(&self, job: i64, remote: &str) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM folders WHERE job_id = ?1 AND remote = ?2",
            params![job, remote],
        )?;
        tx.execute(
            "DELETE FROM seen WHERE job_id = ?1 AND remote = ?2",
            params![job, remote],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn seen(&self, job: i64, remote: &str) -> Result<Vec<Seen>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT uid, blob, mailbox_id, local_uid, flags FROM seen
             WHERE job_id = ?1 AND remote = ?2 ORDER BY uid",
        )?;
        let rows = st.query_map(params![job, remote], |r| {
            Ok(Seen {
                uid: r.get(0)?,
                blob: r.get(1)?,
                mailbox_id: r.get(2)?,
                local_uid: r.get(3)?,
                flags: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Records a copied message and moves the folder's progress past it,
    /// in one step, so a run that stops halfway resumes right after it.
    pub fn record_copied(
        &self,
        job: i64,
        remote: &str,
        state: &FolderState,
        seen: Option<&Seen>,
    ) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        if let Some(s) = seen {
            tx.execute(
                "INSERT OR REPLACE INTO seen(job_id, remote, uid, blob, mailbox_id, local_uid, flags)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![job, remote, s.uid, s.blob, s.mailbox_id, s.local_uid, s.flags],
            )?;
        }
        tx.execute(
            "INSERT INTO folders(job_id, remote, uid_validity, last_uid, local, messages)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(job_id, remote) DO UPDATE SET uid_validity = ?3,
                last_uid = MAX(last_uid, ?4), local = ?5, messages = messages + ?6",
            params![
                job,
                remote,
                state.uid_validity,
                state.last_uid,
                state.local,
                seen.is_some() as i64
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn set_seen_flags(&self, job: i64, remote: &str, uid: u32, flags: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE seen SET flags = ?4 WHERE job_id = ?1 AND remote = ?2 AND uid = ?3",
            params![job, remote, uid, flags],
        )?;
        Ok(())
    }

    pub fn forget_seen(&self, job: i64, remote: &str, uid: u32) -> Result<()> {
        self.conn().execute(
            "DELETE FROM seen WHERE job_id = ?1 AND remote = ?2 AND uid = ?3",
            params![job, remote, uid],
        )?;
        Ok(())
    }

    /// Per-folder totals for the panel.
    pub fn folder_totals(&self, job: i64) -> Result<Vec<(String, String, u64)>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT remote, local, messages FROM folders WHERE job_id = ?1 ORDER BY remote",
        )?;
        let rows = st.query_map([job], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)?.max(0) as u64))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ----- runs and their logs -----

    pub fn start_run(&self, job: i64, trigger: &str) -> Result<i64> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO runs(job_id, started_at, trigger) VALUES (?1, ?2, ?3)",
            params![job, rexmail_store::now(), trigger],
        )?;
        let id = conn.last_insert_rowid();
        // Keep the newest runs only.
        conn.execute(
            "DELETE FROM runs WHERE job_id = ?1 AND id NOT IN
                (SELECT id FROM runs WHERE job_id = ?1 ORDER BY id DESC LIMIT ?2)",
            params![job, KEEP_RUNS],
        )?;
        Ok(id)
    }

    pub fn update_run(&self, run: i64, counts: &Counts) -> Result<()> {
        self.conn().execute(
            "UPDATE runs SET counts = ?2 WHERE id = ?1",
            params![run, serde_json::to_string(counts).unwrap_or_default()],
        )?;
        Ok(())
    }

    pub fn end_run(&self, run: i64, status: &str, counts: &Counts, error: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE runs SET status = ?2, counts = ?3, error = ?4, finished_at = ?5 WHERE id = ?1",
            params![
                run,
                status,
                serde_json::to_string(counts).unwrap_or_default(),
                error,
                rexmail_store::now()
            ],
        )?;
        Ok(())
    }

    /// Adds a log line to a run, up to [`MAX_LOG_LINES`].
    pub fn log(&self, run: i64, level: &str, message: &str) -> Result<()> {
        let conn = self.conn();
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM run_log WHERE run_id = ?1",
            [run],
            |r| r.get(0),
        )?;
        if n < MAX_LOG_LINES {
            let msg: String = message.chars().take(1000).collect();
            conn.execute(
                "INSERT INTO run_log(run_id, at, level, message) VALUES (?1, ?2, ?3, ?4)",
                params![run, rexmail_store::now(), level, msg],
            )?;
        } else if n == MAX_LOG_LINES {
            conn.execute(
                "INSERT INTO run_log(run_id, at, level, message)
                 VALUES (?1, ?2, 'warn', 'more lines were left out')",
                params![run, rexmail_store::now()],
            )?;
        }
        Ok(())
    }

    pub fn runs(&self, job: i64, limit: u32) -> Result<Vec<Run>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, job_id, started_at, finished_at, status, trigger, counts, error
             FROM runs WHERE job_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = st.query_map(params![job, limit], row_to_run)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn run(&self, run: i64) -> Result<Option<Run>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, job_id, started_at, finished_at, status, trigger, counts, error
                 FROM runs WHERE id = ?1",
                [run],
                row_to_run,
            )
            .optional()?)
    }

    pub fn run_log(&self, run: i64) -> Result<Vec<LogLine>> {
        let conn = self.conn();
        let mut st =
            conn.prepare("SELECT at, level, message FROM run_log WHERE run_id = ?1 ORDER BY id")?;
        let rows = st.query_map([run], |r| {
            Ok(LogLine {
                at: r.get(0)?,
                level: r.get(1)?,
                message: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ----- settings -----

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO settings(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = ?2",
            params![key, value],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> JobSettings {
        JobSettings {
            name: "old provider".into(),
            host: "imap.example.net".into(),
            port: 993,
            security: "tls".into(),
            fingerprint: String::new(),
            username: "alice".into(),
            folders: FolderRules::default(),
            mode: "sync".into(),
            interval_minutes: 30,
            enabled: true,
            sync_flags: true,
            mirror_deletes: false,
            max_age_days: 0,
            max_message_mb: 0,
            rate_messages: 0,
            rate_kbps: 0,
        }
    }

    #[test]
    fn jobs_leases_and_progress() {
        let dir = tempfile::tempdir().unwrap();
        let db = JobDb::open_in(dir.path()).unwrap();
        let job = db
            .create(
                1,
                "alice@example.com",
                &settings(),
                false,
                "alice@example.com",
                |id| Ok(format!("sealed-{id}")),
            )
            .unwrap();
        assert_eq!(job.password_sealed, format!("sealed-{}", job.id));
        assert_eq!(db.due(rexmail_store::now()).unwrap(), vec![job.id]);
        assert!(db.claim(job.id, "a", rexmail_store::now() + 60).unwrap());
        assert!(!db.claim(job.id, "b", rexmail_store::now() + 60).unwrap());
        assert!(db.due(rexmail_store::now()).unwrap().is_empty());
        db.finish(job.id, "a", "ok", "", rexmail_store::now() + 1800, true)
            .unwrap();
        assert!(db.due(rexmail_store::now()).unwrap().is_empty());
        db.request_run(job.id).unwrap();
        assert_eq!(db.due(rexmail_store::now()).unwrap(), vec![job.id]);

        let st = FolderState {
            uid_validity: 7,
            last_uid: 3,
            local: "INBOX".into(),
        };
        let seen = Seen {
            uid: 3,
            blob: "b".into(),
            mailbox_id: 1,
            local_uid: 1,
            flags: "\\Seen".into(),
        };
        db.record_copied(job.id, "INBOX", &st, Some(&seen)).unwrap();
        // Progress never goes backwards.
        db.record_copied(
            job.id,
            "INBOX",
            &FolderState {
                last_uid: 2,
                ..st.clone()
            },
            None,
        )
        .unwrap();
        assert_eq!(db.folder_state(job.id, "INBOX").unwrap(), Some(st));
        assert_eq!(db.seen(job.id, "INBOX").unwrap(), vec![seen]);
        db.reset_folder(job.id, "INBOX").unwrap();
        assert!(db.seen(job.id, "INBOX").unwrap().is_empty());

        let run = db.start_run(job.id, "manual").unwrap();
        for i in 0..MAX_LOG_LINES + 10 {
            db.log(run, "info", &format!("line {i}")).unwrap();
        }
        assert_eq!(db.run_log(run).unwrap().len() as i64, MAX_LOG_LINES + 1);
        db.end_run(run, "ok", &Counts::default(), "").unwrap();
        assert_eq!(db.runs(job.id, 10).unwrap()[0].status, "ok");
        db.delete(job.id).unwrap();
        assert!(db.get(job.id).unwrap().is_none());
        assert!(db.run(run).unwrap().is_none());
    }
}

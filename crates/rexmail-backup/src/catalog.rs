//! What the server knows about its backups, in `<data_dir>/backup.db`:
//! where they go, when they run, which archives exist and what each
//! incremental chain already holds.
//!
//! Storage secrets and the backup passphrase are sealed with the vault
//! key; nothing here can open an archive without the vault.

use crate::error::{BackupError, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::{
    collections::HashSet,
    path::Path,
    sync::{Mutex, MutexGuard},
};

pub const DB_FILE: &str = "backup.db";

const MIGRATIONS: &[&str] = &[r#"
    CREATE TABLE targets (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        path TEXT NOT NULL DEFAULT '',
        endpoint TEXT NOT NULL DEFAULT '',
        region TEXT NOT NULL DEFAULT '',
        bucket TEXT NOT NULL DEFAULT '',
        prefix TEXT NOT NULL DEFAULT '',
        access_key TEXT NOT NULL DEFAULT '',
        secret_key TEXT NOT NULL DEFAULT '',
        path_style INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE schedules (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL DEFAULT '',
        target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
        scope TEXT NOT NULL,
        every TEXT NOT NULL,
        at_minute INTEGER NOT NULL DEFAULT 0,
        weekday INTEGER NOT NULL DEFAULT 0,
        full_every INTEGER NOT NULL DEFAULT 7,
        keep INTEGER NOT NULL DEFAULT 7,
        enabled INTEGER NOT NULL DEFAULT 1,
        next_run_at INTEGER NOT NULL DEFAULT 0,
        run_now INTEGER NOT NULL DEFAULT 0,
        last_run_at INTEGER NOT NULL DEFAULT 0,
        last_status TEXT NOT NULL DEFAULT 'never',
        last_error TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
    );
    CREATE TABLE archives (
        id TEXT PRIMARY KEY,
        target_id INTEGER,
        schedule_id INTEGER,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        scope TEXT NOT NULL,
        parent TEXT,
        chain TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        size INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        blobs INTEGER NOT NULL DEFAULT 0,
        messages INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'ok',
        verified_at INTEGER NOT NULL DEFAULT 0,
        note TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX archives_target ON archives(target_id, created_at);
    CREATE INDEX archives_schedule ON archives(schedule_id, created_at);
    CREATE TABLE chain_blobs (
        chain TEXT NOT NULL,
        blob BLOB NOT NULL,
        PRIMARY KEY (chain, blob)
    ) WITHOUT ROWID;
    CREATE TABLE runs (
        id INTEGER PRIMARY KEY,
        schedule_id INTEGER,
        action TEXT NOT NULL,
        scope TEXT NOT NULL DEFAULT '',
        target_id INTEGER,
        started_at INTEGER NOT NULL,
        finished_at INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'running',
        archive_id TEXT,
        actor TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
"#];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TargetRow {
    pub id: i64,
    pub name: String,
    /// `local` or `s3`.
    pub kind: String,
    pub path: String,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key: String,
    #[serde(skip)]
    pub secret_sealed: String,
    pub path_style: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Schedule {
    pub id: i64,
    pub name: String,
    pub target_id: i64,
    /// `server`, `domain:<name>` or `account:<address>`.
    pub scope: String,
    /// `hourly`, `daily` or `weekly`.
    pub every: String,
    /// Minute of the day (daily, weekly) or of the hour (hourly), UTC.
    pub at_minute: u32,
    /// 0 is Monday (weekly).
    pub weekday: u32,
    /// A full backup after this many incremental ones (whole server).
    pub full_every: u32,
    /// Full backups (with their incrementals) or archives to keep.
    pub keep: u32,
    pub enabled: bool,
    pub next_run_at: i64,
    pub run_now: bool,
    pub last_run_at: i64,
    pub last_status: String,
    pub last_error: String,
    pub created_at: i64,
}

/// A schedule's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleSettings {
    pub name: String,
    pub target_id: i64,
    pub scope: String,
    pub every: String,
    pub at_minute: u32,
    pub weekday: u32,
    pub full_every: u32,
    pub keep: u32,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArchiveRow {
    pub id: String,
    pub target_id: Option<i64>,
    pub schedule_id: Option<i64>,
    pub name: String,
    pub kind: String,
    pub scope: String,
    pub parent: Option<String>,
    /// Id of the full archive the chain starts with.
    pub chain: String,
    pub created_at: i64,
    pub size: u64,
    pub sha256: String,
    pub blobs: u64,
    pub messages: u64,
    /// `ok`, `missing` (not found in its target) or `deleted`.
    pub status: String,
    pub verified_at: i64,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunRow {
    pub id: i64,
    pub schedule_id: Option<i64>,
    pub action: String,
    pub scope: String,
    pub target_id: Option<i64>,
    pub started_at: i64,
    pub finished_at: i64,
    pub status: String,
    pub archive_id: Option<String>,
    pub actor: String,
    pub detail: String,
    pub error: String,
}

pub struct Catalog {
    conn: Mutex<Connection>,
}

const TARGET_COLS: &str = "id, name, kind, path, endpoint, region, bucket, prefix, access_key, secret_key, path_style, created_at";
const SCHEDULE_COLS: &str =
    "id, name, target_id, scope, every, at_minute, weekday, full_every, keep, enabled,
    next_run_at, run_now, last_run_at, last_status, last_error, created_at";
const ARCHIVE_COLS: &str =
    "id, target_id, schedule_id, name, kind, scope, parent, chain, created_at, size,
    sha256, blobs, messages, status, verified_at, note";
const RUN_COLS: &str = "id, schedule_id, action, scope, target_id, started_at, finished_at, status, archive_id, actor, detail, error";

fn target_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TargetRow> {
    Ok(TargetRow {
        id: r.get(0)?,
        name: r.get(1)?,
        kind: r.get(2)?,
        path: r.get(3)?,
        endpoint: r.get(4)?,
        region: r.get(5)?,
        bucket: r.get(6)?,
        prefix: r.get(7)?,
        access_key: r.get(8)?,
        secret_sealed: r.get(9)?,
        path_style: r.get(10)?,
        created_at: r.get(11)?,
    })
}

fn schedule_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Schedule> {
    Ok(Schedule {
        id: r.get(0)?,
        name: r.get(1)?,
        target_id: r.get(2)?,
        scope: r.get(3)?,
        every: r.get(4)?,
        at_minute: r.get(5)?,
        weekday: r.get(6)?,
        full_every: r.get(7)?,
        keep: r.get(8)?,
        enabled: r.get(9)?,
        next_run_at: r.get(10)?,
        run_now: r.get(11)?,
        last_run_at: r.get(12)?,
        last_status: r.get(13)?,
        last_error: r.get(14)?,
        created_at: r.get(15)?,
    })
}

fn archive_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ArchiveRow> {
    Ok(ArchiveRow {
        id: r.get(0)?,
        target_id: r.get(1)?,
        schedule_id: r.get(2)?,
        name: r.get(3)?,
        kind: r.get(4)?,
        scope: r.get(5)?,
        parent: r.get(6)?,
        chain: r.get(7)?,
        created_at: r.get(8)?,
        size: r.get::<_, i64>(9)?.max(0) as u64,
        sha256: r.get(10)?,
        blobs: r.get::<_, i64>(11)?.max(0) as u64,
        messages: r.get::<_, i64>(12)?.max(0) as u64,
        status: r.get(13)?,
        verified_at: r.get(14)?,
        note: r.get(15)?,
    })
}

fn run_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RunRow> {
    Ok(RunRow {
        id: r.get(0)?,
        schedule_id: r.get(1)?,
        action: r.get(2)?,
        scope: r.get(3)?,
        target_id: r.get(4)?,
        started_at: r.get(5)?,
        finished_at: r.get(6)?,
        status: r.get(7)?,
        archive_id: r.get(8)?,
        actor: r.get(9)?,
        detail: r.get(10)?,
        error: r.get(11)?,
    })
}

/// The next time a schedule runs after `now` (UTC).
pub fn next_run(every: &str, at_minute: u32, weekday: u32, now: i64) -> i64 {
    match every {
        "hourly" => {
            let t = now - now.rem_euclid(3600) + (at_minute % 60) as i64 * 60;
            if t <= now { t + 3600 } else { t }
        }
        "weekly" => {
            let day = now.div_euclid(86_400);
            // 1970-01-01 was a Thursday: day 0 is weekday 3.
            let dow = (day + 3).rem_euclid(7);
            let ahead = (weekday as i64 - dow).rem_euclid(7);
            let t = (day + ahead) * 86_400 + (at_minute % 1440) as i64 * 60;
            if t <= now { t + 7 * 86_400 } else { t }
        }
        _ => {
            let t = now - now.rem_euclid(86_400) + (at_minute % 1440) as i64 * 60;
            if t <= now { t + 86_400 } else { t }
        }
    }
}

impl Catalog {
    pub fn open_in(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let mut conn = Connection::open(data_dir.join(DB_FILE))?;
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
        Ok(Catalog {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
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

    pub fn set_setting(&self, key: &str, value: Option<&str>) -> Result<()> {
        let c = self.conn();
        match value {
            Some(v) => c.execute(
                "INSERT INTO settings(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2",
                params![key, v],
            )?,
            None => c.execute("DELETE FROM settings WHERE key = ?1", [key])?,
        };
        Ok(())
    }

    // ----- targets -----

    #[allow(clippy::too_many_arguments)]
    pub fn add_target(
        &self,
        name: &str,
        kind: &str,
        path: &str,
        endpoint: &str,
        region: &str,
        bucket: &str,
        prefix: &str,
        access_key: &str,
        path_style: bool,
        seal: impl FnOnce(i64) -> Result<String>,
    ) -> Result<TargetRow> {
        let id = {
            let mut c = self.conn();
            let tx = c.transaction()?;
            tx.execute(
                "INSERT INTO targets(name, kind, path, endpoint, region, bucket, prefix, access_key, path_style, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![name, kind, path, endpoint, region, bucket, prefix, access_key, path_style, rexmail_store::now()],
            )?;
            let id = tx.last_insert_rowid();
            let sealed = seal(id)?;
            tx.execute(
                "UPDATE targets SET secret_key = ?2 WHERE id = ?1",
                params![id, sealed],
            )?;
            tx.commit()?;
            id
        };
        self.target(id)?
            .ok_or_else(|| BackupError::NotFound(format!("target {id}")))
    }

    pub fn target(&self, id: i64) -> Result<Option<TargetRow>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {TARGET_COLS} FROM targets WHERE id = ?1"),
                [id],
                target_row,
            )
            .optional()?)
    }

    pub fn targets(&self) -> Result<Vec<TargetRow>> {
        let c = self.conn();
        let mut st = c.prepare(&format!(
            "SELECT {TARGET_COLS} FROM targets ORDER BY name, id"
        ))?;
        Ok(st
            .query_map([], target_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn delete_target(&self, id: i64) -> Result<()> {
        let c = self.conn();
        c.execute(
            "UPDATE archives SET target_id = NULL, note = 'its storage was removed' WHERE target_id = ?1",
            [id],
        )?;
        if c.execute("DELETE FROM targets WHERE id = ?1", [id])? == 0 {
            return Err(BackupError::NotFound(format!("target {id}")));
        }
        Ok(())
    }

    // ----- schedules -----

    pub fn add_schedule(&self, s: &ScheduleSettings) -> Result<Schedule> {
        let now = rexmail_store::now();
        let next = next_run(&s.every, s.at_minute, s.weekday, now);
        let id = {
            let c = self.conn();
            c.execute(
                "INSERT INTO schedules(name, target_id, scope, every, at_minute, weekday, full_every, keep, enabled, next_run_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![s.name, s.target_id, s.scope, s.every, s.at_minute, s.weekday, s.full_every, s.keep, s.enabled, next, now],
            )?;
            c.last_insert_rowid()
        };
        self.schedule(id)?
            .ok_or_else(|| BackupError::NotFound(format!("schedule {id}")))
    }

    pub fn update_schedule(&self, id: i64, s: &ScheduleSettings) -> Result<Schedule> {
        let next = next_run(&s.every, s.at_minute, s.weekday, rexmail_store::now());
        let n = self.conn().execute(
            "UPDATE schedules SET name = ?2, target_id = ?3, scope = ?4, every = ?5, at_minute = ?6, weekday = ?7,
                full_every = ?8, keep = ?9, enabled = ?10, next_run_at = ?11 WHERE id = ?1",
            params![id, s.name, s.target_id, s.scope, s.every, s.at_minute, s.weekday, s.full_every, s.keep, s.enabled, next],
        )?;
        if n == 0 {
            return Err(BackupError::NotFound(format!("schedule {id}")));
        }
        self.schedule(id)?
            .ok_or_else(|| BackupError::NotFound(format!("schedule {id}")))
    }

    pub fn schedule(&self, id: i64) -> Result<Option<Schedule>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {SCHEDULE_COLS} FROM schedules WHERE id = ?1"),
                [id],
                schedule_row,
            )
            .optional()?)
    }

    pub fn schedules(&self) -> Result<Vec<Schedule>> {
        let c = self.conn();
        let mut st = c.prepare(&format!(
            "SELECT {SCHEDULE_COLS} FROM schedules ORDER BY id"
        ))?;
        Ok(st
            .query_map([], schedule_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn delete_schedule(&self, id: i64) -> Result<()> {
        if self
            .conn()
            .execute("DELETE FROM schedules WHERE id = ?1", [id])?
            == 0
        {
            return Err(BackupError::NotFound(format!("schedule {id}")));
        }
        Ok(())
    }

    pub fn request_schedule(&self, id: i64) -> Result<()> {
        if self
            .conn()
            .execute("UPDATE schedules SET run_now = 1 WHERE id = ?1", [id])?
            == 0
        {
            return Err(BackupError::NotFound(format!("schedule {id}")));
        }
        Ok(())
    }

    pub fn due_schedules(&self, now: i64) -> Result<Vec<i64>> {
        let c = self.conn();
        let mut st = c.prepare(
            "SELECT id FROM schedules WHERE run_now OR (enabled AND next_run_at <= ?1) ORDER BY run_now DESC, next_run_at",
        )?;
        Ok(st
            .query_map([now], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn schedule_done(&self, id: i64, status: &str, error: &str) -> Result<()> {
        let Some(s) = self.schedule(id)? else {
            return Ok(());
        };
        let now = rexmail_store::now();
        self.conn().execute(
            "UPDATE schedules SET run_now = 0, last_run_at = ?2, last_status = ?3, last_error = ?4, next_run_at = ?5 WHERE id = ?1",
            params![id, now, status, error, next_run(&s.every, s.at_minute, s.weekday, now)],
        )?;
        Ok(())
    }

    // ----- archives -----

    pub fn add_archive(&self, a: &ArchiveRow, blobs: &[String]) -> Result<()> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        tx.execute(
            &format!("INSERT INTO archives({ARCHIVE_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"),
            params![
                a.id, a.target_id, a.schedule_id, a.name, a.kind, a.scope, a.parent, a.chain, a.created_at,
                a.size as i64, a.sha256, a.blobs as i64, a.messages as i64, a.status, a.verified_at, a.note
            ],
        )?;
        if a.kind == "full" || a.kind == "incremental" {
            let mut st =
                tx.prepare("INSERT OR IGNORE INTO chain_blobs(chain, blob) VALUES (?1, ?2)")?;
            for b in blobs {
                let raw = hex::decode(b).map_err(|_| BackupError::Invalid("blob id".into()))?;
                st.execute(params![a.chain, raw])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn archive(&self, id: &str) -> Result<Option<ArchiveRow>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {ARCHIVE_COLS} FROM archives WHERE id = ?1"),
                [id],
                archive_row,
            )
            .optional()?)
    }

    pub fn archive_by_name(&self, target: i64, name: &str) -> Result<Option<ArchiveRow>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {ARCHIVE_COLS} FROM archives WHERE target_id = ?1 AND name = ?2"),
                params![target, name],
                archive_row,
            )
            .optional()?)
    }

    /// Archives, newest first.
    pub fn archives(&self, include_deleted: bool) -> Result<Vec<ArchiveRow>> {
        let c = self.conn();
        let mut st = c.prepare(&format!(
            "SELECT {ARCHIVE_COLS} FROM archives WHERE ?1 OR status != 'deleted' ORDER BY created_at DESC, rowid DESC"
        ))?;
        Ok(st
            .query_map([include_deleted], archive_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn schedule_archives(&self, schedule: i64) -> Result<Vec<ArchiveRow>> {
        let c = self.conn();
        let mut st = c.prepare(&format!(
            "SELECT {ARCHIVE_COLS} FROM archives WHERE schedule_id = ?1 AND status = 'ok' ORDER BY created_at DESC, rowid DESC"
        ))?;
        Ok(st
            .query_map([schedule], archive_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn set_archive_status(&self, id: &str, status: &str, note: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE archives SET status = ?2, note = ?3 WHERE id = ?1",
            params![id, status, note],
        )?;
        Ok(())
    }

    pub fn set_verified(&self, id: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE archives SET verified_at = ?2, status = 'ok', note = '' WHERE id = ?1",
            params![id, rexmail_store::now()],
        )?;
        Ok(())
    }

    /// Message files a chain holds.
    pub fn chain_blobs(&self, chain: &str) -> Result<HashSet<String>> {
        let c = self.conn();
        let mut st = c.prepare("SELECT blob FROM chain_blobs WHERE chain = ?1")?;
        let rows = st.query_map([chain], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = HashSet::new();
        for r in rows {
            out.insert(hex::encode(r?));
        }
        Ok(out)
    }

    pub fn forget_chain(&self, chain: &str) -> Result<()> {
        self.conn()
            .execute("DELETE FROM chain_blobs WHERE chain = ?1", [chain])?;
        Ok(())
    }

    /// Archives that build on `id`.
    pub fn children(&self, id: &str) -> Result<Vec<ArchiveRow>> {
        let c = self.conn();
        let mut st = c.prepare(&format!(
            "SELECT {ARCHIVE_COLS} FROM archives WHERE parent = ?1 AND status != 'deleted'"
        ))?;
        Ok(st
            .query_map([id], archive_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    // ----- runs -----

    pub fn start_run(
        &self,
        schedule: Option<i64>,
        action: &str,
        scope: &str,
        target: Option<i64>,
        actor: &str,
    ) -> Result<i64> {
        let c = self.conn();
        c.execute(
            "INSERT INTO runs(schedule_id, action, scope, target_id, started_at, actor) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![schedule, action, scope, target, rexmail_store::now(), actor],
        )?;
        let id = c.last_insert_rowid();
        c.execute(
            "DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT 500)",
            [],
        )?;
        Ok(id)
    }

    pub fn end_run(
        &self,
        id: i64,
        status: &str,
        archive: Option<&str>,
        detail: &str,
        error: &str,
    ) -> Result<()> {
        self.conn().execute(
            "UPDATE runs SET status = ?2, archive_id = ?3, detail = ?4, error = ?5, finished_at = ?6 WHERE id = ?1",
            params![id, status, archive, detail, error, rexmail_store::now()],
        )?;
        Ok(())
    }

    pub fn runs(&self, limit: u32) -> Result<Vec<RunRow>> {
        let c = self.conn();
        let mut st = c.prepare(&format!(
            "SELECT {RUN_COLS} FROM runs ORDER BY id DESC LIMIT ?1"
        ))?;
        Ok(st
            .query_map([limit], run_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Runs a crash left open.
    pub fn close_stale_runs(&self) -> Result<usize> {
        Ok(self.conn().execute(
            "UPDATE runs SET status = 'interrupted', finished_at = ?1 WHERE status = 'running'",
            [rexmail_store::now()],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_times() {
        // 2026-12-12 is a Saturday; 10:30 UTC.
        let now = 1_797_071_400;
        assert_eq!(
            next_run("hourly", 15, 0, now),
            now - 30 * 60 + 3600 + 15 * 60
        );
        let today = now - now.rem_euclid(86_400);
        assert_eq!(next_run("daily", 3 * 60, 0, now), today + 86_400 + 3 * 3600);
        assert_eq!(next_run("daily", 23 * 60, 0, now), today + 23 * 3600);
        // Next Monday (weekday 0) 02:00 is two days ahead.
        assert_eq!(next_run("weekly", 120, 0, now), today + 2 * 86_400 + 7200);
        // Saturday (5) at 01:00 has passed today: next week.
        assert_eq!(next_run("weekly", 60, 5, now), today + 7 * 86_400 + 3600);
    }

    #[test]
    fn archives_and_chains() {
        let dir = tempfile::tempdir().unwrap();
        let c = Catalog::open_in(dir.path()).unwrap();
        let t = c
            .add_target("disk", "local", "/b", "", "", "", "", "", true, |_| {
                Ok(String::new())
            })
            .unwrap();
        let s = c
            .add_schedule(&ScheduleSettings {
                name: "nightly".into(),
                target_id: t.id,
                scope: "server".into(),
                every: "daily".into(),
                at_minute: 120,
                weekday: 0,
                full_every: 6,
                keep: 2,
                enabled: true,
            })
            .unwrap();
        assert!(s.next_run_at > rexmail_store::now());
        let row = ArchiveRow {
            id: "a".repeat(32),
            target_id: Some(t.id),
            schedule_id: Some(s.id),
            name: "x.rxb".into(),
            kind: "full".into(),
            scope: "server".into(),
            parent: None,
            chain: "a".repeat(32),
            created_at: 1,
            size: 10,
            sha256: String::new(),
            blobs: 1,
            messages: 1,
            status: "ok".into(),
            verified_at: 0,
            note: String::new(),
        };
        c.add_archive(&row, &["ab".repeat(32)]).unwrap();
        assert!(
            c.chain_blobs(&row.chain)
                .unwrap()
                .contains(&"ab".repeat(32))
        );
        assert_eq!(c.schedule_archives(s.id).unwrap().len(), 1);
        c.request_schedule(s.id).unwrap();
        assert_eq!(c.due_schedules(rexmail_store::now()).unwrap(), vec![s.id]);
        c.schedule_done(s.id, "ok", "").unwrap();
        assert!(c.due_schedules(rexmail_store::now()).unwrap().is_empty());
        c.delete_target(t.id).unwrap();
        assert!(
            c.schedule(s.id).unwrap().is_none(),
            "its schedules go with it"
        );
        assert_eq!(c.archive(&row.id).unwrap().unwrap().target_id, None);
    }
}

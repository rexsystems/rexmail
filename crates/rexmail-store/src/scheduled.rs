//! Mail a signed-in person wrote now and asked to send later. Each row
//! waits here, with its message stored as a blob, until its time; the
//! sender can look at it, send it at once or call it off until then.

use crate::{Result, Store, StoreError, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE scheduled (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        rcpts TEXT NOT NULL,
        blob TEXT NOT NULL,
        size INTEGER NOT NULL,
        subject TEXT NOT NULL DEFAULT '',
        send_at INTEGER NOT NULL,
        keep_sent INTEGER NOT NULL DEFAULT 1,
        via TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'sending', 'failed')),
        error TEXT NOT NULL DEFAULT '',
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX scheduled_due ON scheduled(status, send_at);
    CREATE INDEX scheduled_account ON scheduled(account_id, send_at);
"#;

/// Most messages one account may have waiting.
pub const MAX_SCHEDULED: usize = 500;
/// How far ahead a message may be held, in seconds (a year and a day).
pub const MAX_SCHEDULE_AHEAD: i64 = 366 * 86_400;

/// Where a held message stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduledStatus {
    /// Waiting for its time.
    Pending,
    /// Being sent right now.
    Sending,
    /// Its time came and it couldn't be sent; it waits for its sender.
    Failed,
}

impl ScheduledStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ScheduledStatus::Pending => "pending",
            ScheduledStatus::Sending => "sending",
            ScheduledStatus::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "sending" => ScheduledStatus::Sending,
            "failed" => ScheduledStatus::Failed,
            _ => ScheduledStatus::Pending,
        }
    }
}

/// One message waiting to be sent.
#[derive(Debug, Clone, PartialEq)]
pub struct Scheduled {
    pub id: i64,
    pub account_id: i64,
    pub rcpts: Vec<String>,
    pub blob: String,
    pub size: u32,
    pub subject: String,
    pub send_at: i64,
    /// Keep a copy in Sent once it goes.
    pub keep_sent: bool,
    /// How it came in, for the Received header when it goes.
    pub via: String,
    pub status: ScheduledStatus,
    /// Why it failed, when it did.
    pub error: String,
    pub attempts: u32,
    pub created_at: i64,
}

/// What a new held message needs.
pub struct NewScheduled<'a> {
    pub account_id: i64,
    pub rcpts: &'a [String],
    pub blob: &'a str,
    pub size: u32,
    pub subject: &'a str,
    pub send_at: i64,
    pub keep_sent: bool,
    pub via: &'a str,
}

const COLUMNS: &str = "id, account_id, rcpts, blob, size, subject, send_at, keep_sent, via, \
                       status, error, attempts, created_at";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Scheduled> {
    let rcpts: String = r.get(2)?;
    let status: String = r.get(9)?;
    Ok(Scheduled {
        id: r.get(0)?,
        account_id: r.get(1)?,
        rcpts: rcpts.lines().map(str::to_owned).collect(),
        blob: r.get(3)?,
        size: r.get(4)?,
        subject: r.get(5)?,
        send_at: r.get(6)?,
        keep_sent: r.get(7)?,
        via: r.get(8)?,
        status: ScheduledStatus::parse(&status),
        error: r.get(10)?,
        attempts: r.get(11)?,
        created_at: r.get(12)?,
    })
}

/// Checks a time to send at: in the future, within a year and a day.
pub fn check_send_at(send_at: i64, t: i64) -> Result<()> {
    if send_at <= t {
        return Err(StoreError::Invalid("pick a time that hasn't passed".into()));
    }
    if send_at > t + MAX_SCHEDULE_AHEAD {
        return Err(StoreError::Invalid(
            "mail can be held for a year at most".into(),
        ));
    }
    Ok(())
}

impl Store {
    /// Holds a message until `send_at`. Returns its id.
    pub fn schedule_message(&self, m: &NewScheduled<'_>) -> Result<i64> {
        let t = now();
        check_send_at(m.send_at, t)?;
        if m.rcpts.is_empty() {
            return Err(StoreError::Invalid("add at least one recipient".into()));
        }
        let conn = self.conn();
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM scheduled WHERE account_id = ?1",
            [m.account_id],
            |r| r.get(0),
        )?;
        if n as usize >= MAX_SCHEDULED {
            return Err(StoreError::Invalid(format!(
                "{MAX_SCHEDULED} messages are already waiting to be sent"
            )));
        }
        let subject: String = m
            .subject
            .replace(['\r', '\n'], " ")
            .chars()
            .take(200)
            .collect();
        conn.execute(
            "INSERT INTO scheduled(account_id, rcpts, blob, size, subject, send_at, keep_sent,
                 via, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                m.account_id,
                m.rcpts.join("\n"),
                m.blob,
                m.size,
                subject,
                m.send_at,
                m.keep_sent,
                m.via,
                t
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// An account's waiting and failed messages, soonest first.
    pub fn scheduled_for(&self, account_id: i64) -> Result<Vec<Scheduled>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM scheduled WHERE account_id = ?1 ORDER BY send_at, id"
        ))?;
        let out = st
            .query_map([account_id], row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(out)
    }

    pub fn scheduled(&self, account_id: i64, id: i64) -> Result<Option<Scheduled>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {COLUMNS} FROM scheduled WHERE account_id = ?1 AND id = ?2"),
                params![account_id, id],
                row,
            )
            .optional()?)
    }

    /// Calls off a waiting or failed message and returns it, so its
    /// sender can have it back as a draft. One being sent right now
    /// can't be called off.
    pub fn cancel_scheduled(&self, account_id: i64, id: i64) -> Result<Option<Scheduled>> {
        let conn = self.conn();
        Ok(conn
            .query_row(
                &format!(
                    "DELETE FROM scheduled WHERE account_id = ?1 AND id = ?2
                     AND status IN ('pending', 'failed') RETURNING {COLUMNS}"
                ),
                params![account_id, id],
                row,
            )
            .optional()?)
    }

    /// Moves a waiting or failed message to a new time (now, to send it
    /// at once). True when there was one to move.
    pub fn move_scheduled(&self, account_id: i64, id: i64, send_at: i64) -> Result<bool> {
        let t = now();
        if send_at > t {
            check_send_at(send_at, t)?;
        }
        let n = self.conn().execute(
            "UPDATE scheduled SET send_at = ?3, status = 'pending', error = '', attempts = 0
             WHERE account_id = ?1 AND id = ?2 AND status IN ('pending', 'failed')",
            params![account_id, id, send_at.max(0)],
        )?;
        Ok(n > 0)
    }

    /// Takes up to `limit` messages whose time has come and marks them as
    /// being sent, so no other run takes them too.
    pub fn claim_due(&self, t: i64, limit: usize) -> Result<Vec<Scheduled>> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let out = {
            let mut st = tx.prepare_cached(&format!(
                "UPDATE scheduled SET status = 'sending', attempts = attempts + 1
                 WHERE id IN (SELECT id FROM scheduled WHERE status = 'pending' AND send_at <= ?1
                              ORDER BY send_at, id LIMIT ?2)
                 RETURNING {COLUMNS}"
            ))?;
            st.query_map(params![t, limit as i64], row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        tx.commit()?;
        Ok(out)
    }

    /// The message went: it no longer waits.
    pub fn scheduled_sent(&self, id: i64) -> Result<()> {
        self.conn()
            .execute("DELETE FROM scheduled WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Tries a message again later, after something that may pass (a
    /// sending limit, say).
    pub fn scheduled_retry(&self, id: i64, send_at: i64, why: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE scheduled SET status = 'pending', send_at = ?2, error = ?3 WHERE id = ?1",
            params![id, send_at, why],
        )?;
        Ok(())
    }

    /// The message couldn't be sent; it waits for its sender to look.
    pub fn scheduled_failed(&self, id: i64, why: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE scheduled SET status = 'failed', error = ?2 WHERE id = ?1",
            params![id, why],
        )?;
        Ok(())
    }

    /// After a restart, a message marked as being sent may or may not
    /// have gone. Sending it again could send it twice, so it is marked
    /// failed for its sender to check. Returns how many there were.
    pub fn scheduled_interrupted(&self) -> Result<usize> {
        Ok(self.conn().execute(
            "UPDATE scheduled SET status = 'failed',
                 error = 'The server stopped while sending this. Check Sent before sending it again.'
             WHERE status = 'sending'",
            [],
        )?)
    }

    /// A short fingerprint of an account's held messages, which changes
    /// whenever one is added, moved or removed.
    pub fn scheduled_state(&self, account_id: i64) -> Result<String> {
        let (n, sum): (i64, i64) = self.conn().query_row(
            "SELECT COUNT(*), COALESCE(SUM(id * 31 + send_at + attempts), 0) FROM scheduled
             WHERE account_id = ?1",
            [account_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(format!("{n}.{sum:x}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store, i64) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        st.create_account("ana@example.com", "x").unwrap();
        let id = st
            .account_by_address("ana@example.com")
            .unwrap()
            .unwrap()
            .id;
        (dir, st, id)
    }

    fn new<'a>(id: i64, rcpts: &'a [String], at: i64) -> NewScheduled<'a> {
        NewScheduled {
            account_id: id,
            rcpts,
            blob: "00",
            size: 2,
            subject: "Report\r\nBcc: x",
            send_at: at,
            keep_sent: true,
            via: "HTTPSA",
        }
    }

    #[test]
    fn held_until_its_time_then_claimed_once() {
        let (_d, st, id) = store();
        let to = vec!["bob@example.org".to_owned()];
        let t = now();
        assert!(st.schedule_message(&new(id, &to, t - 5)).is_err());
        assert!(
            st.schedule_message(&new(id, &to, t + MAX_SCHEDULE_AHEAD + 60))
                .is_err()
        );
        assert!(st.schedule_message(&new(id, &[], t + 60)).is_err());
        let s = st.schedule_message(&new(id, &to, t + 3600)).unwrap();
        let list = st.scheduled_for(id).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].subject, "Report  Bcc: x");
        assert_eq!(list[0].rcpts, to);
        assert!(st.claim_due(t, 10).unwrap().is_empty());
        let claimed = st.claim_due(t + 3600, 10).unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].status, ScheduledStatus::Sending);
        assert!(
            st.claim_due(t + 7200, 10).unwrap().is_empty(),
            "claimed once"
        );
        // Being sent, it can't be called off.
        assert!(st.cancel_scheduled(id, s).unwrap().is_none());
        st.scheduled_sent(s).unwrap();
        assert!(st.scheduled_for(id).unwrap().is_empty());
    }

    #[test]
    fn called_off_moved_and_interrupted() {
        let (_d, st, id) = store();
        let to = vec!["bob@example.org".to_owned()];
        let t = now();
        let a = st.schedule_message(&new(id, &to, t + 3600)).unwrap();
        let b = st.schedule_message(&new(id, &to, t + 7200)).unwrap();
        let before = st.scheduled_state(id).unwrap();
        assert!(st.move_scheduled(id, a, 0).unwrap(), "send now");
        assert_ne!(st.scheduled_state(id).unwrap(), before);
        assert_eq!(st.claim_due(t, 10).unwrap().len(), 1);
        assert_eq!(st.scheduled_interrupted().unwrap(), 1);
        let failed = st.scheduled(id, a).unwrap().unwrap();
        assert_eq!(failed.status, ScheduledStatus::Failed);
        assert!(failed.error.contains("Check Sent"));
        let gone = st.cancel_scheduled(id, b).unwrap().unwrap();
        assert_eq!(gone.id, b);
        assert!(st.cancel_scheduled(id, b).unwrap().is_none());
        assert!(
            st.cancel_scheduled(id + 1, a).unwrap().is_none(),
            "only the owner"
        );
    }
}

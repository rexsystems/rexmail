//! Web Push: the browsers and phones each person turned notifications on
//! in, the notifications still to send, and the server's VAPID key that
//! push services know it by. Encrypting and sending live in
//! rexmail-delivery.
//!
//! A queued notification holds its whole (small) JSON body, so it needs
//! nothing else once queued and is dropped once sent.

use crate::{Result, Store, StoreError, now};
use rusqlite::{OptionalExtension, Row, params};

pub(crate) const MIGRATION: &str = r#"
    -- The server's VAPID key pair (RFC 8292), made once: P-256, the
    -- private scalar and the uncompressed public point.
    CREATE TABLE push_vapid (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        private_key BLOB NOT NULL,
        public_key BLOB NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE push_subscriptions (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        -- The push service's address for this browser; one browser
        -- belongs to whoever turned it on last.
        endpoint TEXT NOT NULL UNIQUE,
        p256dh TEXT NOT NULL,
        auth TEXT NOT NULL,
        device TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        last_at INTEGER,
        last_ok INTEGER,
        last_status TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX push_subscriptions_account ON push_subscriptions(account_id);
    CREATE TABLE push_jobs (
        id INTEGER PRIMARY KEY,
        subscription_id INTEGER NOT NULL
            REFERENCES push_subscriptions(id) ON DELETE CASCADE,
        payload TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        next_try INTEGER NOT NULL,
        tries INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX push_jobs_due ON push_jobs(next_try);
    CREATE INDEX push_jobs_subscription ON push_jobs(subscription_id);
    CREATE TABLE push_prefs (
        account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        -- Say only "New mail" on the lock screen.
        hide_content INTEGER NOT NULL DEFAULT 0
    );
"#;

/// Most browsers and phones one account may get notifications on.
pub const MAX_PUSH_SUBSCRIPTIONS: usize = 10;
/// Longest push service address.
pub const MAX_PUSH_ENDPOINT: usize = 1024;
/// Most notifications waiting for one browser; past that, new ones are
/// skipped until it catches up.
pub const MAX_PENDING_PUSHES: u64 = 50;
/// Longest name kept for a device.
const MAX_DEVICE: usize = 200;

/// A browser or phone that gets notifications.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushSubscription {
    pub id: i64,
    pub account_id: i64,
    pub endpoint: String,
    /// The browser's P-256 public key, base64url as it gave it.
    pub p256dh: String,
    /// The browser's 16-byte authentication secret, base64url.
    pub auth: String,
    /// What the browser said it was, to tell devices apart.
    pub device: String,
    pub created_at: i64,
    pub last_at: Option<i64>,
    pub last_ok: Option<bool>,
    /// What the last try got back, like `HTTP 201` or `timed out`.
    pub last_status: String,
}

/// A notification due to be sent, with where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushJob {
    pub id: i64,
    pub subscription_id: i64,
    pub account_id: i64,
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
    pub payload: String,
    pub created_at: i64,
    pub tries: u32,
}

const COLUMNS: &str = "id, account_id, endpoint, p256dh, auth, device, created_at, last_at, \
                       last_ok, last_status";

fn row(r: &Row<'_>) -> rusqlite::Result<PushSubscription> {
    Ok(PushSubscription {
        id: r.get(0)?,
        account_id: r.get(1)?,
        endpoint: r.get(2)?,
        p256dh: r.get(3)?,
        auth: r.get(4)?,
        device: r.get(5)?,
        created_at: r.get(6)?,
        last_at: r.get(7)?,
        last_ok: r.get(8)?,
        last_status: r.get(9)?,
    })
}

impl Store {
    /// The server's VAPID key pair (private scalar, public point), if one
    /// was made.
    pub fn vapid_key(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT private_key, public_key FROM push_vapid WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// Keeps this key pair unless one is kept already, and returns the
    /// one that is, so two callers racing agree on one key.
    pub fn keep_vapid_key(&self, private: &[u8], public: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        self.conn().execute(
            "INSERT OR IGNORE INTO push_vapid(id, private_key, public_key, created_at)
             VALUES (1, ?1, ?2, ?3)",
            params![private, public, now()],
        )?;
        self.vapid_key()?
            .ok_or_else(|| StoreError::NotFound("VAPID key".into()))
    }

    /// Adds a browser, or takes it over: the same push address again
    /// just gets its new keys (and, if another account had it, moves
    /// here, since the browser now belongs to whoever turned it on).
    pub fn add_push_subscription(
        &self,
        account_id: i64,
        endpoint: &str,
        p256dh: &str,
        auth: &str,
        device: &str,
    ) -> Result<PushSubscription> {
        if endpoint.is_empty() || endpoint.len() > MAX_PUSH_ENDPOINT {
            return Err(StoreError::Invalid("the push address is too long".into()));
        }
        if p256dh.len() > 200 || auth.len() > 100 {
            return Err(StoreError::Invalid(
                "the browser's keys are too long".into(),
            ));
        }
        let device: String = device
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_DEVICE)
            .collect();
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT account_id FROM push_subscriptions WHERE endpoint = ?1",
                [endpoint],
                |r| r.get(0),
            )
            .optional()?;
        if existing != Some(account_id) {
            let n: i64 = tx.query_row(
                "SELECT COUNT(*) FROM push_subscriptions WHERE account_id = ?1",
                [account_id],
                |r| r.get(0),
            )?;
            if n as usize >= MAX_PUSH_SUBSCRIPTIONS {
                return Err(StoreError::Invalid(format!(
                    "notifications are on in {MAX_PUSH_SUBSCRIPTIONS} browsers already; remove one first"
                )));
            }
        }
        let t = now();
        // A browser changing hands starts over: nothing queued for the
        // last owner goes to the new one.
        if existing.is_some_and(|a| a != account_id) {
            tx.execute(
                "DELETE FROM push_subscriptions WHERE endpoint = ?1",
                [endpoint],
            )?;
        }
        tx.execute(
            "INSERT INTO push_subscriptions(account_id, endpoint, p256dh, auth, device, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(endpoint) DO UPDATE SET p256dh = excluded.p256dh,
                auth = excluded.auth, device = excluded.device",
            params![account_id, endpoint, p256dh, auth, device, t],
        )?;
        let s = tx.query_row(
            &format!("SELECT {COLUMNS} FROM push_subscriptions WHERE endpoint = ?1"),
            [endpoint],
            row,
        )?;
        tx.commit()?;
        Ok(s)
    }

    /// An account's browsers, oldest first.
    pub fn push_subscriptions(&self, account_id: i64) -> Result<Vec<PushSubscription>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM push_subscriptions WHERE account_id = ?1 ORDER BY id"
        ))?;
        let out = st
            .query_map([account_id], row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(out)
    }

    /// Removes one of an account's browsers. True when there was one.
    pub fn delete_push_subscription(&self, account_id: i64, id: i64) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM push_subscriptions WHERE account_id = ?1 AND id = ?2",
            params![account_id, id],
        )? > 0)
    }

    /// Removes an account's browser by its push address. True when there
    /// was one.
    pub fn delete_push_endpoint(&self, account_id: i64, endpoint: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM push_subscriptions WHERE account_id = ?1 AND endpoint = ?2",
            params![account_id, endpoint],
        )? > 0)
    }

    /// Forgets a browser the push service says is gone.
    pub fn forget_push_subscription(&self, id: i64) -> Result<()> {
        self.conn()
            .execute("DELETE FROM push_subscriptions WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Whether the account wants only "New mail" on its lock screens.
    pub fn push_hide_content(&self, account_id: i64) -> Result<bool> {
        Ok(self
            .conn()
            .query_row(
                "SELECT hide_content FROM push_prefs WHERE account_id = ?1",
                [account_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    pub fn set_push_hide_content(&self, account_id: i64, hide: bool) -> Result<()> {
        self.conn().execute(
            "INSERT INTO push_prefs(account_id, hide_content) VALUES (?1, ?2)
             ON CONFLICT(account_id) DO UPDATE SET hide_content = excluded.hide_content",
            params![account_id, hide],
        )?;
        Ok(())
    }

    /// Queues a notification to each of the account's browsers that
    /// isn't too far behind. Returns how many were queued.
    pub fn queue_push(&self, account_id: i64, payload: &str) -> Result<usize> {
        let t = now();
        Ok(self.conn().execute(
            "INSERT INTO push_jobs(subscription_id, payload, created_at, next_try)
             SELECT s.id, ?2, ?3, ?3 FROM push_subscriptions s
             WHERE s.account_id = ?1
               AND (SELECT COUNT(*) FROM push_jobs j WHERE j.subscription_id = s.id) < ?4",
            params![account_id, payload, t, MAX_PENDING_PUSHES as i64],
        )?)
    }

    /// Notifications whose time has come, oldest first.
    pub fn due_push_jobs(&self, limit: usize) -> Result<Vec<PushJob>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT j.id, j.subscription_id, s.account_id, s.endpoint, s.p256dh, s.auth,
                    j.payload, j.created_at, j.tries
             FROM push_jobs j JOIN push_subscriptions s ON s.id = j.subscription_id
             WHERE j.next_try <= ?1 ORDER BY j.next_try, j.id LIMIT ?2",
        )?;
        let out = st
            .query_map(params![now(), limit as i64], |r| {
                Ok(PushJob {
                    id: r.get(0)?,
                    subscription_id: r.get(1)?,
                    account_id: r.get(2)?,
                    endpoint: r.get(3)?,
                    p256dh: r.get(4)?,
                    auth: r.get(5)?,
                    payload: r.get(6)?,
                    created_at: r.get(7)?,
                    tries: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(out)
    }

    /// When the next waiting notification is due, if any is.
    pub fn next_push_job(&self) -> Result<Option<i64>> {
        Ok(self
            .conn()
            .query_row("SELECT MIN(next_try) FROM push_jobs", [], |r| r.get(0))?)
    }

    /// Holds a notification while it is being sent.
    pub fn lease_push_job(&self, id: i64, until: i64) -> Result<()> {
        self.conn().execute(
            "UPDATE push_jobs SET next_try = ?2 WHERE id = ?1",
            params![id, until],
        )?;
        Ok(())
    }

    /// Records how a send went for a browser.
    pub fn record_push_result(&self, subscription_id: i64, ok: bool, status: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE push_subscriptions SET last_at = ?2, last_ok = ?3, last_status = ?4
             WHERE id = ?1",
            params![subscription_id, now(), ok, status],
        )?;
        Ok(())
    }

    /// A notification is done with: sent, or given up on.
    pub fn push_job_done(&self, id: i64) -> Result<()> {
        self.conn()
            .execute("DELETE FROM push_jobs WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Tries a notification again at `at`.
    pub fn push_job_retry(&self, id: i64, at: i64) -> Result<()> {
        self.conn().execute(
            "UPDATE push_jobs SET next_try = ?2, tries = tries + 1 WHERE id = ?1",
            params![id, at],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, Store, i64, i64) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("ana@example.com", "x").unwrap().id;
        let b = st.create_account("bob@example.com", "x").unwrap().id;
        (dir, st, a, b)
    }

    #[test]
    fn the_vapid_key_is_made_once() {
        let (_d, st, ..) = setup();
        assert!(st.vapid_key().unwrap().is_none());
        let first = st.keep_vapid_key(b"one", b"pub one").unwrap();
        let second = st.keep_vapid_key(b"two", b"pub two").unwrap();
        assert_eq!(first, second);
        assert_eq!(first.0, b"one");
    }

    #[test]
    fn browsers_are_added_limited_and_taken_over() {
        let (_d, st, a, b) = setup();
        let s = st
            .add_push_subscription(a, "https://push.example/1", "key", "auth", "Firefox\n")
            .unwrap();
        assert_eq!(s.device, "Firefox");
        // The same browser again only gets new keys.
        let again = st
            .add_push_subscription(a, "https://push.example/1", "key2", "auth2", "Firefox")
            .unwrap();
        assert_eq!((again.id, again.p256dh.as_str()), (s.id, "key2"));
        for i in 2..=MAX_PUSH_SUBSCRIPTIONS {
            st.add_push_subscription(a, &format!("https://push.example/{i}"), "k", "a", "")
                .unwrap();
        }
        assert!(matches!(
            st.add_push_subscription(a, "https://push.example/new", "k", "a", ""),
            Err(StoreError::Invalid(_))
        ));
        assert!(
            st.add_push_subscription(a, &"x".repeat(MAX_PUSH_ENDPOINT + 1), "k", "a", "")
                .is_err()
        );

        // A queued notification doesn't follow the browser to Bob.
        assert_eq!(st.queue_push(a, "{}").unwrap(), MAX_PUSH_SUBSCRIPTIONS);
        let moved = st
            .add_push_subscription(b, "https://push.example/1", "kb", "ab", "")
            .unwrap();
        assert_eq!(moved.account_id, b);
        assert_eq!(
            st.push_subscriptions(a).unwrap().len(),
            MAX_PUSH_SUBSCRIPTIONS - 1
        );
        assert!(
            st.due_push_jobs(100)
                .unwrap()
                .iter()
                .all(|j| j.account_id == a)
        );

        // People only remove their own.
        assert!(!st.delete_push_subscription(a, moved.id).unwrap());
        assert!(
            !st.delete_push_endpoint(a, "https://push.example/1")
                .unwrap()
        );
        assert!(
            st.delete_push_endpoint(b, "https://push.example/1")
                .unwrap()
        );
    }

    #[test]
    fn notifications_queue_send_and_retry() {
        let (_d, st, a, b) = setup();
        let s = st
            .add_push_subscription(a, "https://push.example/1", "k", "a", "")
            .unwrap();
        assert_eq!(st.queue_push(b, "{}").unwrap(), 0, "Bob has no browsers");
        assert_eq!(st.queue_push(a, r#"{"uid":1}"#).unwrap(), 1);
        let jobs = st.due_push_jobs(10).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].payload, r#"{"uid":1}"#);
        assert_eq!(jobs[0].endpoint, "https://push.example/1");
        st.lease_push_job(jobs[0].id, now() + 60).unwrap();
        assert!(st.due_push_jobs(10).unwrap().is_empty());
        st.push_job_retry(jobs[0].id, now() - 1).unwrap();
        let again = st.due_push_jobs(10).unwrap();
        assert_eq!(again[0].tries, 1);
        st.push_job_done(again[0].id).unwrap();
        assert_eq!(st.next_push_job().unwrap(), None);
        st.record_push_result(s.id, true, "HTTP 201").unwrap();
        let s = &st.push_subscriptions(a).unwrap()[0];
        assert_eq!(
            (s.last_ok, s.last_status.as_str()),
            (Some(true), "HTTP 201")
        );

        // A browser that is far behind gets no more until it catches up.
        for _ in 0..MAX_PENDING_PUSHES {
            st.queue_push(a, "{}").unwrap();
        }
        assert_eq!(st.queue_push(a, "{}").unwrap(), 0);
        // Forgetting the browser drops what waits for it.
        st.forget_push_subscription(s.id).unwrap();
        assert_eq!(st.next_push_job().unwrap(), None);
    }

    #[test]
    fn hiding_content_is_per_account() {
        let (_d, st, a, b) = setup();
        assert!(!st.push_hide_content(a).unwrap());
        st.set_push_hide_content(a, true).unwrap();
        assert!(st.push_hide_content(a).unwrap());
        assert!(!st.push_hide_content(b).unwrap());
        st.set_push_hide_content(a, false).unwrap();
        assert!(!st.push_hide_content(a).unwrap());
    }
}

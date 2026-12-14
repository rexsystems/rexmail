//! Webhooks: each person can have new mail posted as JSON to their own
//! HTTPS addresses. This keeps the webhooks and the deliveries still to
//! make; sending them lives in rexmail-delivery.
//!
//! A delivery holds the whole JSON body, so it needs no message blob and
//! survives the message being deleted before the webhook is reached.

use crate::{Result, Store, StoreError, now};
use rusqlite::{OptionalExtension, Row, params};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE webhooks (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        url TEXT NOT NULL,
        secret TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        active INTEGER NOT NULL DEFAULT 1,
        include_junk INTEGER NOT NULL DEFAULT 0,
        include_body INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL,
        last_at INTEGER,
        last_ok INTEGER,
        last_status TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX webhooks_account ON webhooks(account_id);
    CREATE TABLE webhook_jobs (
        id INTEGER PRIMARY KEY,
        webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
        event TEXT NOT NULL,
        payload TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        next_try INTEGER NOT NULL,
        tries INTEGER NOT NULL DEFAULT 0,
        last_error TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX webhook_jobs_due ON webhook_jobs(next_try);
    CREATE INDEX webhook_jobs_hook ON webhook_jobs(webhook_id);
"#;

/// Lets each webhook choose its events. Webhooks made before only knew
/// new mail, so that stays their choice.
pub(crate) const EVENTS_MIGRATION: &str = r#"
    ALTER TABLE webhooks ADD COLUMN events TEXT NOT NULL DEFAULT 'message.received';
"#;

/// A message was filed in one of the account's folders.
pub const EVENT_RECEIVED: &str = "message.received";
/// The remote server took a message the account sent.
pub const EVENT_DELIVERED: &str = "message.delivered";
/// A message the account sent failed for now and will be tried again.
pub const EVENT_DEFERRED: &str = "message.deferred";
/// A message the account sent failed for good, or was given up on.
pub const EVENT_BOUNCED: &str = "message.bounced";
/// Every event a webhook can ask for, in the order they're shown.
pub const WEBHOOK_EVENTS: [&str; 4] = [
    EVENT_RECEIVED,
    EVENT_DELIVERED,
    EVENT_DEFERRED,
    EVENT_BOUNCED,
];

static EVENT_IDS: AtomicU64 = AtomicU64::new(0);

/// An id for one event, the same in every try of it and in every
/// webhook it goes to.
pub fn webhook_event_id() -> String {
    format!(
        "evt_{:x}{:06x}",
        now(),
        EVENT_IDS.fetch_add(1, Ordering::Relaxed) & 0xff_ffff
    )
}

/// Most webhooks one account may have.
pub const MAX_WEBHOOKS: usize = 5;
/// Most deliveries waiting for one webhook; past that, new mail isn't
/// posted to it until it catches up.
pub const MAX_PENDING_PER_WEBHOOK: u64 = 1000;
/// Longest webhook address.
pub const MAX_WEBHOOK_URL: usize = 2000;

/// A webhook as its owner sees it. The secret is only given out when it
/// is made, so the listing shows its first characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Webhook {
    pub id: i64,
    pub account_id: i64,
    pub url: String,
    pub description: String,
    pub active: bool,
    /// Also post mail that went to Junk.
    pub include_junk: bool,
    /// Put the message's text and HTML in the post, not only its headers.
    pub include_body: bool,
    /// The events it gets, in the order of [`WEBHOOK_EVENTS`].
    pub events: Vec<String>,
    pub created_at: i64,
    pub last_at: Option<i64>,
    pub last_ok: Option<bool>,
    /// What the last try got back, like `200` or `timed out`.
    pub last_status: String,
    /// Deliveries still waiting.
    pub pending: u64,
    /// The first characters of the secret, to tell secrets apart.
    pub secret_hint: String,
}

/// What a webhook is set to do; the rest is the server's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookSettings {
    pub url: String,
    pub description: String,
    pub active: bool,
    pub include_junk: bool,
    pub include_body: bool,
    /// Some of [`WEBHOOK_EVENTS`].
    pub events: Vec<String>,
}

impl Default for WebhookSettings {
    fn default() -> Self {
        WebhookSettings {
            url: String::new(),
            description: String::new(),
            active: true,
            include_junk: false,
            include_body: true,
            events: vec![EVENT_RECEIVED.to_owned()],
        }
    }
}

impl WebhookSettings {
    /// Checks the settings and tidies them. `may_use_http` lets plain
    /// `http://` through, which only admins get: their webhooks may reach
    /// this machine and the local network, where TLS is rare.
    pub fn validate(&mut self, may_use_http: bool) -> Result<()> {
        self.url = self.url.trim().to_owned();
        check_webhook_url(&self.url, may_use_http)?;
        self.description = self.description.trim().replace(['\r', '\n'], " ");
        if self.description.chars().count() > 200 {
            return Err(StoreError::Invalid("the description is too long".into()));
        }
        self.events = check_events(&self.events)?;
        Ok(())
    }
}

/// Checks a choice of events and puts it in the usual order without
/// repeats. At least one is needed: a webhook that wants nothing should
/// be switched off instead.
pub fn check_events<S: AsRef<str>>(events: &[S]) -> Result<Vec<String>> {
    if let Some(bad) = events
        .iter()
        .map(|e| e.as_ref().trim())
        .find(|e| !WEBHOOK_EVENTS.contains(e))
    {
        let bad: String = bad.chars().take(40).collect();
        return Err(StoreError::Invalid(format!(
            "there's no event called {bad:?}; the events are {}",
            WEBHOOK_EVENTS.join(", ")
        )));
    }
    let chosen: Vec<String> = WEBHOOK_EVENTS
        .iter()
        .filter(|known| events.iter().any(|e| e.as_ref().trim() == **known))
        .map(|e| (*e).to_owned())
        .collect();
    if chosen.is_empty() {
        return Err(StoreError::Invalid("choose at least one event".into()));
    }
    Ok(chosen)
}

/// The events column holds names joined by commas.
fn events_from_column(s: &str) -> Vec<String> {
    s.split(',')
        .filter(|e| !e.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Checks the shape of a webhook address. Where it points is checked
/// when it is used, as names can change what they point at.
pub fn check_webhook_url(url: &str, may_use_http: bool) -> Result<()> {
    let bad = |why: &str| Err(StoreError::Invalid(why.to_owned()));
    if url.len() > MAX_WEBHOOK_URL {
        return bad("the address is too long");
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return bad("the address can't have spaces in it");
    }
    let lower = url.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        if !may_use_http {
            return bad("the address must start with https://");
        }
        r
    } else {
        return bad("the address must start with https://");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return bad("the address can't have a user name or password in it");
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    if host.is_empty() {
        return bad("the address has no server name");
    }
    Ok(())
}

/// A delivery that is due, with what is needed to make it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookJob {
    pub id: i64,
    pub webhook_id: i64,
    pub account_id: i64,
    pub url: String,
    pub secret: String,
    pub event: String,
    pub payload: String,
    pub tries: u32,
    pub created_at: i64,
    /// Whether the owner is an admin, whose webhooks may reach private
    /// addresses.
    pub owner_is_admin: bool,
}

/// What the store needs to know to post a message to an account's
/// webhooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookTarget {
    pub id: i64,
    pub include_body: bool,
}

const COLUMNS: &str = "w.id, w.account_id, w.url, w.description, w.active, w.include_junk,
     w.include_body, w.created_at, w.last_at, w.last_ok, w.last_status,
     (SELECT COUNT(*) FROM webhook_jobs j WHERE j.webhook_id = w.id), w.secret, w.events";

fn webhook_row(r: &Row<'_>) -> rusqlite::Result<Webhook> {
    let secret: String = r.get(12)?;
    Ok(Webhook {
        id: r.get(0)?,
        account_id: r.get(1)?,
        url: r.get(2)?,
        description: r.get(3)?,
        active: r.get(4)?,
        include_junk: r.get(5)?,
        include_body: r.get(6)?,
        events: events_from_column(&r.get::<_, String>(13)?),
        created_at: r.get(7)?,
        last_at: r.get(8)?,
        last_ok: r.get(9)?,
        last_status: r.get(10)?,
        pending: r.get::<_, i64>(11)?.max(0) as u64,
        secret_hint: secret.chars().take(10).collect(),
    })
}

impl Store {
    /// An account's webhooks, oldest first.
    pub fn webhooks(&self, account_id: i64) -> Result<Vec<Webhook>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM webhooks w WHERE w.account_id = ?1 ORDER BY w.id"
        ))?;
        let rows = st.query_map([account_id], webhook_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// One of an account's webhooks.
    pub fn webhook(&self, account_id: i64, id: i64) -> Result<Option<Webhook>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {COLUMNS} FROM webhooks w WHERE w.id = ?1 AND w.account_id = ?2"),
                params![id, account_id],
                webhook_row,
            )
            .optional()?)
    }

    /// The secret a webhook's posts are signed with.
    pub fn webhook_secret(&self, account_id: i64, id: i64) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT secret FROM webhooks WHERE id = ?1 AND account_id = ?2",
                params![id, account_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Adds a webhook with already validated settings.
    pub fn add_webhook(
        &self,
        account_id: i64,
        s: &WebhookSettings,
        secret: &str,
    ) -> Result<Webhook> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM webhooks WHERE account_id = ?1",
            [account_id],
            |r| r.get(0),
        )?;
        if n as usize >= MAX_WEBHOOKS {
            return Err(StoreError::Invalid(format!(
                "you can have {MAX_WEBHOOKS} webhooks at most"
            )));
        }
        tx.execute(
            "INSERT INTO webhooks(account_id, url, secret, description, active,
                 include_junk, include_body, created_at, events)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                account_id,
                s.url,
                secret,
                s.description,
                s.active,
                s.include_junk,
                s.include_body,
                now(),
                s.events.join(",")
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        drop(conn);
        self.webhook(account_id, id)?
            .ok_or_else(|| StoreError::NotFound("webhook".into()))
    }

    /// Changes a webhook's settings. A webhook switched off drops the
    /// deliveries it still had waiting.
    pub fn update_webhook(
        &self,
        account_id: i64,
        id: i64,
        s: &WebhookSettings,
    ) -> Result<Option<Webhook>> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE webhooks SET url = ?3, description = ?4, active = ?5,
                 include_junk = ?6, include_body = ?7, events = ?8
             WHERE id = ?1 AND account_id = ?2",
            params![
                id,
                account_id,
                s.url,
                s.description,
                s.active,
                s.include_junk,
                s.include_body,
                s.events.join(",")
            ],
        )?;
        if changed > 0 && !s.active {
            tx.execute("DELETE FROM webhook_jobs WHERE webhook_id = ?1", [id])?;
        }
        tx.commit()?;
        drop(conn);
        if changed == 0 {
            return Ok(None);
        }
        self.webhook(account_id, id)
    }

    /// Gives a webhook a new secret. Deliveries still waiting are signed
    /// with it too.
    pub fn set_webhook_secret(&self, account_id: i64, id: i64, secret: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "UPDATE webhooks SET secret = ?3 WHERE id = ?1 AND account_id = ?2",
            params![id, account_id, secret],
        )? > 0)
    }

    /// Removes a webhook and the deliveries it still had waiting.
    pub fn delete_webhook(&self, account_id: i64, id: i64) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM webhooks WHERE id = ?1 AND account_id = ?2",
            params![id, account_id],
        )? > 0)
    }

    /// The account's webhooks that want a new message: the active ones
    /// asking for `message.received`, and of those only the ones asking
    /// for Junk when it is junk.
    pub fn webhook_targets(&self, account_id: i64, junk: bool) -> Result<Vec<WebhookTarget>> {
        self.targets(account_id, EVENT_RECEIVED, junk)
    }

    /// The account's active webhooks that asked for `event`.
    pub fn webhook_targets_for(&self, account_id: i64, event: &str) -> Result<Vec<WebhookTarget>> {
        self.targets(account_id, event, false)
    }

    fn targets(&self, account_id: i64, event: &str, junk: bool) -> Result<Vec<WebhookTarget>> {
        let conn = self.conn();
        // Event names have no commas, so a comma on each side finds a
        // whole name only.
        let mut st = conn.prepare_cached(
            "SELECT id, include_body FROM webhooks
             WHERE account_id = ?1 AND active = 1 AND (?2 = 0 OR include_junk = 1)
               AND instr(',' || events || ',', ',' || ?3 || ',') > 0
             ORDER BY id",
        )?;
        let rows = st.query_map(params![account_id, junk, event], |r| {
            Ok(WebhookTarget {
                id: r.get(0)?,
                include_body: r.get(1)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Queues a post to a webhook. Returns `false`, queueing nothing,
    /// when the webhook already has too many waiting.
    pub fn queue_webhook(&self, webhook_id: i64, event: &str, payload: &str) -> Result<bool> {
        let conn = self.conn();
        let waiting: i64 = conn.query_row(
            "SELECT COUNT(*) FROM webhook_jobs WHERE webhook_id = ?1",
            [webhook_id],
            |r| r.get(0),
        )?;
        if waiting as u64 >= MAX_PENDING_PER_WEBHOOK {
            return Ok(false);
        }
        let t = now();
        conn.execute(
            "INSERT INTO webhook_jobs(webhook_id, event, payload, created_at, next_try)
             VALUES (?1, ?2, ?3, ?4, ?4)",
            params![webhook_id, event, payload, t],
        )?;
        Ok(true)
    }

    /// Deliveries whose time has come, oldest first.
    pub fn due_webhook_jobs(&self, limit: usize) -> Result<Vec<WebhookJob>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT j.id, j.webhook_id, w.account_id, w.url, w.secret, j.event, j.payload,
                    j.tries, j.created_at, a.role = 'admin'
             FROM webhook_jobs j
             JOIN webhooks w ON w.id = j.webhook_id
             JOIN accounts a ON a.id = w.account_id
             WHERE j.next_try <= ?1 AND w.active = 1 AND a.disabled = 0
             ORDER BY j.next_try, j.id LIMIT ?2",
        )?;
        let rows = st.query_map(params![now(), limit as i64], |r| {
            Ok(WebhookJob {
                id: r.get(0)?,
                webhook_id: r.get(1)?,
                account_id: r.get(2)?,
                url: r.get(3)?,
                secret: r.get(4)?,
                event: r.get(5)?,
                payload: r.get(6)?,
                tries: r.get(7)?,
                created_at: r.get(8)?,
                owner_is_admin: r.get(9)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// When the next delivery is due, if any is waiting.
    pub fn next_webhook_job(&self) -> Result<Option<i64>> {
        Ok(self.conn().query_row(
            "SELECT MIN(j.next_try) FROM webhook_jobs j
             JOIN webhooks w ON w.id = j.webhook_id
             JOIN accounts a ON a.id = w.account_id
             WHERE w.active = 1 AND a.disabled = 0",
            [],
            |r| r.get(0),
        )?)
    }

    /// Holds a delivery back while a worker makes it.
    pub fn lease_webhook_job(&self, id: i64, until: i64) -> Result<()> {
        self.conn().execute(
            "UPDATE webhook_jobs SET next_try = ?2 WHERE id = ?1",
            params![id, until],
        )?;
        Ok(())
    }

    /// Records a delivery the webhook took, and drops it.
    pub fn webhook_job_done(&self, job_id: i64, webhook_id: i64, status: &str) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM webhook_jobs WHERE id = ?1", [job_id])?;
        tx.execute(
            "UPDATE webhooks SET last_at = ?2, last_ok = 1, last_status = ?3 WHERE id = ?1",
            params![webhook_id, now(), status],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Records a failed delivery: tried again at `retry_at`, or dropped
    /// when that is `None`.
    pub fn webhook_job_failed(
        &self,
        job_id: i64,
        webhook_id: i64,
        error: &str,
        retry_at: Option<i64>,
    ) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        match retry_at {
            Some(at) => tx.execute(
                "UPDATE webhook_jobs SET tries = tries + 1, next_try = ?2, last_error = ?3
                 WHERE id = ?1",
                params![job_id, at, error],
            )?,
            None => tx.execute("DELETE FROM webhook_jobs WHERE id = ?1", [job_id])?,
        };
        tx.execute(
            "UPDATE webhooks SET last_at = ?2, last_ok = 0, last_status = ?3 WHERE id = ?1",
            params![webhook_id, now(), error],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Records the outcome of a test post, which isn't queued.
    pub fn record_webhook_test(&self, webhook_id: i64, ok: bool, status: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE webhooks SET last_at = ?2, last_ok = ?3, last_status = ?4 WHERE id = ?1",
            params![webhook_id, now(), ok, status],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store, i64) {
        let d = tempfile::tempdir().unwrap();
        let st = Store::open(d.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("ana@example.com", "x").unwrap().id;
        (d, st, a)
    }

    fn settings(url: &str) -> WebhookSettings {
        WebhookSettings {
            url: url.into(),
            ..WebhookSettings::default()
        }
    }

    #[test]
    fn urls_are_checked() {
        for ok in [
            "https://hooks.example.org/in",
            "https://example.org:8443/a?b=c",
            "https://[2001:db8::1]/x",
        ] {
            check_webhook_url(ok, false).unwrap();
        }
        for bad in [
            "http://example.org/",
            "ftp://example.org/",
            "https://",
            "https://user:pw@example.org/",
            "https://exa mple.org/",
            "example.org",
        ] {
            assert!(check_webhook_url(bad, false).is_err(), "{bad}");
        }
        check_webhook_url("http://127.0.0.1:8080/hook", true).unwrap();
        let long = format!("https://example.org/{}", "a".repeat(MAX_WEBHOOK_URL));
        assert!(check_webhook_url(&long, false).is_err());
    }

    #[test]
    fn webhooks_round_trip() {
        let (_d, st, a) = store();
        let mut s = settings("  https://hooks.example.org/in ");
        s.description = "my\nbot".into();
        s.validate(false).unwrap();
        let w = st.add_webhook(a, &s, "whsec_abcdefghijkl").unwrap();
        assert_eq!(w.url, "https://hooks.example.org/in");
        assert_eq!(w.description, "my bot");
        assert!(w.active && w.include_body && !w.include_junk);
        assert_eq!(w.secret_hint, "whsec_abcd");
        assert_eq!(w.last_ok, None);
        assert_eq!(st.webhooks(a).unwrap(), vec![w.clone()]);
        assert_eq!(
            st.webhook_secret(a, w.id).unwrap().as_deref(),
            Some("whsec_abcdefghijkl")
        );

        // Somebody else's id finds nothing.
        let b = st.create_account("bob@example.com", "x").unwrap().id;
        assert_eq!(st.webhook(b, w.id).unwrap(), None);
        assert!(!st.delete_webhook(b, w.id).unwrap());
        assert!(st.update_webhook(b, w.id, &s).unwrap().is_none());
        assert!(!st.set_webhook_secret(b, w.id, "x").unwrap());

        for i in 1..MAX_WEBHOOKS {
            st.add_webhook(a, &settings(&format!("https://h{i}.example.org/")), "s")
                .unwrap();
        }
        assert!(
            st.add_webhook(a, &settings("https://one-more.example.org/"), "s")
                .is_err()
        );
        assert!(st.delete_webhook(a, w.id).unwrap());
        assert_eq!(st.webhooks(a).unwrap().len(), MAX_WEBHOOKS - 1);
    }

    #[test]
    fn targets_follow_the_settings() {
        let (_d, st, a) = store();
        let plain = st
            .add_webhook(a, &settings("https://a.example.org/"), "s")
            .unwrap();
        let junk = st
            .add_webhook(
                a,
                &WebhookSettings {
                    include_junk: true,
                    include_body: false,
                    ..settings("https://b.example.org/")
                },
                "s",
            )
            .unwrap();
        let ids = |junk_mail| -> Vec<i64> {
            st.webhook_targets(a, junk_mail)
                .unwrap()
                .iter()
                .map(|t| t.id)
                .collect()
        };
        assert_eq!(ids(false), vec![plain.id, junk.id]);
        assert_eq!(ids(true), vec![junk.id]);
        assert!(!st.webhook_targets(a, true).unwrap()[0].include_body);

        st.update_webhook(
            a,
            plain.id,
            &WebhookSettings {
                active: false,
                ..settings("https://a.example.org/")
            },
        )
        .unwrap();
        assert_eq!(ids(false), vec![junk.id]);
    }

    #[test]
    fn jobs_are_queued_retried_and_dropped() {
        let (_d, st, a) = store();
        let w = st
            .add_webhook(a, &settings("https://a.example.org/"), "sekrit")
            .unwrap();
        assert_eq!(st.next_webhook_job().unwrap(), None);
        assert!(st.queue_webhook(w.id, "message.received", "{}").unwrap());
        let due = st.due_webhook_jobs(10).unwrap();
        assert_eq!(due.len(), 1);
        let j = &due[0];
        assert_eq!(
            (j.url.as_str(), j.secret.as_str(), j.tries, j.owner_is_admin),
            ("https://a.example.org/", "sekrit", 0, false)
        );
        assert_eq!(st.webhook(a, w.id).unwrap().unwrap().pending, 1);

        // Leased, it isn't due until the lease runs out.
        st.lease_webhook_job(j.id, now() + 300).unwrap();
        assert!(st.due_webhook_jobs(10).unwrap().is_empty());
        assert!(st.next_webhook_job().unwrap().unwrap() > now());

        st.webhook_job_failed(j.id, w.id, "HTTP 500", Some(now() - 1))
            .unwrap();
        let again = st.due_webhook_jobs(10).unwrap();
        assert_eq!(again[0].tries, 1);
        let seen = st.webhook(a, w.id).unwrap().unwrap();
        assert_eq!(
            (seen.last_ok, seen.last_status.as_str()),
            (Some(false), "HTTP 500")
        );

        st.webhook_job_done(j.id, w.id, "HTTP 204").unwrap();
        assert!(st.due_webhook_jobs(10).unwrap().is_empty());
        let seen = st.webhook(a, w.id).unwrap().unwrap();
        assert_eq!((seen.last_ok, seen.pending), (Some(true), 0));

        // Given up on, a delivery is gone.
        st.queue_webhook(w.id, "message.received", "{}").unwrap();
        let j = st.due_webhook_jobs(10).unwrap().remove(0);
        st.webhook_job_failed(j.id, w.id, "timed out", None)
            .unwrap();
        assert_eq!(st.webhook(a, w.id).unwrap().unwrap().pending, 0);
    }

    #[test]
    fn switched_off_or_disabled_owners_get_nothing() {
        let (_d, st, a) = store();
        let w = st
            .add_webhook(a, &settings("https://a.example.org/"), "s")
            .unwrap();
        st.queue_webhook(w.id, "message.received", "{}").unwrap();
        st.set_disabled(a, true).unwrap();
        assert!(st.due_webhook_jobs(10).unwrap().is_empty());
        st.set_disabled(a, false).unwrap();
        assert_eq!(st.due_webhook_jobs(10).unwrap().len(), 1);

        // Switching a webhook off drops what it had waiting.
        st.update_webhook(
            a,
            w.id,
            &WebhookSettings {
                active: false,
                ..settings("https://a.example.org/")
            },
        )
        .unwrap();
        assert_eq!(st.webhook(a, w.id).unwrap().unwrap().pending, 0);
    }

    #[test]
    fn a_full_queue_takes_no_more() {
        let (_d, st, a) = store();
        let w = st
            .add_webhook(a, &settings("https://a.example.org/"), "s")
            .unwrap();
        for _ in 0..MAX_PENDING_PER_WEBHOOK {
            assert!(st.queue_webhook(w.id, "e", "{}").unwrap());
        }
        assert!(!st.queue_webhook(w.id, "e", "{}").unwrap());
        // Deleting the webhook takes its deliveries with it.
        assert!(st.delete_webhook(a, w.id).unwrap());
        assert!(st.due_webhook_jobs(10).unwrap().is_empty());
    }

    #[test]
    fn events_are_checked_and_ordered() {
        assert_eq!(
            check_events(&["message.bounced", " message.received", "message.bounced"]).unwrap(),
            vec![EVENT_RECEIVED, EVENT_BOUNCED]
        );
        assert!(check_events::<&str>(&[]).is_err());
        assert!(check_events(&["message.received", "message.read"]).is_err());
        assert!(check_events(&["MESSAGE.RECEIVED"]).is_err());
        let mut s = settings("https://a.example.org/");
        s.events = vec!["x".repeat(10_000)];
        let e = s.validate(false).unwrap_err().to_string();
        assert!(e.len() < 300, "the error doesn't echo it all: {e}");
    }

    #[test]
    fn targets_follow_the_events() {
        let (_d, st, a) = store();
        let old = st
            .add_webhook(a, &settings("https://a.example.org/"), "s")
            .unwrap();
        assert_eq!(old.events, vec![EVENT_RECEIVED]);
        let mut s = settings("https://b.example.org/");
        s.events = vec![EVENT_BOUNCED.into(), EVENT_DELIVERED.into()];
        s.validate(false).unwrap();
        let sent = st.add_webhook(a, &s, "s").unwrap();
        assert_eq!(sent.events, vec![EVENT_DELIVERED, EVENT_BOUNCED]);
        let ids = |event| -> Vec<i64> {
            st.webhook_targets_for(a, event)
                .unwrap()
                .iter()
                .map(|t| t.id)
                .collect()
        };
        assert_eq!(ids(EVENT_RECEIVED), vec![old.id]);
        assert_eq!(ids(EVENT_DELIVERED), vec![sent.id]);
        assert_eq!(ids(EVENT_BOUNCED), vec![sent.id]);
        assert!(ids(EVENT_DEFERRED).is_empty());
        // Part of a name finds nothing.
        assert!(ids("message").is_empty());
        assert!(ids("message.bounced,message.delivered").is_empty());
        assert_eq!(st.webhook_targets(a, false).unwrap().len(), 1);

        s.events = WEBHOOK_EVENTS.iter().map(|e| e.to_string()).collect();
        let all = st.update_webhook(a, sent.id, &s).unwrap().unwrap();
        assert_eq!(all.events, WEBHOOK_EVENTS);
        assert_eq!(ids(EVENT_DEFERRED), vec![sent.id]);
        assert_eq!(ids(EVENT_RECEIVED), vec![old.id, sent.id]);
    }

    #[test]
    fn event_ids_differ() {
        assert_ne!(webhook_event_id(), webhook_event_id());
        assert!(webhook_event_id().starts_with("evt_"));
    }
}

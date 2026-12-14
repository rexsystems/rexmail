//! Storage for rexmail: accounts, mailboxes, messages and the outbound queue.
//!
//! Metadata lives in an embedded SQLite database and message bodies in a
//! content-addressed [`BlobStore`]. The public API is the [`Store`] type; the
//! backend stays behind it so PostgreSQL or S3 can be added later without
//! touching the protocol code.

mod addressing;
mod admin;
mod ai;
mod apikeys;
mod apppass;
mod autoreply;
mod bimi;
mod blob;
mod delegation;
mod dmarc_reports;
mod forwarding;
mod jmap;
mod lists;
mod logs;
mod mail;
mod openpgp;
mod push;
mod quota;
mod rules;
mod scheduled;
mod sharing;
mod snooze;
mod spam;
pub mod time;
mod tls;
mod tlsrpt;
mod webhooks;

pub use addressing::{
    AliasDomain, BccKind, BccMap, DomainOptions, MAX_TEMPORARY_ALIASES, MAX_TEMPORARY_DAYS,
    PlusMode, RecipientMap, Resolved, SendAsGrant, TemporaryAlias, tag_folder,
};
pub use admin::{AccountInfo, Alias, AuditEntry, DomainInfo, Passkey, Role, WebSession};
pub use ai::ai_day;
pub use apikeys::{ApiKey, RelayHost, Scope, api_key_hash, check_networks, ip_in};
pub use apppass::{AppPassword, Protocol, app_password_hash};
pub use autoreply::{AutoReply, MAX_AUTO_REPLIES, MAX_TEMPLATES, ReplyTemplate};
pub use bimi::{Bimi, MAX_BIMI_SVG, MAX_BIMI_URL, check_bimi_url};
pub use blob::{BlobId, BlobStore};
pub use delegation::{Booking, BookingOutcome, Resource, ResourceBooking, ResourceKind};
pub use dmarc_reports::{
    DmarcAuth, DmarcFilter, DmarcReport, DmarcReportInfo, DmarcRow, DmarcSource, DmarcSummary,
    MAX_DMARC_REPORTS_PER_DAY, MAX_DMARC_ROWS, MAX_DMARC_SOURCES,
};
pub use forwarding::{ForwardingHost, HostPattern};
pub use jmap::{ChangeKind, Changes, Upload};
pub use lists::{
    CONFIRM_RESEND_AFTER, Campaign, LIST_BOUNCE_LIMIT, ListSettings, ListTarget, MAX_LIST_HTML,
    MAX_LIST_SUBJECT, MAX_LIST_TEXT, MailingList, SubscribeOutcome, Subscriber, SubscriberStatus,
    TokenPurpose,
};
pub use logs::{
    DeliveryEntry, DeliverySearch, DeliveryStatus, Direction, LogPage, LoggedDelivery, LoginEntry,
    LoginSearch, LoginVia, MAX_LOG_PAGE, QueueStats,
};
pub use mail::{ListFilter, ListedMessage, MailboxCounts, Summary};
pub use openpgp::{MAX_OPENPGP_KEY, OpenPgpKey, wkd_hash, zbase32};
pub use push::{
    MAX_PENDING_PUSHES, MAX_PUSH_ENDPOINT, MAX_PUSH_SUBSCRIPTIONS, PushJob, PushSubscription,
};
pub use quota::{
    AccountLimits, DomainLimits, QuotaFull, SETTING_SEND_PER_DAY, SETTING_SEND_PER_HOUR,
    SendLimitHit, Usage,
};
pub use rules::{
    MAX_FORWARDS, MAX_SCRIPT_BYTES, MAX_SCRIPTS, MAX_VACATION_BYTES, MailRules, SieveScript,
    valid_script_name,
};
pub use scheduled::{
    MAX_SCHEDULE_AHEAD, MAX_SCHEDULED, NewScheduled, Scheduled, ScheduledStatus, check_send_at,
};
pub use sharing::{
    GRANTABLE_RIGHTS, MAX_SHARES_PER_FOLDER, MailboxShare, OWNER_RIGHTS, ShareGrant, SharedMailbox,
    normalize_rights,
};
pub use snooze::{MAX_SNOOZE_AHEAD, MAX_SNOOZED, SNOOZED_FOLDER, check_snooze_until};
pub use spam::{
    DEFAULT_JUNK_SCORE, DEFAULT_QUARANTINE_SCORE, Destination, ListEntry, ListKind, NotifyEvery,
    QuarantineDigest, QuarantineItem, SpamCheck, SpamSettings, normalize_pattern,
};
pub use tls::{
    AccountTls, MAX_TLS_POLICIES, StoredSts, TlsPolicy, TlsPolicyEntry, valid_tls_domain,
};
pub use tlsrpt::TlsRptCount;
pub use webhooks::{
    EVENT_BOUNCED, EVENT_DEFERRED, EVENT_DELIVERED, EVENT_RECEIVED, MAX_PENDING_PER_WEBHOOK,
    MAX_WEBHOOK_URL, MAX_WEBHOOKS, WEBHOOK_EVENTS, Webhook, WebhookJob, WebhookSettings,
    WebhookTarget, check_events, check_webhook_url, webhook_event_id,
};

use rusqlite::{Connection, OptionalExtension, params};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("storage error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0} already exists")]
    Exists(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("invalid: {0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub id: i64,
    pub address: String,
    pub password_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    pub id: i64,
    pub account_id: i64,
    pub name: String,
    pub uid_validity: u32,
    pub uid_next: u32,
    pub subscribed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageMeta {
    pub id: i64,
    pub mailbox_id: i64,
    pub uid: u32,
    pub blob: BlobId,
    pub size: u32,
    /// Seconds since the Unix epoch.
    pub internal_date: i64,
    /// Flags like `\Seen` and keywords, without duplicates.
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedMessage {
    pub id: i64,
    pub sender: String,
    pub recipient: String,
    pub blob: BlobId,
    pub attempts: u32,
    pub next_attempt: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
}

/// A stored DKIM signing key. The store keeps the bytes; parsing and
/// signing happen in `rexmail-mailauth`.
#[derive(Clone, PartialEq, Eq)]
pub struct DkimKeyRecord {
    pub domain: String,
    pub selector: String,
    /// `rsa` or `ed25519`.
    pub algorithm: String,
    /// PKCS#8 DER.
    pub private_key: Vec<u8>,
    /// What goes in the `p=` tag of the DNS record, before base64.
    pub public_key: Vec<u8>,
    pub created_at: i64,
}

impl std::fmt::Debug for DkimKeyRecord {
    // Never print the private key, not even in debug logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DkimKeyRecord")
            .field("domain", &self.domain)
            .field("selector", &self.selector)
            .field("algorithm", &self.algorithm)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

struct Changing<'a>(&'a AtomicU64);

impl Drop for Changing<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

/// Mailboxes every new account gets.
pub const DEFAULT_MAILBOXES: &[&str] = &["INBOX", "Sent", "Drafts", "Junk", "Trash", "Archive"];

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS domains (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    address TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS aliases (
    address TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS mailboxes (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    uid_validity INTEGER NOT NULL,
    uid_next INTEGER NOT NULL DEFAULT 1,
    subscribed INTEGER NOT NULL DEFAULT 1,
    UNIQUE(account_id, name)
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY,
    mailbox_id INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    uid INTEGER NOT NULL,
    blob TEXT NOT NULL,
    size INTEGER NOT NULL,
    internal_date INTEGER NOT NULL,
    flags TEXT NOT NULL DEFAULT '',
    UNIQUE(mailbox_id, uid)
);
CREATE INDEX IF NOT EXISTS messages_blob ON messages(blob);
CREATE TABLE IF NOT EXISTS queue (
    id INTEGER PRIMARY KEY,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    blob TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt INTEGER NOT NULL,
    last_error TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS queue_next ON queue(next_attempt);
CREATE TABLE IF NOT EXISTS dkim_keys (
    id INTEGER PRIMARY KEY,
    domain TEXT NOT NULL,
    selector TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    private_key BLOB NOT NULL,
    public_key BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(domain, selector)
);
"#;

/// Normalizes an email address: the domain is lowercased, the local part is
/// kept as given but compared case-insensitively by storing it lowercased
/// too (nearly every provider treats it that way).
pub fn normalize_address(addr: &str) -> Result<String> {
    let addr = addr.trim();
    let (local, domain) = addr
        .rsplit_once('@')
        .ok_or_else(|| StoreError::Invalid(format!("{addr:?} is not an email address")))?;
    if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.len() > 253 {
        return Err(StoreError::Invalid(format!(
            "{addr:?} is not an email address"
        )));
    }
    if addr
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '<' || c == '>')
    {
        return Err(StoreError::Invalid(format!(
            "{addr:?} has invalid characters"
        )));
    }
    Ok(format!(
        "{}@{}",
        local.to_lowercase(),
        domain.to_lowercase()
    ))
}

pub fn domain_of(addr: &str) -> &str {
    addr.rsplit_once('@').map(|(_, d)| d).unwrap_or("")
}

fn join_flags(flags: &[String]) -> String {
    let mut v: Vec<&str> = flags.iter().map(String::as_str).collect();
    v.sort_unstable();
    v.dedup();
    v.join(" ")
}

fn split_flags(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_owned).collect()
}

fn uid_validity_now() -> u32 {
    // Seconds since 2020 keep it small, non-zero and increasing.
    (now() - 1_577_836_800).max(1) as u32
}

/// The store. Cheap to clone; all clones share one database connection.
#[derive(Clone)]
pub struct Store {
    db: Arc<Mutex<Connection>>,
    blobs: BlobStore,
    /// Bumped on every change to mailboxes or messages, so IMAP sessions
    /// can notice new mail cheaply.
    changes: Arc<AtomicU64>,
}

impl Store {
    /// Opens (and creates if needed) the store in `data_dir`.
    pub fn open(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let mut conn = Connection::open(data_dir.join("rexmail.db"))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        admin::migrate(&mut conn)?;
        Ok(Self {
            db: Arc::new(Mutex::new(conn)),
            blobs: BlobStore::open(data_dir.join("blobs"))?,
            changes: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Runs blocking store work on a thread meant for it, so the async
    /// protocol tasks never wait on disk.
    pub async fn run<F, T>(&self, f: F) -> T
    where
        F: FnOnce(&Store) -> T + Send + 'static,
        T: Send + 'static,
    {
        let this = self.clone();
        tokio::task::spawn_blocking(move || f(&this))
            .await
            .expect("store task panicked")
    }

    /// A number that changes whenever mailboxes or messages change.
    pub fn version(&self) -> u64 {
        self.changes.load(Ordering::Acquire)
    }

    /// Bumps the version now and again when dropped, after the change is
    /// committed, so a reader that saw the first bump still sees a change.
    fn changing(&self) -> Changing<'_> {
        self.changes.fetch_add(1, Ordering::AcqRel);
        Changing(&self.changes)
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn blobs(&self) -> &BlobStore {
        &self.blobs
    }

    // ----- domains -----

    pub fn add_domain(&self, name: &str) -> Result<()> {
        let name = name.trim().trim_end_matches('.').to_lowercase();
        if name.is_empty() || !name.contains('.') {
            return Err(StoreError::Invalid(format!("{name:?} is not a domain")));
        }
        // Bind the result first, so the connection lock is released before
        // stamp_domain takes it again.
        let inserted = self
            .conn()
            .execute("INSERT INTO domains(name) VALUES (?1)", [&name]);
        match inserted {
            Ok(_) => self.stamp_domain(&name),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::Exists(name))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn domains(&self) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut st = conn.prepare("SELECT name FROM domains ORDER BY name")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn is_local_domain(&self, domain: &str) -> Result<bool> {
        Ok(self
            .conn()
            .query_row(
                "SELECT 1 FROM domains WHERE name = ?1",
                [domain.to_lowercase()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    // ----- accounts -----

    /// Creates an account with the default mailboxes. `password_hash` must be
    /// an already hashed password (see `rexmail-auth`).
    pub fn create_account(&self, address: &str, password_hash: &str) -> Result<Account> {
        let address = normalize_address(address)?;
        if !self.is_local_domain(domain_of(&address))? {
            return Err(StoreError::Invalid(format!(
                "domain {} is not configured; add it first",
                domain_of(&address)
            )));
        }
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM accounts WHERE address = ?1 UNION SELECT 1 FROM aliases WHERE address = ?1",
                [&address],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if exists {
            return Err(StoreError::Exists(address));
        }
        tx.execute(
            "INSERT INTO accounts(address, password_hash, created_at) VALUES (?1, ?2, ?3)",
            params![address, password_hash, now()],
        )?;
        let id = tx.last_insert_rowid();
        for name in DEFAULT_MAILBOXES {
            tx.execute(
                "INSERT INTO mailboxes(account_id, name, uid_validity) VALUES (?1, ?2, ?3)",
                params![id, name, uid_validity_now()],
            )?;
        }
        tx.commit()?;
        Ok(Account {
            id,
            address,
            password_hash: password_hash.to_owned(),
        })
    }

    pub fn set_password_hash(&self, address: &str, password_hash: &str) -> Result<()> {
        let address = normalize_address(address)?;
        let n = self.conn().execute(
            "UPDATE accounts SET password_hash = ?2 WHERE address = ?1",
            params![address, password_hash],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(address));
        }
        Ok(())
    }

    /// Stores a DKIM key for a local domain.
    pub fn add_dkim_key(&self, key: &DkimKeyRecord) -> Result<()> {
        let domain = key.domain.to_lowercase();
        if !self.is_local_domain(&domain)? {
            return Err(StoreError::NotFound(format!("domain {domain}")));
        }
        match self.conn().execute(
            "INSERT INTO dkim_keys(domain, selector, algorithm, private_key, public_key, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                domain,
                key.selector,
                key.algorithm,
                key.private_key,
                key.public_key,
                key.created_at
            ],
        ) {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::Exists(format!(
                    "DKIM selector {} for {domain}",
                    key.selector
                )))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// DKIM keys of a domain, oldest first.
    pub fn dkim_keys(&self, domain: &str) -> Result<Vec<DkimKeyRecord>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT domain, selector, algorithm, private_key, public_key, created_at
             FROM dkim_keys WHERE domain = ?1 ORDER BY created_at, id",
        )?;
        let rows = st.query_map([domain.to_lowercase()], |r| {
            Ok(DkimKeyRecord {
                domain: r.get(0)?,
                selector: r.get(1)?,
                algorithm: r.get(2)?,
                private_key: r.get(3)?,
                public_key: r.get(4)?,
                created_at: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn delete_account(&self, address: &str) -> Result<()> {
        let _changing = self.changing();
        let address = normalize_address(address)?;
        let n = self
            .conn()
            .execute("DELETE FROM accounts WHERE address = ?1", [&address])?;
        if n == 0 {
            return Err(StoreError::NotFound(address));
        }
        Ok(())
    }

    pub fn accounts(&self) -> Result<Vec<Account>> {
        let conn = self.conn();
        let mut st =
            conn.prepare("SELECT id, address, password_hash FROM accounts ORDER BY address")?;
        let rows = st.query_map([], |r| {
            Ok(Account {
                id: r.get(0)?,
                address: r.get(1)?,
                password_hash: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Looks an account up by its own address (not by alias). Used for login.
    pub fn account_by_address(&self, address: &str) -> Result<Option<Account>> {
        let Ok(address) = normalize_address(address) else {
            return Ok(None);
        };
        Ok(self
            .conn()
            .query_row(
                "SELECT id, address, password_hash FROM accounts WHERE address = ?1",
                [&address],
                |r| {
                    Ok(Account {
                        id: r.get(0)?,
                        address: r.get(1)?,
                        password_hash: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    /// Finds which account receives mail for `address`: by address or
    /// alias, and by whatever the domain turned on (tags, catch-all,
    /// alias domains, recipient maps).
    pub fn resolve_recipient(&self, address: &str) -> Result<Option<i64>> {
        Ok(self.resolve_detail(address)?.map(|r| r.account_id))
    }

    pub fn add_alias(&self, alias: &str, target: &str) -> Result<()> {
        let alias = normalize_address(alias)?;
        if !self.is_local_domain(domain_of(&alias))? {
            return Err(StoreError::Invalid(format!(
                "domain {} is not configured",
                domain_of(&alias)
            )));
        }
        let account = self
            .account_by_address(target)?
            .ok_or_else(|| StoreError::NotFound(target.to_owned()))?;
        if self.owner_of(&alias)?.is_some() {
            return Err(StoreError::Exists(alias));
        }
        self.conn().execute(
            "INSERT INTO aliases(address, account_id) VALUES (?1, ?2)",
            params![alias, account.id],
        )?;
        Ok(())
    }

    /// True when `account_id` may send as `address`: its own address, a
    /// live alias, either through an alias domain, or an address an
    /// admin let it send as. Catch-alls and tags never count.
    pub fn may_send_as(&self, account_id: i64, address: &str) -> Result<bool> {
        Ok(self.owner_of(address)? == Some(account_id) || self.has_send_as(account_id, address)?)
    }

    // ----- mailboxes -----

    fn row_to_mailbox(r: &rusqlite::Row<'_>) -> rusqlite::Result<Mailbox> {
        Ok(Mailbox {
            id: r.get(0)?,
            account_id: r.get(1)?,
            name: r.get(2)?,
            uid_validity: r.get(3)?,
            uid_next: r.get(4)?,
            subscribed: r.get::<_, i64>(5)? != 0,
        })
    }

    pub fn mailboxes(&self, account_id: i64) -> Result<Vec<Mailbox>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, account_id, name, uid_validity, uid_next, subscribed
             FROM mailboxes WHERE account_id = ?1 ORDER BY name",
        )?;
        let rows = st.query_map([account_id], Self::row_to_mailbox)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Mailbox names are matched case-insensitively only for INBOX, as IMAP
    /// requires.
    pub fn mailbox(&self, account_id: i64, name: &str) -> Result<Option<Mailbox>> {
        let name = if name.eq_ignore_ascii_case("INBOX") {
            "INBOX"
        } else {
            name
        };
        Ok(self
            .conn()
            .query_row(
                "SELECT id, account_id, name, uid_validity, uid_next, subscribed
                 FROM mailboxes WHERE account_id = ?1 AND name = ?2",
                params![account_id, name],
                Self::row_to_mailbox,
            )
            .optional()?)
    }

    pub fn mailbox_by_id(&self, id: i64) -> Result<Option<Mailbox>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, account_id, name, uid_validity, uid_next, subscribed
                 FROM mailboxes WHERE id = ?1",
                [id],
                Self::row_to_mailbox,
            )
            .optional()?)
    }

    pub fn create_mailbox(&self, account_id: i64, name: &str) -> Result<Mailbox> {
        let _changing = self.changing();
        if name.is_empty()
            || name.eq_ignore_ascii_case("INBOX")
            || name.len() > 512
            || name.chars().any(|c| c.is_control())
        {
            return Err(StoreError::Invalid(format!("mailbox name {name:?}")));
        }
        if self.mailbox(account_id, name)?.is_some() {
            return Err(StoreError::Exists(name.to_owned()));
        }
        self.conn().execute(
            "INSERT INTO mailboxes(account_id, name, uid_validity) VALUES (?1, ?2, ?3)",
            params![account_id, name, uid_validity_now()],
        )?;
        self.mailbox(account_id, name)?
            .ok_or_else(|| StoreError::NotFound(name.to_owned()))
    }

    pub fn delete_mailbox(&self, account_id: i64, name: &str) -> Result<()> {
        let _changing = self.changing();
        if name.eq_ignore_ascii_case("INBOX") {
            return Err(StoreError::Invalid("INBOX cannot be deleted".into()));
        }
        let blobs: Vec<String> = {
            let conn = self.conn();
            let mut st = conn.prepare(
                "SELECT DISTINCT m.blob FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
                 WHERE b.account_id = ?1 AND b.name = ?2",
            )?;
            let rows = st.query_map(params![account_id, name], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let n = self.conn().execute(
            "DELETE FROM mailboxes WHERE account_id = ?1 AND name = ?2",
            params![account_id, name],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(name.to_owned()));
        }
        // Its messages went with it; free the bodies nothing else uses.
        for b in &blobs {
            self.collect_blob(b)?;
        }
        Ok(())
    }

    pub fn rename_mailbox(&self, account_id: i64, from: &str, to: &str) -> Result<()> {
        let _changing = self.changing();
        if from.eq_ignore_ascii_case("INBOX") || to.eq_ignore_ascii_case("INBOX") {
            return Err(StoreError::Invalid(
                "renaming INBOX is not supported yet".into(),
            ));
        }
        if to.is_empty() || to.chars().any(|c| c.is_control()) {
            return Err(StoreError::Invalid(format!("mailbox name {to:?}")));
        }
        if self.mailbox(account_id, to)?.is_some() {
            return Err(StoreError::Exists(to.to_owned()));
        }
        let n = self.conn().execute(
            "UPDATE mailboxes SET name = ?3 WHERE account_id = ?1 AND name = ?2",
            params![account_id, from, to],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(from.to_owned()));
        }
        Ok(())
    }

    pub fn set_subscribed(&self, account_id: i64, name: &str, on: bool) -> Result<()> {
        let _changing = self.changing();
        let n = self.conn().execute(
            "UPDATE mailboxes SET subscribed = ?3 WHERE account_id = ?1 AND name = ?2",
            params![account_id, name, on as i64],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(name.to_owned()));
        }
        Ok(())
    }

    // ----- messages -----

    /// Stores raw message bytes once and returns the blob id.
    pub fn put_blob(&self, raw: &[u8]) -> Result<BlobId> {
        Ok(self.blobs.put(raw)?)
    }

    pub fn read_blob(&self, id: &str) -> Result<Vec<u8>> {
        Ok(self.blobs.get(id)?)
    }

    /// Adds a stored blob to a mailbox and returns the new UID.
    pub fn append(
        &self,
        mailbox_id: i64,
        blob: &str,
        size: u32,
        internal_date: i64,
        flags: &[String],
    ) -> Result<u32> {
        let _changing = self.changing();
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let uid: u32 = tx.query_row(
            "UPDATE mailboxes SET uid_next = uid_next + 1 WHERE id = ?1 RETURNING uid_next - 1",
            [mailbox_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO messages(mailbox_id, uid, blob, size, internal_date, flags)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                mailbox_id,
                uid,
                blob,
                size,
                internal_date,
                join_flags(flags)
            ],
        )?;
        tx.commit()?;
        Ok(uid)
    }

    /// Delivers a message into an account's INBOX.
    pub fn deliver_to_inbox(&self, account_id: i64, blob: &str, size: u32) -> Result<u32> {
        let inbox = self
            .mailbox(account_id, "INBOX")?
            .ok_or_else(|| StoreError::NotFound("INBOX".into()))?;
        self.append(inbox.id, blob, size, now(), &[])
    }

    fn row_to_message(r: &rusqlite::Row<'_>) -> rusqlite::Result<MessageMeta> {
        Ok(MessageMeta {
            id: r.get(0)?,
            mailbox_id: r.get(1)?,
            uid: r.get(2)?,
            blob: r.get(3)?,
            size: r.get(4)?,
            internal_date: r.get(5)?,
            flags: split_flags(&r.get::<_, String>(6)?),
        })
    }

    /// All messages of a mailbox, ordered by UID (IMAP sequence order).
    pub fn messages(&self, mailbox_id: i64) -> Result<Vec<MessageMeta>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT id, mailbox_id, uid, blob, size, internal_date, flags
             FROM messages WHERE mailbox_id = ?1 ORDER BY uid",
        )?;
        let rows = st.query_map([mailbox_id], Self::row_to_message)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn set_flags(&self, mailbox_id: i64, uid: u32, flags: &[String]) -> Result<()> {
        let _changing = self.changing();
        self.conn().execute(
            "UPDATE messages SET flags = ?3 WHERE mailbox_id = ?1 AND uid = ?2",
            params![mailbox_id, uid, join_flags(flags)],
        )?;
        Ok(())
    }

    /// Copies messages to another mailbox in one transaction; returns
    /// `(old_uid, new_uid)` pairs in ascending order of the old UIDs.
    pub fn copy(&self, from: i64, uids: &[u32], to: i64) -> Result<Vec<(u32, u32)>> {
        self.transfer(from, uids, to, false)
    }

    /// Moves messages to another mailbox in one transaction (RFC 6851);
    /// returns `(old_uid, new_uid)` pairs in ascending order of old UIDs.
    pub fn move_messages(&self, from: i64, uids: &[u32], to: i64) -> Result<Vec<(u32, u32)>> {
        self.transfer(from, uids, to, true)
    }

    fn transfer(&self, from: i64, uids: &[u32], to: i64, remove: bool) -> Result<Vec<(u32, u32)>> {
        let _changing = self.changing();
        let mut msgs: Vec<MessageMeta> = self
            .messages(from)?
            .into_iter()
            .filter(|m| uids.contains(&m.uid))
            .collect();
        msgs.sort_by_key(|m| m.uid);
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let mut out = Vec::with_capacity(msgs.len());
        for m in msgs {
            let new: u32 = tx.query_row(
                "UPDATE mailboxes SET uid_next = uid_next + 1 WHERE id = ?1 RETURNING uid_next - 1",
                [to],
                |r| r.get(0),
            )?;
            if remove {
                tx.execute(
                    "UPDATE messages SET mailbox_id = ?2, uid = ?3 WHERE id = ?1",
                    params![m.id, to, new],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO messages(mailbox_id, uid, blob, size, internal_date, flags)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        to,
                        new,
                        m.blob,
                        m.size,
                        m.internal_date,
                        join_flags(&m.flags)
                    ],
                )?;
            }
            out.push((m.uid, new));
        }
        tx.commit()?;
        Ok(out)
    }

    /// Sets the flags of many messages in one transaction.
    pub fn set_flags_many(&self, mailbox_id: i64, changes: &[(u32, Vec<String>)]) -> Result<()> {
        let _changing = self.changing();
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "UPDATE messages SET flags = ?3 WHERE mailbox_id = ?1 AND uid = ?2",
            )?;
            for (uid, flags) in changes {
                st.execute(params![mailbox_id, uid, join_flags(flags)])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Removes messages flagged `\Deleted` (optionally only the given UIDs)
    /// and returns the removed UIDs in ascending order.
    pub fn expunge(&self, mailbox_id: i64, only: Option<&[u32]>) -> Result<Vec<u32>> {
        let _changing = self.changing();
        let doomed: Vec<MessageMeta> = self
            .messages(mailbox_id)?
            .into_iter()
            .filter(|m| m.flags.iter().any(|f| f.eq_ignore_ascii_case("\\Deleted")))
            .filter(|m| only.is_none_or(|u| u.contains(&m.uid)))
            .collect();
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        for m in &doomed {
            tx.execute("DELETE FROM messages WHERE id = ?1", [m.id])?;
        }
        tx.commit()?;
        drop(conn);
        for m in &doomed {
            self.collect_blob(&m.blob)?;
        }
        Ok(doomed.into_iter().map(|m| m.uid).collect())
    }

    /// Deletes a blob file once nothing points at it any more.
    fn collect_blob(&self, blob: &str) -> Result<()> {
        let used: bool = self
            .conn()
            .query_row(
                "SELECT 1 FROM messages WHERE blob = ?1 UNION ALL SELECT 1 FROM queue WHERE blob = ?1
                 UNION ALL SELECT 1 FROM uploads WHERE blob = ?1 LIMIT 1",
                [blob],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !used {
            self.forget_summary(blob)?;
            self.blobs.delete(blob)?;
        }
        Ok(())
    }

    // ----- outbound queue -----

    pub fn enqueue(&self, sender: &str, recipient: &str, blob: &str) -> Result<i64> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO queue(sender, recipient, blob, next_attempt, created_at)
             VALUES (?1, ?2, ?3, ?4, ?4)",
            params![sender, recipient, blob, now()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Queue entries whose next attempt time has come.
    pub fn due(&self, limit: usize) -> Result<Vec<QueuedMessage>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, sender, recipient, blob, attempts, next_attempt, last_error, created_at
             FROM queue WHERE next_attempt <= ?1 ORDER BY next_attempt LIMIT ?2",
        )?;
        let rows = st.query_map(params![now(), limit as i64], |r| {
            Ok(QueuedMessage {
                id: r.get(0)?,
                sender: r.get(1)?,
                recipient: r.get(2)?,
                blob: r.get(3)?,
                attempts: r.get(4)?,
                next_attempt: r.get(5)?,
                last_error: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Pushes the next attempt time forward without counting an attempt, so
    /// a worker can claim an entry while it is being delivered.
    pub fn lease(&self, id: i64, until: i64) -> Result<()> {
        self.conn().execute(
            "UPDATE queue SET next_attempt = ?2 WHERE id = ?1",
            params![id, until],
        )?;
        Ok(())
    }

    pub fn queue_len(&self) -> Result<u64> {
        Ok(self
            .conn()
            .query_row("SELECT COUNT(*) FROM queue", [], |r| r.get::<_, i64>(0))? as u64)
    }

    pub fn reschedule(&self, id: i64, next_attempt: i64, error: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE queue SET attempts = attempts + 1, next_attempt = ?2, last_error = ?3 WHERE id = ?1",
            params![id, next_attempt, error],
        )?;
        Ok(())
    }

    /// Removes a queue entry (delivered or given up) and frees its blob.
    pub fn dequeue(&self, id: i64) -> Result<()> {
        let blob: Option<String> = self
            .conn()
            .query_row(
                "DELETE FROM queue WHERE id = ?1 RETURNING blob",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(blob) = blob {
            self.collect_blob(&blob)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.add_domain("Example.COM").unwrap();
        (dir, s)
    }

    #[test]
    fn accounts_and_aliases() {
        let (_d, s) = store();
        assert!(s.create_account("bob@other.org", "h").is_err());
        let a = s.create_account("Alice@Example.com", "hash").unwrap();
        assert_eq!(a.address, "alice@example.com");
        assert!(matches!(
            s.create_account("alice@example.com", "x"),
            Err(StoreError::Exists(_))
        ));
        assert_eq!(s.mailboxes(a.id).unwrap().len(), DEFAULT_MAILBOXES.len());
        s.add_alias("hello@example.com", "alice@example.com")
            .unwrap();
        assert_eq!(
            s.resolve_recipient("HELLO@example.com").unwrap(),
            Some(a.id)
        );
        assert!(s.may_send_as(a.id, "hello@example.com").unwrap());
        assert!(!s.may_send_as(a.id, "nobody@example.com").unwrap());
        assert!(s.account_by_address("hello@example.com").unwrap().is_none());
    }

    #[test]
    fn deliver_flags_copy_expunge() {
        let (_d, s) = store();
        let a = s.create_account("alice@example.com", "h").unwrap();
        let blob = s.put_blob(b"Subject: hi\r\n\r\nbody\r\n").unwrap();
        let uid1 = s.deliver_to_inbox(a.id, &blob, 21).unwrap();
        let uid2 = s.deliver_to_inbox(a.id, &blob, 21).unwrap();
        assert_eq!((uid1, uid2), (1, 2));
        let inbox = s.mailbox(a.id, "inbox").unwrap().unwrap();
        assert_eq!(inbox.uid_next, 3);
        let archive = s.mailbox(a.id, "Archive").unwrap().unwrap();
        assert_eq!(s.copy(inbox.id, &[2], archive.id).unwrap(), vec![(2, 1)]);
        s.set_flags(inbox.id, 1, &["\\Deleted".into(), "\\Seen".into()])
            .unwrap();
        assert_eq!(s.expunge(inbox.id, None).unwrap(), vec![1]);
        // blob still used by two messages
        assert!(s.read_blob(&blob).is_ok());
        s.set_flags(inbox.id, 2, &["\\Deleted".into()]).unwrap();
        s.expunge(inbox.id, None).unwrap();
        s.set_flags(archive.id, 1, &["\\Deleted".into()]).unwrap();
        s.expunge(archive.id, None).unwrap();
        assert!(s.read_blob(&blob).is_err());
    }

    #[test]
    fn queue_roundtrip() {
        let (_d, s) = store();
        let blob = s.put_blob(b"x").unwrap();
        let id = s.enqueue("a@example.com", "b@remote.org", &blob).unwrap();
        assert_eq!(s.due(10).unwrap().len(), 1);
        s.reschedule(id, now() + 60, "timeout").unwrap();
        assert!(s.due(10).unwrap().is_empty());
        s.dequeue(id).unwrap();
        assert_eq!(s.queue_len().unwrap(), 0);
        assert!(s.read_blob(&blob).is_err());
    }

    #[test]
    fn mailbox_management() {
        let (_d, s) = store();
        let a = s.create_account("alice@example.com", "h").unwrap();
        s.create_mailbox(a.id, "Projects").unwrap();
        assert!(s.create_mailbox(a.id, "inbox").is_err());
        s.rename_mailbox(a.id, "Projects", "Work").unwrap();
        assert!(s.mailbox(a.id, "Work").unwrap().is_some());
        s.delete_mailbox(a.id, "Work").unwrap();
        assert!(s.delete_mailbox(a.id, "INBOX").is_err());
    }
}

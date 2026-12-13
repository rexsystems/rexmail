//! What the spam filter keeps: each account's thresholds and allow and
//! block lists, the quarantine, the Bayes word counts and greylisting.
//!
//! Bayes words are stored as 64-bit hashes, never as text, so the table
//! says nothing about what anyone wrote.

use crate::{Result, Store, StoreError, now};
use rusqlite::{OptionalExtension, params};
use std::collections::HashMap;

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE spam_settings (
        account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        enabled INTEGER NOT NULL DEFAULT 1,
        junk_score REAL NOT NULL,
        quarantine_score REAL NOT NULL
    );
    CREATE TABLE spam_lists (
        id INTEGER PRIMARY KEY,
        account_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        pattern TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX spam_lists_account ON spam_lists(account_id);
    CREATE TABLE quarantine (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        blob TEXT NOT NULL,
        size INTEGER NOT NULL,
        mail_from TEXT NOT NULL,
        header_from TEXT NOT NULL,
        subject TEXT NOT NULL,
        score REAL NOT NULL,
        reason TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX quarantine_account ON quarantine(account_id, created_at);
    CREATE TABLE bayes_tokens (
        token INTEGER PRIMARY KEY,
        spam INTEGER NOT NULL DEFAULT 0,
        ham INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE bayes_trained (
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        blob TEXT NOT NULL,
        spam INTEGER NOT NULL,
        at INTEGER NOT NULL,
        PRIMARY KEY (account_id, blob)
    );
    CREATE TABLE greylist (
        key TEXT PRIMARY KEY,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        passed INTEGER NOT NULL DEFAULT 0
    );
"#;

/// Who asked for a summary of their held mail, and up to where they had
/// one.
pub(crate) const NOTIFY_MIGRATION: &str = r#"
    CREATE TABLE quarantine_notify (
        account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        every TEXT NOT NULL,
        last_sent INTEGER NOT NULL,
        last_item INTEGER NOT NULL
    );
"#;

/// How often someone hears about mail held for them. Off unless they ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NotifyEvery {
    #[default]
    Off,
    Daily,
    Weekly,
}

impl NotifyEvery {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "daily" => Some(Self::Daily),
            "weekly" => Some(Self::Weekly),
            _ => None,
        }
    }

    fn seconds(self) -> i64 {
        match self {
            Self::Off => i64::MAX,
            Self::Daily => 86_400,
            Self::Weekly => 7 * 86_400,
        }
    }
}

/// Mail held for one account since its last summary.
#[derive(Debug, Clone, PartialEq)]
pub struct QuarantineDigest {
    pub account_id: i64,
    pub address: String,
    /// The oldest first, at most the number asked for.
    pub items: Vec<QuarantineItem>,
    /// All the new ones, also those left out of `items`.
    pub total: u32,
    /// The newest one, where the next summary starts.
    pub last_item: i64,
}

/// Scores at or above `junk_score` go to Junk; at or above
/// `quarantine_score` they are held in the quarantine.
pub const DEFAULT_JUNK_SCORE: f64 = 5.0;
pub const DEFAULT_QUARANTINE_SCORE: f64 = 12.0;
/// The most entries one list may hold.
pub const MAX_LIST_ENTRIES: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpamSettings {
    /// Off means every message goes to the inbox, whatever its score.
    pub enabled: bool,
    pub junk_score: f64,
    pub quarantine_score: f64,
}

impl Default for SpamSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            junk_score: DEFAULT_JUNK_SCORE,
            quarantine_score: DEFAULT_QUARANTINE_SCORE,
        }
    }
}

impl SpamSettings {
    pub fn validate(&self) -> Result<()> {
        let ok = |s: f64| s.is_finite() && (-50.0..=100.0).contains(&s);
        if !ok(self.junk_score) || !ok(self.quarantine_score) {
            return Err(StoreError::Invalid(
                "scores must be between -50 and 100".into(),
            ));
        }
        if self.quarantine_score < self.junk_score {
            return Err(StoreError::Invalid(
                "the quarantine score can't be below the junk score".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    Allow,
    Block,
}

impl ListKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ListKind::Allow => "allow",
            ListKind::Block => "block",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "allow" => Some(ListKind::Allow),
            "block" => Some(ListKind::Block),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEntry {
    pub id: i64,
    /// `None` for the server-wide lists.
    pub account_id: Option<i64>,
    pub kind: ListKind,
    /// An address (`ana@example.com`) or a domain (`example.com`), which
    /// also covers its subdomains.
    pub pattern: String,
    pub created_at: i64,
}

/// Turns what someone typed into a list pattern: a lowercase address or
/// domain.
pub fn normalize_pattern(input: &str) -> Result<String> {
    let p = input.trim().trim_start_matches('@').to_ascii_lowercase();
    let bad = || StoreError::Invalid(format!("not an address or domain: {input}"));
    if p.is_empty() || p.len() > 254 || p.chars().any(|c| c.is_whitespace() || c == ',') {
        return Err(bad());
    }
    let domain = match p.rsplit_once('@') {
        Some((local, domain)) if !local.is_empty() && !local.contains('@') => domain,
        Some(_) => return Err(bad()),
        None => &p,
    };
    let labels_ok = domain.split('.').count() >= 2
        && domain.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if !labels_ok {
        return Err(bad());
    }
    Ok(p)
}

fn pattern_matches(pattern: &str, sender: &str) -> bool {
    if pattern.contains('@') {
        return pattern == sender;
    }
    let domain = sender.rsplit_once('@').map_or(sender, |(_, d)| d);
    domain == pattern
        || domain
            .strip_suffix(pattern)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Where a message goes for one account.
#[derive(Debug, Clone, PartialEq)]
pub enum Destination {
    Inbox,
    Junk,
    /// Held back; the reason is shown in the quarantine.
    Quarantine(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct QuarantineItem {
    pub id: i64,
    pub account_id: i64,
    pub address: String,
    pub blob: String,
    pub size: u32,
    pub mail_from: String,
    pub header_from: String,
    pub subject: String,
    pub score: f64,
    pub reason: String,
    pub created_at: i64,
}

/// What the filter learned about a message, for one recipient's decision.
#[derive(Debug, Clone, PartialEq)]
pub struct SpamCheck {
    pub score: f64,
    /// The sender to match against allow and block lists: the From
    /// header's address, which is what people recognize.
    pub sender: String,
    pub mail_from: String,
    pub subject: String,
}

impl Store {
    pub fn spam_settings(&self, account_id: i64) -> Result<SpamSettings> {
        let row = self
            .conn()
            .query_row(
                "SELECT enabled, junk_score, quarantine_score FROM spam_settings
                 WHERE account_id = ?1",
                [account_id],
                |r| {
                    Ok(SpamSettings {
                        enabled: r.get::<_, i64>(0)? != 0,
                        junk_score: r.get(1)?,
                        quarantine_score: r.get(2)?,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or_default())
    }

    pub fn set_spam_settings(&self, account_id: i64, s: &SpamSettings) -> Result<()> {
        s.validate()?;
        self.conn().execute(
            "INSERT INTO spam_settings(account_id, enabled, junk_score, quarantine_score)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id) DO UPDATE SET enabled = ?2, junk_score = ?3,
                 quarantine_score = ?4",
            params![
                account_id,
                s.enabled as i64,
                s.junk_score,
                s.quarantine_score
            ],
        )?;
        Ok(())
    }

    /// One account's lists, or the server-wide ones for `None`.
    pub fn spam_lists(&self, account_id: Option<i64>) -> Result<Vec<ListEntry>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT id, account_id, kind, pattern, created_at FROM spam_lists
             WHERE account_id IS ?1 ORDER BY kind, pattern",
        )?;
        let rows = st.query_map([account_id], |r| {
            Ok(ListEntry {
                id: r.get(0)?,
                account_id: r.get(1)?,
                kind: ListKind::parse(&r.get::<_, String>(2)?).unwrap_or(ListKind::Block),
                pattern: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn add_spam_list(
        &self,
        account_id: Option<i64>,
        kind: ListKind,
        pattern: &str,
    ) -> Result<ListEntry> {
        let pattern = normalize_pattern(pattern)?;
        let existing = self.spam_lists(account_id)?;
        if existing.len() >= MAX_LIST_ENTRIES {
            return Err(StoreError::Invalid(format!(
                "a list holds at most {MAX_LIST_ENTRIES} entries"
            )));
        }
        if let Some(e) = existing.iter().find(|e| e.pattern == pattern) {
            return Err(StoreError::Invalid(format!(
                "{pattern} is already on the {} list",
                e.kind.as_str()
            )));
        }
        let at = now();
        let id = self.conn().query_row(
            "INSERT INTO spam_lists(account_id, kind, pattern, created_at)
             VALUES (?1, ?2, ?3, ?4) RETURNING id",
            params![account_id, kind.as_str(), pattern, at],
            |r| r.get(0),
        )?;
        Ok(ListEntry {
            id,
            account_id,
            kind,
            pattern,
            created_at: at,
        })
    }

    /// Removes an entry of the given list; `false` if there was none.
    pub fn delete_spam_list(&self, account_id: Option<i64>, id: i64) -> Result<bool> {
        let n = self.conn().execute(
            "DELETE FROM spam_lists WHERE id = ?1 AND account_id IS ?2",
            params![id, account_id],
        )?;
        Ok(n > 0)
    }

    /// How the lists treat `sender` for an account: the account's own
    /// lists first, then the server's. Allow wins over block on the same
    /// list.
    pub fn sender_listed(&self, account_id: i64, sender: &str) -> Result<Option<ListKind>> {
        let sender = sender.trim().to_ascii_lowercase();
        if sender.is_empty() {
            return Ok(None);
        }
        for list in [Some(account_id), None] {
            let entries = self.spam_lists(list)?;
            let hits: Vec<ListKind> = entries
                .iter()
                .filter(|e| pattern_matches(&e.pattern, &sender))
                .map(|e| e.kind)
                .collect();
            if hits.contains(&ListKind::Allow) {
                return Ok(Some(ListKind::Allow));
            }
            if hits.contains(&ListKind::Block) {
                return Ok(Some(ListKind::Block));
            }
        }
        Ok(None)
    }

    /// Where a message with this check goes for `account_id`.
    pub fn spam_destination(&self, account_id: i64, check: &SpamCheck) -> Result<Destination> {
        let settings = self.spam_settings(account_id)?;
        match self.sender_listed(account_id, &check.sender)? {
            Some(ListKind::Allow) => return Ok(Destination::Inbox),
            Some(ListKind::Block) => {
                return Ok(Destination::Quarantine("the sender is blocked".into()));
            }
            None => {}
        }
        if !settings.enabled {
            return Ok(Destination::Inbox);
        }
        if check.score >= settings.quarantine_score {
            Ok(Destination::Quarantine(format!(
                "spam score {:.1} reached {:.1}",
                check.score, settings.quarantine_score
            )))
        } else if check.score >= settings.junk_score {
            Ok(Destination::Junk)
        } else {
            Ok(Destination::Inbox)
        }
    }

    /// Puts a message into `account_id`'s Junk folder, or its inbox if it
    /// has none.
    pub fn deliver_to_junk(&self, account_id: i64, blob: &str, size: u32) -> Result<u32> {
        let mailbox = match self.mailbox(account_id, "Junk")? {
            Some(m) => m,
            None => self
                .mailbox(account_id, "INBOX")?
                .ok_or_else(|| StoreError::NotFound("INBOX".into()))?,
        };
        self.append(mailbox.id, blob, size, now(), &[])
    }

    pub fn quarantine_add(
        &self,
        account_id: i64,
        blob: &str,
        size: u32,
        check: &SpamCheck,
        reason: &str,
    ) -> Result<i64> {
        Ok(self.conn().query_row(
            "INSERT INTO quarantine(account_id, blob, size, mail_from, header_from, subject,
                 score, reason, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) RETURNING id",
            params![
                account_id,
                blob,
                size,
                check.mail_from,
                check.sender,
                check.subject.chars().take(300).collect::<String>(),
                check.score,
                reason,
                now()
            ],
            |r| r.get(0),
        )?)
    }

    /// Held messages, newest first: one account's, or everyone's for
    /// `None`.
    pub fn quarantine(&self, account_id: Option<i64>, limit: u32) -> Result<Vec<QuarantineItem>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT q.id, q.account_id, a.address, q.blob, q.size, q.mail_from, q.header_from,
                    q.subject, q.score, q.reason, q.created_at
             FROM quarantine q JOIN accounts a ON a.id = q.account_id
             WHERE ?1 IS NULL OR q.account_id = ?1
             ORDER BY q.created_at DESC, q.id DESC LIMIT ?2",
        )?;
        let rows = st.query_map(params![account_id, limit], quarantine_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn quarantine_item(&self, id: i64) -> Result<Option<QuarantineItem>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT q.id, q.account_id, a.address, q.blob, q.size, q.mail_from,
                        q.header_from, q.subject, q.score, q.reason, q.created_at
                 FROM quarantine q JOIN accounts a ON a.id = q.account_id WHERE q.id = ?1",
                [id],
                quarantine_row,
            )
            .optional()?)
    }

    /// Delivers a held message to its owner's inbox and forgets it.
    /// Returns the new UID.
    pub fn quarantine_release(&self, id: i64) -> Result<u32> {
        let item = self
            .quarantine_item(id)?
            .ok_or_else(|| StoreError::NotFound("message".into()))?;
        let uid = self.deliver_to_inbox(item.account_id, &item.blob, item.size)?;
        self.conn()
            .execute("DELETE FROM quarantine WHERE id = ?1", [id])?;
        Ok(uid)
    }

    pub fn quarantine_delete(&self, id: i64) -> Result<bool> {
        Ok(self
            .conn()
            .execute("DELETE FROM quarantine WHERE id = ?1", [id])?
            > 0)
    }

    /// Drops held messages older than `max_age` seconds.
    pub fn quarantine_expire(&self, max_age: i64) -> Result<usize> {
        Ok(self.conn().execute(
            "DELETE FROM quarantine WHERE created_at < ?1",
            [now() - max_age],
        )?)
    }

    pub fn quarantine_notify(&self, account_id: i64) -> Result<NotifyEvery> {
        let every: Option<String> = self
            .conn()
            .query_row(
                "SELECT every FROM quarantine_notify WHERE account_id = ?1",
                [account_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(every
            .as_deref()
            .and_then(NotifyEvery::parse)
            .unwrap_or_default())
    }

    /// Turning summaries on starts from now: mail already held isn't
    /// announced again.
    pub fn set_quarantine_notify(&self, account_id: i64, every: NotifyEvery) -> Result<()> {
        let conn = self.conn();
        if every == NotifyEvery::Off {
            conn.execute(
                "DELETE FROM quarantine_notify WHERE account_id = ?1",
                [account_id],
            )?;
            return Ok(());
        }
        conn.execute(
            "INSERT INTO quarantine_notify(account_id, every, last_sent, last_item)
             VALUES (?1, ?2, ?3,
                     (SELECT COALESCE(MAX(id), 0) FROM quarantine WHERE account_id = ?1))
             ON CONFLICT(account_id) DO UPDATE SET every = excluded.every",
            params![account_id, every.as_str(), now()],
        )?;
        Ok(())
    }

    /// Summaries due at `t` for accounts that are on and have new held
    /// mail, with up to `max_items` messages each. Accounts with nothing
    /// new start their next period from `t`.
    pub fn quarantine_digests_due(&self, t: i64, max_items: u32) -> Result<Vec<QuarantineDigest>> {
        let due: Vec<(i64, String, String, i64)> = {
            let conn = self.conn();
            let mut st = conn.prepare(
                "SELECT n.account_id, a.address, n.every, n.last_item
                 FROM quarantine_notify n JOIN accounts a ON a.id = n.account_id
                 WHERE a.disabled = 0",
            )?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let mut out = Vec::new();
        for (account_id, address, every, last_item) in due {
            let Some(every) = NotifyEvery::parse(&every) else {
                continue;
            };
            let last_sent: i64 = self.conn().query_row(
                "SELECT last_sent FROM quarantine_notify WHERE account_id = ?1",
                [account_id],
                |r| r.get(0),
            )?;
            if last_sent.saturating_add(every.seconds()) > t {
                continue;
            }
            let (total, newest): (u32, Option<i64>) = self.conn().query_row(
                "SELECT COUNT(*), MAX(id) FROM quarantine WHERE account_id = ?1 AND id > ?2",
                params![account_id, last_item],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let Some(newest) = newest else {
                self.quarantine_digest_sent(account_id, t, last_item)?;
                continue;
            };
            let items = {
                let conn = self.conn();
                let mut st = conn.prepare_cached(
                    "SELECT q.id, q.account_id, a.address, q.blob, q.size, q.mail_from,
                            q.header_from, q.subject, q.score, q.reason, q.created_at
                     FROM quarantine q JOIN accounts a ON a.id = q.account_id
                     WHERE q.account_id = ?1 AND q.id > ?2 ORDER BY q.id LIMIT ?3",
                )?;
                let rows =
                    st.query_map(params![account_id, last_item, max_items], quarantine_row)?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            out.push(QuarantineDigest {
                account_id,
                address,
                items,
                total,
                last_item: newest,
            });
        }
        Ok(out)
    }

    /// Records that a summary up to `last_item` went out at `t`.
    pub fn quarantine_digest_sent(&self, account_id: i64, t: i64, last_item: i64) -> Result<()> {
        self.conn().execute(
            "UPDATE quarantine_notify SET last_sent = ?2, last_item = ?3 WHERE account_id = ?1",
            params![account_id, t, last_item],
        )?;
        Ok(())
    }

    /// How many messages the Bayes counts were learned from: (spam, ham).
    pub fn bayes_totals(&self) -> Result<(u64, u64)> {
        let get = |k: &str| -> Result<u64> {
            Ok(self.setting(k)?.and_then(|v| v.parse().ok()).unwrap_or(0))
        };
        Ok((get("bayes_spam_messages")?, get("bayes_ham_messages")?))
    }

    /// The (spam, ham) counts of the tokens that have any.
    pub fn bayes_lookup(&self, tokens: &[u64]) -> Result<HashMap<u64, (u32, u32)>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached("SELECT spam, ham FROM bayes_tokens WHERE token = ?1")?;
        let mut out = HashMap::new();
        for &t in tokens {
            if let Some(c) = st
                .query_row([t as i64], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?
            {
                out.insert(t, c);
            }
        }
        Ok(out)
    }

    /// Adds (`delta` = 1) or takes back (`delta` = -1) one message's
    /// tokens.
    pub fn bayes_learn(&self, tokens: &[u64], spam: bool, delta: i64) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        {
            let column = if spam { "spam" } else { "ham" };
            let mut up = tx.prepare_cached(&format!(
                "INSERT INTO bayes_tokens(token, {column}) VALUES (?1, MAX(?2, 0))
                 ON CONFLICT(token) DO UPDATE SET {column} = MAX({column} + ?2, 0)"
            ))?;
            for &t in tokens {
                up.execute(params![t as i64, delta])?;
            }
            let key = if spam {
                "bayes_spam_messages"
            } else {
                "bayes_ham_messages"
            };
            tx.execute(
                "INSERT INTO settings(key, value) VALUES (?1, MAX(?2, 0))
                 ON CONFLICT(key) DO UPDATE SET value = MAX(CAST(value AS INTEGER) + ?2, 0)",
                params![key, delta],
            )?;
            tx.execute("DELETE FROM bayes_tokens WHERE spam = 0 AND ham = 0", [])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// How a message was learned for an account: `Some(true)` as spam.
    pub fn bayes_trained(&self, account_id: i64, blob: &str) -> Result<Option<bool>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT spam FROM bayes_trained WHERE account_id = ?1 AND blob = ?2",
                params![account_id, blob],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )
            .optional()?)
    }

    pub fn set_bayes_trained(&self, account_id: i64, blob: &str, spam: bool) -> Result<()> {
        self.conn().execute(
            "INSERT INTO bayes_trained(account_id, blob, spam, at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id, blob) DO UPDATE SET spam = ?3, at = ?4",
            params![account_id, blob, spam as i64, now()],
        )?;
        Ok(())
    }

    /// Messages to learn from, at most `limit`: each is (account, blob,
    /// spam, learned before as the opposite). Mail in Junk is spam; mail
    /// read in the inbox or Archive and older than `ham_after` seconds is
    /// not.
    pub fn bayes_candidates(
        &self,
        ham_after: i64,
        limit: u32,
    ) -> Result<Vec<(i64, String, bool, bool)>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT b.account_id, m.blob, b.name = 'Junk' AS spam, t.spam IS NOT NULL AS relearn
             FROM messages m
             JOIN mailboxes b ON b.id = m.mailbox_id
             LEFT JOIN bayes_trained t ON t.account_id = b.account_id AND t.blob = m.blob
             WHERE (b.name = 'Junk' AND (t.spam IS NULL OR t.spam = 0))
                OR (b.name IN ('INBOX', 'Archive')
                    AND (' ' || m.flags || ' ') LIKE '% \\Seen %'
                    AND m.internal_date < ?1
                    AND (t.spam IS NULL OR t.spam = 1))
             GROUP BY b.account_id, m.blob
             LIMIT ?2",
        )?;
        let rows = st.query_map(params![now() - ham_after, limit], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get::<_, i64>(2)? != 0,
                r.get::<_, i64>(3)? != 0,
            ))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Greylisting: `true` when this sender may deliver now. The first
    /// try is told to come back after `delay` seconds; a try between
    /// `delay` and `window` passes, and then the triplet passes for
    /// `remember` seconds after its last mail.
    pub fn greylist_pass(&self, key: &str, delay: i64, window: i64, remember: i64) -> Result<bool> {
        let t = now();
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM greylist WHERE (passed = 0 AND first_seen < ?1)
                 OR (passed = 1 AND last_seen < ?2)",
            params![t - window, t - remember],
        )?;
        let row: Option<(i64, bool)> = tx
            .query_row(
                "SELECT first_seen, passed FROM greylist WHERE key = ?1",
                [key],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
            )
            .optional()?;
        let pass = match row {
            None => {
                tx.execute(
                    "INSERT INTO greylist(key, first_seen, last_seen) VALUES (?1, ?2, ?2)",
                    params![key, t],
                )?;
                false
            }
            Some((_, true)) => true,
            Some((first, false)) => t - first >= delay,
        };
        if pass {
            tx.execute(
                "UPDATE greylist SET passed = 1, last_seen = ?2 WHERE key = ?1",
                params![key, t],
            )?;
        }
        tx.commit()?;
        Ok(pass)
    }
}

fn quarantine_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<QuarantineItem> {
    Ok(QuarantineItem {
        id: r.get(0)?,
        account_id: r.get(1)?,
        address: r.get(2)?,
        blob: r.get(3)?,
        size: r.get(4)?,
        mail_from: r.get(5)?,
        header_from: r.get(6)?,
        subject: r.get(7)?,
        score: r.get(8)?,
        reason: r.get(9)?,
        created_at: r.get(10)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store, i64) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let id = st.create_account("ana@example.com", "x").unwrap().id;
        (dir, st, id)
    }

    fn check(score: f64, sender: &str) -> SpamCheck {
        SpamCheck {
            score,
            sender: sender.into(),
            mail_from: sender.into(),
            subject: "Oferta".into(),
        }
    }

    #[test]
    fn patterns() {
        assert_eq!(normalize_pattern(" @Example.ORG ").unwrap(), "example.org");
        assert_eq!(
            normalize_pattern("Ion@Example.org").unwrap(),
            "ion@example.org"
        );
        for bad in ["", "nodot", "a b@example.org", "@", "x@", "a@b@example.org"] {
            assert!(normalize_pattern(bad).is_err(), "{bad}");
        }
        assert!(pattern_matches("example.org", "a@example.org"));
        assert!(pattern_matches("example.org", "a@mail.example.org"));
        assert!(!pattern_matches("example.org", "a@badexample.org"));
        assert!(pattern_matches("a@example.org", "a@example.org"));
        assert!(!pattern_matches("a@example.org", "b@example.org"));
    }

    #[test]
    fn thresholds_and_lists_decide() {
        let (_d, st, ana) = store();
        assert_eq!(
            st.spam_destination(ana, &check(1.0, "x@example.org"))
                .unwrap(),
            Destination::Inbox
        );
        assert_eq!(
            st.spam_destination(ana, &check(6.0, "x@example.org"))
                .unwrap(),
            Destination::Junk
        );
        assert!(matches!(
            st.spam_destination(ana, &check(13.0, "x@example.org"))
                .unwrap(),
            Destination::Quarantine(_)
        ));

        st.add_spam_list(Some(ana), ListKind::Allow, "example.org")
            .unwrap();
        assert_eq!(
            st.spam_destination(ana, &check(30.0, "x@example.org"))
                .unwrap(),
            Destination::Inbox
        );
        assert!(
            st.add_spam_list(Some(ana), ListKind::Block, "example.org")
                .is_err()
        );
        st.add_spam_list(None, ListKind::Block, "example.net")
            .unwrap();
        assert!(matches!(
            st.spam_destination(ana, &check(0.0, "y@example.net"))
                .unwrap(),
            Destination::Quarantine(_)
        ));
        // The account's own allow wins over the server's block.
        st.add_spam_list(Some(ana), ListKind::Allow, "friend@example.net")
            .unwrap();
        assert_eq!(
            st.spam_destination(ana, &check(0.0, "friend@example.net"))
                .unwrap(),
            Destination::Inbox
        );

        st.set_spam_settings(
            ana,
            &SpamSettings {
                enabled: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            st.spam_destination(ana, &check(50.0, "z@example.com"))
                .unwrap(),
            Destination::Inbox
        );
        assert!(
            st.set_spam_settings(
                ana,
                &SpamSettings {
                    enabled: true,
                    junk_score: 9.0,
                    quarantine_score: 3.0
                }
            )
            .is_err()
        );
    }

    #[test]
    fn quarantine_release_and_expiry() {
        let (_d, st, ana) = store();
        let blob = st.put_blob(b"Subject: x\r\n\r\nhi\r\n").unwrap();
        let id = st
            .quarantine_add(ana, &blob, 17, &check(20.0, "s@example.org"), "spam")
            .unwrap();
        let items = st.quarantine(Some(ana), 50).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].address, "ana@example.com");
        st.quarantine_release(id).unwrap();
        assert!(st.quarantine(None, 50).unwrap().is_empty());
        let inbox = st.mailbox(ana, "INBOX").unwrap().unwrap();
        assert_eq!(st.messages(inbox.id).unwrap().len(), 1);

        st.quarantine_add(ana, &blob, 17, &check(20.0, "s@example.org"), "spam")
            .unwrap();
        assert_eq!(st.quarantine_expire(-10).unwrap(), 1);
    }

    #[test]
    fn quarantine_summaries_cover_new_mail_once_per_period() {
        let (_d, st, ana) = store();
        let blob = st.put_blob(b"Subject: x\r\n\r\nhi\r\n").unwrap();
        let held = |from: &str| {
            st.quarantine_add(ana, &blob, 17, &check(20.0, from), "spam")
                .unwrap()
        };
        // Off by default, and mail held before turning on isn't announced.
        assert_eq!(st.quarantine_notify(ana).unwrap(), NotifyEvery::Off);
        held("old@example.org");
        st.set_quarantine_notify(ana, NotifyEvery::Daily).unwrap();
        assert_eq!(st.quarantine_notify(ana).unwrap(), NotifyEvery::Daily);
        let t = now();
        assert!(
            st.quarantine_digests_due(t + 90_000, 10)
                .unwrap()
                .is_empty()
        );

        // Nothing new restarted the day; new mail comes a day after that.
        let a = held("a@example.org");
        let b = held("b@example.org");
        let c = held("c@example.org");
        assert!(
            st.quarantine_digests_due(t + 100_000, 10)
                .unwrap()
                .is_empty()
        );
        let d = st.quarantine_digests_due(t + 90_000 + 86_400, 2).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].address, "ana@example.com");
        assert_eq!(d[0].total, 3);
        assert_eq!(
            d[0].items.iter().map(|i| i.id).collect::<Vec<_>>(),
            vec![a, b]
        );
        assert_eq!(d[0].last_item, c);
        st.quarantine_digest_sent(ana, t + 90_000 + 86_400, c)
            .unwrap();
        assert!(
            st.quarantine_digests_due(t + 400_000, 10)
                .unwrap()
                .is_empty()
        );

        st.set_quarantine_notify(ana, NotifyEvery::Off).unwrap();
        held("d@example.org");
        assert!(
            st.quarantine_digests_due(t + 9_000_000, 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn bayes_counts_add_up_and_go_back() {
        let (_d, st, _) = store();
        st.bayes_learn(&[1, 2, u64::MAX], true, 1).unwrap();
        st.bayes_learn(&[2, 3], false, 1).unwrap();
        let c = st.bayes_lookup(&[1, 2, 3, 4, u64::MAX]).unwrap();
        assert_eq!(c[&1], (1, 0));
        assert_eq!(c[&2], (1, 1));
        assert_eq!(c[&u64::MAX], (1, 0));
        assert!(!c.contains_key(&4));
        assert_eq!(st.bayes_totals().unwrap(), (1, 1));
        st.bayes_learn(&[1, 2, u64::MAX], true, -1).unwrap();
        assert_eq!(st.bayes_totals().unwrap(), (0, 1));
        assert!(!st.bayes_lookup(&[1]).unwrap().contains_key(&1));
    }

    #[test]
    fn junk_and_read_mail_become_training_candidates() {
        let (_d, st, ana) = store();
        let spam = st.put_blob(b"Subject: buy\r\n\r\nbuy\r\n").unwrap();
        let ham = st.put_blob(b"Subject: hi\r\n\r\nhi\r\n").unwrap();
        st.deliver_to_junk(ana, &spam, 20).unwrap();
        let inbox = st.mailbox(ana, "INBOX").unwrap().unwrap();
        st.append(inbox.id, &ham, 18, now() - 100_000, &["\\Seen".into()])
            .unwrap();
        let mut c = st.bayes_candidates(86_400, 10).unwrap();
        c.sort_by_key(|x| x.2);
        assert_eq!(
            c,
            vec![
                (ana, ham.to_string(), false, false),
                (ana, spam.to_string(), true, false)
            ]
        );
        st.set_bayes_trained(ana, &spam, true).unwrap();
        st.set_bayes_trained(ana, &ham, false).unwrap();
        assert!(st.bayes_candidates(86_400, 10).unwrap().is_empty());
        // Moved out of Junk into the inbox and read: learned again as ham.
        let junk = st.mailbox(ana, "Junk").unwrap().unwrap();
        st.append(inbox.id, &spam, 20, now() - 100_000, &["\\Seen".into()])
            .unwrap();
        st.conn()
            .execute("DELETE FROM messages WHERE mailbox_id = ?1", [junk.id])
            .unwrap();
        assert_eq!(
            st.bayes_candidates(86_400, 10).unwrap(),
            vec![(ana, spam.to_string(), false, true)]
        );
    }

    #[test]
    fn greylisting_asks_once() {
        let (_d, st, _) = store();
        assert!(!st.greylist_pass("k", 0, 3600, 86_400).unwrap());
        assert!(st.greylist_pass("k", 0, 3600, 86_400).unwrap());
        assert!(st.greylist_pass("k", 9999, 3600, 86_400).unwrap());
        assert!(!st.greylist_pass("other", 300, 3600, 86_400).unwrap());
        assert!(!st.greylist_pass("other", 300, 3600, 86_400).unwrap());
    }
}

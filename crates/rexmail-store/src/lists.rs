//! Mailing lists for announcements and newsletters: a list address on one
//! of the server's domains, owned by an account, its subscribers, and the
//! posts (campaigns) sent to them one message at a time.
//!
//! Links in list mail carry tokens: HMAC-SHA256 under a secret only this
//! server has, of the purpose and the subscriber's id, so a link works for
//! one subscriber and one thing, and can't be guessed or changed into
//! another. They are checked in constant time.

use crate::{Result, Store, StoreError, domain_of, normalize_address, now};
use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{OptionalExtension, Row, params};
use sha2::Sha256;

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE lists (
        id INTEGER PRIMARY KEY,
        address TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        owner_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        double_opt_in INTEGER NOT NULL DEFAULT 1,
        from_name TEXT NOT NULL DEFAULT '',
        footer TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
    );
    CREATE INDEX lists_owner ON lists(owner_id);
    CREATE TABLE list_subscribers (
        id INTEGER PRIMARY KEY,
        list_id INTEGER NOT NULL REFERENCES lists(id) ON DELETE CASCADE,
        address TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        confirmed_at INTEGER,
        source TEXT NOT NULL DEFAULT '',
        bounces INTEGER NOT NULL DEFAULT 0,
        confirm_sent_at INTEGER,
        UNIQUE(list_id, address)
    );
    CREATE TABLE list_campaigns (
        id INTEGER PRIMARY KEY,
        list_id INTEGER NOT NULL REFERENCES lists(id) ON DELETE CASCADE,
        subject TEXT NOT NULL,
        body_text TEXT NOT NULL,
        body_html TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        sent_at INTEGER,
        recipients INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX list_campaigns_list ON list_campaigns(list_id);
    CREATE TABLE list_sends (
        campaign_id INTEGER NOT NULL REFERENCES list_campaigns(id) ON DELETE CASCADE,
        subscriber_id INTEGER NOT NULL REFERENCES list_subscribers(id) ON DELETE CASCADE,
        list_id INTEGER NOT NULL,
        sent_at INTEGER,
        PRIMARY KEY(campaign_id, subscriber_id)
    );
    CREATE INDEX list_sends_sent ON list_sends(list_id, sent_at);
"#;

/// Bounces after which a subscriber gets no more mail.
pub const LIST_BOUNCE_LIMIT: i64 = 3;
/// Longest subject, name and other short texts.
pub const MAX_LIST_SUBJECT: usize = 300;
pub const MAX_LIST_TEXT: usize = 256 * 1024;
pub const MAX_LIST_HTML: usize = 512 * 1024;
/// A confirmation is sent again for the same address at most this often.
pub const CONFIRM_RESEND_AFTER: i64 = 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailingList {
    pub id: i64,
    pub address: String,
    pub name: String,
    pub description: String,
    pub owner_id: i64,
    pub owner: String,
    pub double_opt_in: bool,
    pub from_name: String,
    pub footer: String,
    pub created_at: i64,
    pub confirmed: i64,
    pub pending: i64,
    pub unsubscribed: i64,
    pub bounced: i64,
}

/// What can be set on a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSettings {
    pub name: String,
    pub description: String,
    pub double_opt_in: bool,
    pub from_name: String,
    pub footer: String,
}

impl Default for ListSettings {
    fn default() -> Self {
        ListSettings {
            name: String::new(),
            description: String::new(),
            double_opt_in: true,
            from_name: String::new(),
            footer: String::new(),
        }
    }
}

impl ListSettings {
    /// Tidies the settings and checks their sizes.
    pub fn validate(&mut self) -> Result<()> {
        let one_line = |s: &str| s.trim().replace(['\r', '\n'], " ");
        self.name = one_line(&self.name);
        self.from_name = one_line(&self.from_name);
        self.description = self.description.trim().to_owned();
        self.footer = self.footer.trim().to_owned();
        let too_long = |what: &str| Err(StoreError::Invalid(format!("the {what} is too long")));
        if self.name.chars().count() > 100 {
            return too_long("name");
        }
        if self.from_name.chars().count() > 100 {
            return too_long("sender name");
        }
        if self.description.chars().count() > 2000 {
            return too_long("description");
        }
        if self.footer.chars().count() > 2000 {
            return too_long("footer");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriberStatus {
    Pending,
    Confirmed,
    Unsubscribed,
    Bounced,
}

impl SubscriberStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Unsubscribed => "unsubscribed",
            Self::Bounced => "bounced",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Pending,
            Self::Confirmed,
            Self::Unsubscribed,
            Self::Bounced,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscriber {
    pub id: i64,
    pub list_id: i64,
    pub address: String,
    pub status: SubscriberStatus,
    pub created_at: i64,
    pub confirmed_at: Option<i64>,
    /// How they came: `form`, `import`.
    pub source: String,
    pub bounces: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Campaign {
    pub id: i64,
    pub list_id: i64,
    pub subject: String,
    pub body_text: String,
    pub body_html: String,
    /// `sending`, `sent` or `cancelled`.
    pub status: String,
    pub created_at: i64,
    pub sent_at: Option<i64>,
    pub recipients: i64,
    /// Messages made so far.
    pub sent: i64,
}

/// What became of a request to subscribe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscribeOutcome {
    /// A confirmation should go to this subscriber.
    Confirm(i64),
    /// Subscribed at once (the list doesn't ask for confirmation).
    Subscribed(i64),
    /// Nothing to do: already subscribed, a confirmation went out just
    /// now, the list is full, or the address bounced.
    Nothing,
}

/// What a token is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenPurpose {
    Confirm,
    Unsubscribe,
}

impl TokenPurpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Unsubscribe => "unsubscribe",
        }
    }
}

/// Where mail to an address of a list goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListTarget {
    /// The list itself: announce-only, nobody posts by mail.
    Post(i64),
    /// A subscriber's own unsubscribe address, with a good token.
    Unsubscribe(i64),
}

const LIST_COLUMNS: &str = "l.id, l.address, l.name, l.description, l.owner_id,
     (SELECT address FROM accounts WHERE id = l.owner_id), l.double_opt_in, l.from_name,
     l.footer, l.created_at,
     (SELECT COUNT(*) FROM list_subscribers s WHERE s.list_id = l.id AND s.status = 'confirmed'),
     (SELECT COUNT(*) FROM list_subscribers s WHERE s.list_id = l.id AND s.status = 'pending'),
     (SELECT COUNT(*) FROM list_subscribers s WHERE s.list_id = l.id AND s.status = 'unsubscribed'),
     (SELECT COUNT(*) FROM list_subscribers s WHERE s.list_id = l.id AND s.status = 'bounced')";

fn list_row(r: &Row<'_>) -> rusqlite::Result<MailingList> {
    Ok(MailingList {
        id: r.get(0)?,
        address: r.get(1)?,
        name: r.get(2)?,
        description: r.get(3)?,
        owner_id: r.get(4)?,
        owner: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        double_opt_in: r.get(6)?,
        from_name: r.get(7)?,
        footer: r.get(8)?,
        created_at: r.get(9)?,
        confirmed: r.get(10)?,
        pending: r.get(11)?,
        unsubscribed: r.get(12)?,
        bounced: r.get(13)?,
    })
}

const SUB_COLUMNS: &str = "id, list_id, address, status, created_at, confirmed_at, source, bounces";

fn sub_row(r: &Row<'_>) -> rusqlite::Result<Subscriber> {
    let status: String = r.get(3)?;
    Ok(Subscriber {
        id: r.get(0)?,
        list_id: r.get(1)?,
        address: r.get(2)?,
        status: SubscriberStatus::parse(&status).unwrap_or(SubscriberStatus::Pending),
        created_at: r.get(4)?,
        confirmed_at: r.get(5)?,
        source: r.get(6)?,
        bounces: r.get(7)?,
    })
}

const CAMPAIGN_COLUMNS: &str = "c.id, c.list_id, c.subject, c.body_text, c.body_html, c.status,
     c.created_at, c.sent_at, c.recipients,
     (SELECT COUNT(*) FROM list_sends s WHERE s.campaign_id = c.id AND s.sent_at IS NOT NULL)";

fn campaign_row(r: &Row<'_>) -> rusqlite::Result<Campaign> {
    Ok(Campaign {
        id: r.get(0)?,
        list_id: r.get(1)?,
        subject: r.get(2)?,
        body_text: r.get(3)?,
        body_html: r.get(4)?,
        status: r.get(5)?,
        created_at: r.get(6)?,
        sent_at: r.get(7)?,
        recipients: r.get(8)?,
        sent: r.get(9)?,
    })
}

type HmacSha256 = Hmac<Sha256>;

/// The local part and domain of a list's unsubscribe-by-mail address:
/// `<list>+unsub-<id>-<16 hex>`.
fn mailto_parts(local: &str) -> Option<(&str, i64, &str)> {
    let (list_local, rest) = local.rsplit_once("+unsub-")?;
    let (id, mac) = rest.split_once('-')?;
    Some((list_local, id.parse().ok()?, mac))
}

impl Store {
    /// The secret list tokens are made with, made the first time it is
    /// needed.
    fn list_secret(&self) -> Result<Vec<u8>> {
        const KEY: &str = "lists.token_secret";
        if let Some(s) = self.setting(KEY)?
            && let Ok(b) = hex::decode(&s)
            && b.len() == 32
        {
            return Ok(b);
        }
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| StoreError::Invalid(format!("no randomness: {e}")))?;
        // Two first uses at once must agree on one secret.
        self.conn().execute(
            "INSERT OR IGNORE INTO settings(key, value) VALUES (?1, ?2)",
            params![KEY, hex::encode(b)],
        )?;
        let s = self.setting(KEY)?.unwrap_or_default();
        hex::decode(s).map_err(|_| StoreError::Invalid("bad list secret".into()))
    }

    fn list_mac(&self, purpose: &str, id: i64) -> Result<HmacSha256> {
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(&self.list_secret()?)
            .expect("HMAC takes any key length");
        m.update(format!("rexmail-list:{purpose}:{id}").as_bytes());
        Ok(m)
    }

    /// A token for one subscriber and one purpose: `<id>-<hex HMAC>`.
    pub fn list_token(&self, subscriber_id: i64, purpose: TokenPurpose) -> Result<String> {
        let mac = self.list_mac(purpose.as_str(), subscriber_id)?;
        Ok(format!(
            "{subscriber_id}-{}",
            hex::encode(mac.finalize().into_bytes())
        ))
    }

    /// The subscriber a token is for, if it is good for `purpose`.
    pub fn check_list_token(&self, token: &str, purpose: TokenPurpose) -> Result<Option<i64>> {
        let Some((id, mac)) = token.trim().split_once('-') else {
            return Ok(None);
        };
        let (Ok(id), Ok(mac)) = (id.parse::<i64>(), hex::decode(mac)) else {
            return Ok(None);
        };
        let ok = self
            .list_mac(purpose.as_str(), id)?
            .verify_slice(&mac)
            .is_ok();
        Ok(ok.then_some(id))
    }

    /// The address a subscriber can mail to leave a list, for the mailto
    /// part of List-Unsubscribe.
    pub fn list_unsubscribe_address(
        &self,
        list_address: &str,
        subscriber_id: i64,
    ) -> Result<String> {
        let (local, domain) = list_address
            .rsplit_once('@')
            .ok_or_else(|| StoreError::Invalid("bad list address".into()))?;
        let mac = self
            .list_mac("mailto", subscriber_id)?
            .finalize()
            .into_bytes();
        Ok(format!(
            "{local}+unsub-{subscriber_id}-{}@{domain}",
            hex::encode(&mac[..8])
        ))
    }

    /// Whether mail to `address` is for a list: the list itself or a
    /// subscriber's unsubscribe address.
    pub fn list_target(&self, address: &str) -> Result<Option<ListTarget>> {
        let Ok(a) = normalize_address(address) else {
            return Ok(None);
        };
        let a = a.to_lowercase();
        if let Some(id) = self.list_id_by_address(&a)? {
            return Ok(Some(ListTarget::Post(id)));
        }
        let (local, domain) = a.rsplit_once('@').unwrap_or_default();
        let Some((list_local, sub, mac)) = mailto_parts(local) else {
            return Ok(None);
        };
        let Some(list_id) = self.list_id_by_address(&format!("{list_local}@{domain}"))? else {
            return Ok(None);
        };
        let Ok(mac) = hex::decode(mac) else {
            return Ok(None);
        };
        let good = mac.len() == 8
            && self
                .list_mac("mailto", sub)?
                .verify_truncated_left(&mac)
                .is_ok();
        let belongs = self.subscriber(sub)?.is_some_and(|s| s.list_id == list_id);
        Ok((good && belongs).then_some(ListTarget::Unsubscribe(sub)))
    }

    fn list_id_by_address(&self, address: &str) -> Result<Option<i64>> {
        Ok(self
            .conn()
            .query_row("SELECT id FROM lists WHERE address = ?1", [address], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Makes a list. The address must be free on a domain of this server.
    pub fn create_list(
        &self,
        owner_id: i64,
        address: &str,
        s: &ListSettings,
        max_per_account: usize,
    ) -> Result<MailingList> {
        let address = normalize_address(address)?.to_lowercase();
        let domain = domain_of(&address).to_owned();
        if self.real_domain(&domain)?.as_deref() != Some(domain.as_str()) {
            return Err(StoreError::Invalid(format!(
                "{domain} isn't a domain of this server"
            )));
        }
        if address.split('@').next().is_some_and(|l| l.contains('+')) {
            return Err(StoreError::Invalid(
                "a list address can't have a + in it".into(),
            ));
        }
        if self.owner_of(&address)?.is_some() || self.list_id_by_address(&address)?.is_some() {
            return Err(StoreError::Exists(format!("{address} is already in use")));
        }
        let n: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM lists WHERE owner_id = ?1",
            [owner_id],
            |r| r.get(0),
        )?;
        if n as usize >= max_per_account {
            return Err(StoreError::Invalid(format!(
                "an account can have {max_per_account} lists at most"
            )));
        }
        let id = {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO lists(address, name, description, owner_id, double_opt_in,
                     from_name, footer, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    address,
                    s.name,
                    s.description,
                    owner_id,
                    s.double_opt_in,
                    s.from_name,
                    s.footer,
                    now()
                ],
            )?;
            conn.last_insert_rowid()
        };
        self.mailing_list(id)?
            .ok_or_else(|| StoreError::NotFound("list".into()))
    }

    pub fn update_list(&self, id: i64, s: &ListSettings) -> Result<()> {
        self.conn().execute(
            "UPDATE lists SET name = ?2, description = ?3, double_opt_in = ?4,
                 from_name = ?5, footer = ?6 WHERE id = ?1",
            params![
                id,
                s.name,
                s.description,
                s.double_opt_in,
                s.from_name,
                s.footer
            ],
        )?;
        Ok(())
    }

    pub fn delete_list(&self, id: i64) -> Result<bool> {
        Ok(self
            .conn()
            .execute("DELETE FROM lists WHERE id = ?1", [id])?
            > 0)
    }

    pub fn mailing_list(&self, id: i64) -> Result<Option<MailingList>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {LIST_COLUMNS} FROM lists l WHERE l.id = ?1"),
                [id],
                list_row,
            )
            .optional()?)
    }

    pub fn mailing_list_by_address(&self, address: &str) -> Result<Option<MailingList>> {
        let Ok(a) = normalize_address(address) else {
            return Ok(None);
        };
        match self.list_id_by_address(&a.to_lowercase())? {
            Some(id) => self.mailing_list(id),
            None => Ok(None),
        }
    }

    /// The lists someone may manage: their own, and those in `domains`
    /// (every list when `all`).
    pub fn manageable_lists(
        &self,
        account_id: i64,
        domains: &[String],
        all: bool,
    ) -> Result<Vec<MailingList>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {LIST_COLUMNS} FROM lists l ORDER BY l.address"
        ))?;
        let rows = st.query_map([], list_row)?;
        let mut out = Vec::new();
        for l in rows {
            let l = l?;
            let d = domain_of(&l.address);
            if all || l.owner_id == account_id || domains.iter().any(|m| m.eq_ignore_ascii_case(d))
            {
                out.push(l);
            }
        }
        Ok(out)
    }

    pub fn subscriber(&self, id: i64) -> Result<Option<Subscriber>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {SUB_COLUMNS} FROM list_subscribers WHERE id = ?1"),
                [id],
                sub_row,
            )
            .optional()?)
    }

    /// A list's subscribers, newest first, those whose address has `text`
    /// in it and (when given) of one status.
    pub fn subscribers(
        &self,
        list_id: i64,
        text: &str,
        status: Option<SubscriberStatus>,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<Subscriber>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {SUB_COLUMNS} FROM list_subscribers
             WHERE list_id = ?1 AND instr(address, ?2) > 0 AND (?3 IS NULL OR status = ?3)
             ORDER BY id DESC LIMIT ?4 OFFSET ?5"
        ))?;
        let rows = st.query_map(
            params![
                list_id,
                text.trim().to_lowercase(),
                status.map(|s| s.as_str()),
                limit,
                offset
            ],
            sub_row,
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn list_size(&self, list_id: i64) -> Result<i64> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM list_subscribers WHERE list_id = ?1
             AND status IN ('pending', 'confirmed')",
            [list_id],
            |r| r.get(0),
        )?)
    }

    /// Someone asked to join through the public form. Unsubscribed people
    /// can come back, but bounced addresses can't, and the list must
    /// have room.
    pub fn request_subscription(
        &self,
        list_id: i64,
        address: &str,
        max_subscribers: usize,
    ) -> Result<SubscribeOutcome> {
        let Some(list) = self.mailing_list(list_id)? else {
            return Ok(SubscribeOutcome::Nothing);
        };
        let address = normalize_address(address)?.to_lowercase();
        let t = now();
        let existing = self
            .conn()
            .query_row(
                &format!(
                    "SELECT {SUB_COLUMNS}, confirm_sent_at FROM list_subscribers
                     WHERE list_id = ?1 AND address = ?2"
                ),
                params![list_id, address],
                |r| Ok((sub_row(r)?, r.get::<_, Option<i64>>(8)?)),
            )
            .optional()?;
        let (status, confirmed_at) = if list.double_opt_in {
            ("pending", None)
        } else {
            ("confirmed", Some(t))
        };
        let id = match existing {
            Some((s, sent)) => match s.status {
                SubscriberStatus::Confirmed | SubscriberStatus::Bounced => {
                    return Ok(SubscribeOutcome::Nothing);
                }
                SubscriberStatus::Pending
                    if sent.is_some_and(|at| t - at < CONFIRM_RESEND_AFTER) =>
                {
                    return Ok(SubscribeOutcome::Nothing);
                }
                _ => {
                    if self.list_size(list_id)? >= max_subscribers as i64
                        && s.status != SubscriberStatus::Pending
                    {
                        return Ok(SubscribeOutcome::Nothing);
                    }
                    self.conn().execute(
                        "UPDATE list_subscribers SET status = ?2, confirmed_at = ?3,
                             source = 'form' WHERE id = ?1",
                        params![s.id, status, confirmed_at],
                    )?;
                    s.id
                }
            },
            None => {
                if self.list_size(list_id)? >= max_subscribers as i64 {
                    return Ok(SubscribeOutcome::Nothing);
                }
                let conn = self.conn();
                conn.execute(
                    "INSERT INTO list_subscribers(list_id, address, status, created_at,
                         confirmed_at, source)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'form')",
                    params![list_id, address, status, t, confirmed_at],
                )?;
                conn.last_insert_rowid()
            }
        };
        Ok(if list.double_opt_in {
            SubscribeOutcome::Confirm(id)
        } else {
            SubscribeOutcome::Subscribed(id)
        })
    }

    /// Notes that a confirmation went to a subscriber just now.
    pub fn confirmation_sent(&self, subscriber_id: i64) -> Result<()> {
        self.conn().execute(
            "UPDATE list_subscribers SET confirm_sent_at = ?2 WHERE id = ?1",
            params![subscriber_id, now()],
        )?;
        Ok(())
    }

    /// Adds addresses the list's manager vouches for as confirmed. People
    /// who unsubscribed or bounced are left as they are. Returns how many
    /// were added and how many were skipped.
    pub fn import_subscribers(
        &self,
        list_id: i64,
        addresses: &[String],
        max_subscribers: usize,
    ) -> Result<(usize, usize)> {
        let mut size = self.list_size(list_id)?;
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let (mut added, mut skipped) = (0, 0);
        let t = now();
        for a in addresses {
            let Ok(a) = normalize_address(a) else {
                skipped += 1;
                continue;
            };
            let a = a.to_lowercase();
            let status: Option<String> = tx
                .query_row(
                    "SELECT status FROM list_subscribers WHERE list_id = ?1 AND address = ?2",
                    params![list_id, a],
                    |r| r.get(0),
                )
                .optional()?;
            match status.as_deref() {
                None if size < max_subscribers as i64 => {
                    tx.execute(
                        "INSERT INTO list_subscribers(list_id, address, status, created_at,
                             confirmed_at, source)
                         VALUES (?1, ?2, 'confirmed', ?3, ?3, 'import')",
                        params![list_id, a, t],
                    )?;
                    size += 1;
                    added += 1;
                }
                Some("pending") => {
                    tx.execute(
                        "UPDATE list_subscribers SET status = 'confirmed', confirmed_at = ?3,
                             source = 'import' WHERE list_id = ?1 AND address = ?2",
                        params![list_id, a, t],
                    )?;
                    added += 1;
                }
                _ => skipped += 1,
            }
        }
        tx.commit()?;
        Ok((added, skipped))
    }

    /// Confirms a pending subscriber. Returns the list, or `None` when
    /// there's nothing to confirm (unsubscribed, bounced or gone).
    pub fn confirm_subscriber(&self, subscriber_id: i64) -> Result<Option<MailingList>> {
        let Some(s) = self.subscriber(subscriber_id)? else {
            return Ok(None);
        };
        match s.status {
            SubscriberStatus::Pending => {
                self.conn().execute(
                    "UPDATE list_subscribers SET status = 'confirmed', confirmed_at = ?2
                     WHERE id = ?1",
                    params![subscriber_id, now()],
                )?;
            }
            SubscriberStatus::Confirmed => {}
            _ => return Ok(None),
        }
        self.mailing_list(s.list_id)
    }

    /// Takes a subscriber off their list. Returns the list.
    pub fn unsubscribe(&self, subscriber_id: i64) -> Result<Option<MailingList>> {
        let Some(s) = self.subscriber(subscriber_id)? else {
            return Ok(None);
        };
        if s.status != SubscriberStatus::Bounced {
            self.conn().execute(
                "UPDATE list_subscribers SET status = 'unsubscribed' WHERE id = ?1",
                [subscriber_id],
            )?;
        }
        // Posts still going out skip them.
        self.conn().execute(
            "DELETE FROM list_sends WHERE subscriber_id = ?1 AND sent_at IS NULL",
            [subscriber_id],
        )?;
        self.mailing_list(s.list_id)
    }

    pub fn remove_subscriber(&self, list_id: i64, subscriber_id: i64) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM list_subscribers WHERE id = ?1 AND list_id = ?2",
            params![subscriber_id, list_id],
        )? > 0)
    }

    /// The queue gave up on mail from `sender` to `recipient`. If the
    /// sender is a list, counts a bounce for that subscriber and stops
    /// mail to them after a few. Returns whether the sender is a list.
    pub fn record_list_bounce(&self, sender: &str, recipient: &str) -> Result<bool> {
        let Ok(sender) = normalize_address(sender) else {
            return Ok(false);
        };
        let Some(list_id) = self.list_id_by_address(&sender.to_lowercase())? else {
            return Ok(false);
        };
        let recipient = normalize_address(recipient)
            .map(|a| a.to_lowercase())
            .unwrap_or_default();
        self.conn().execute(
            "UPDATE list_subscribers SET bounces = bounces + 1,
                 status = CASE WHEN bounces + 1 >= ?3 THEN 'bounced' ELSE status END
             WHERE list_id = ?1 AND address = ?2",
            params![list_id, recipient, LIST_BOUNCE_LIMIT],
        )?;
        self.conn().execute(
            "DELETE FROM list_sends WHERE sent_at IS NULL AND subscriber_id IN
                 (SELECT id FROM list_subscribers WHERE list_id = ?1 AND address = ?2
                  AND status = 'bounced')",
            params![list_id, recipient],
        )?;
        Ok(true)
    }

    /// Starts a post: one message for each confirmed subscriber, made by
    /// the list runner as the pace allows.
    pub fn create_campaign(
        &self,
        list_id: i64,
        subject: &str,
        text: &str,
        html: &str,
    ) -> Result<Campaign> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO list_campaigns(list_id, subject, body_text, body_html, status, created_at)
             VALUES (?1, ?2, ?3, ?4, 'sending', ?5)",
            params![list_id, subject, text, html, now()],
        )?;
        let id = tx.last_insert_rowid();
        let n = tx.execute(
            "INSERT INTO list_sends(campaign_id, subscriber_id, list_id)
             SELECT ?1, id, list_id FROM list_subscribers
             WHERE list_id = ?2 AND status = 'confirmed'",
            params![id, list_id],
        )?;
        tx.execute(
            "UPDATE list_campaigns SET recipients = ?2 WHERE id = ?1",
            params![id, n as i64],
        )?;
        tx.commit()?;
        drop(conn);
        self.campaign(id)?
            .ok_or_else(|| StoreError::NotFound("post".into()))
    }

    pub fn campaign(&self, id: i64) -> Result<Option<Campaign>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {CAMPAIGN_COLUMNS} FROM list_campaigns c WHERE c.id = ?1"),
                [id],
                campaign_row,
            )
            .optional()?)
    }

    /// A list's posts, newest first.
    pub fn campaigns(&self, list_id: i64) -> Result<Vec<Campaign>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {CAMPAIGN_COLUMNS} FROM list_campaigns c WHERE c.list_id = ?1
             ORDER BY c.id DESC LIMIT 200"
        ))?;
        let rows = st.query_map([list_id], campaign_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Posts still going out, oldest first.
    pub fn sending_campaigns(&self) -> Result<Vec<Campaign>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {CAMPAIGN_COLUMNS} FROM list_campaigns c WHERE c.status = 'sending'
             ORDER BY c.id"
        ))?;
        let rows = st.query_map([], campaign_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Stops a post; what went out stays out.
    pub fn cancel_campaign(&self, id: i64) -> Result<bool> {
        let n = self.conn().execute(
            "UPDATE list_campaigns SET status = 'cancelled' WHERE id = ?1 AND status = 'sending'",
            [id],
        )?;
        self.conn().execute(
            "DELETE FROM list_sends WHERE campaign_id = ?1 AND sent_at IS NULL",
            [id],
        )?;
        Ok(n > 0)
    }

    /// Up to `n` subscribers a post still has to go to: id and address.
    pub fn campaign_batch(&self, campaign_id: i64, n: usize) -> Result<Vec<(i64, String)>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT s.id, s.address FROM list_sends x
             JOIN list_subscribers s ON s.id = x.subscriber_id
             WHERE x.campaign_id = ?1 AND x.sent_at IS NULL AND s.status = 'confirmed'
             ORDER BY s.id LIMIT ?2",
        )?;
        let rows = st.query_map(params![campaign_id, n as i64], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn mark_list_sent(&self, campaign_id: i64, subscriber_id: i64, at: i64) -> Result<()> {
        self.conn().execute(
            "UPDATE list_sends SET sent_at = ?3 WHERE campaign_id = ?1 AND subscriber_id = ?2",
            params![campaign_id, subscriber_id, at],
        )?;
        Ok(())
    }

    /// Marks a post sent when nobody is left to send it to. Returns
    /// whether it is done.
    pub fn finish_campaign_if_done(&self, campaign_id: i64) -> Result<bool> {
        let left: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM list_sends x JOIN list_subscribers s ON s.id = x.subscriber_id
             WHERE x.campaign_id = ?1 AND x.sent_at IS NULL AND s.status = 'confirmed'",
            [campaign_id],
            |r| r.get(0),
        )?;
        if left > 0 {
            return Ok(false);
        }
        self.conn().execute(
            "UPDATE list_campaigns SET status = 'sent', sent_at = ?2
             WHERE id = ?1 AND status = 'sending'",
            params![campaign_id, now()],
        )?;
        Ok(true)
    }

    /// Messages a list sent since `since`, for its hourly cap.
    pub fn list_sent_since(&self, list_id: i64, since: i64) -> Result<u64> {
        let n: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM list_sends WHERE list_id = ?1 AND sent_at >= ?2",
            params![list_id, since],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, Store, i64, MailingList) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.add_domain("x.org").unwrap();
        let ann = s.create_account("ann@x.org", "x").unwrap().id;
        let l = s
            .create_list(ann, "News@X.org", &ListSettings::default(), 5)
            .unwrap();
        (dir, s, ann, l)
    }

    #[test]
    fn list_addresses_must_be_free_and_ours() {
        let (_d, s, ann, l) = setup();
        assert_eq!(l.address, "news@x.org");
        assert_eq!(l.owner, "ann@x.org");
        assert!(l.double_opt_in);
        let st = ListSettings::default();
        for bad in ["news@x.org", "ann@x.org", "a@elsewhere.org", "a+b@x.org"] {
            assert!(s.create_list(ann, bad, &st, 5).is_err(), "{bad}");
        }
        s.add_alias("info@x.org", "ann@x.org").unwrap();
        assert!(s.create_list(ann, "info@x.org", &st, 5).is_err());
        s.create_list(ann, "two@x.org", &st, 2).unwrap();
        assert!(s.create_list(ann, "three@x.org", &st, 2).is_err());
        assert_eq!(s.manageable_lists(ann, &[], false).unwrap().len(), 2);
        let bob = s.create_account("bob@x.org", "x").unwrap().id;
        assert!(s.manageable_lists(bob, &[], false).unwrap().is_empty());
        assert_eq!(
            s.manageable_lists(bob, &["X.org".into()], false)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(s.manageable_lists(bob, &[], true).unwrap().len(), 2);
        assert!(s.delete_list(l.id).unwrap());
        assert!(s.mailing_list(l.id).unwrap().is_none());
    }

    #[test]
    fn tokens_are_bound_to_subscriber_and_purpose() {
        let (_d, s, _, l) = setup();
        let SubscribeOutcome::Confirm(id) = s.request_subscription(l.id, "a@y.org", 10).unwrap()
        else {
            panic!()
        };
        let t = s.list_token(id, TokenPurpose::Confirm).unwrap();
        assert_eq!(
            s.check_list_token(&t, TokenPurpose::Confirm).unwrap(),
            Some(id)
        );
        assert_eq!(
            s.check_list_token(&t, TokenPurpose::Unsubscribe).unwrap(),
            None
        );
        // Another subscriber's id with this MAC, a changed MAC, garbage.
        let other = t.replacen(&format!("{id}-"), &format!("{}-", id + 1), 1);
        assert_eq!(
            s.check_list_token(&other, TokenPurpose::Confirm).unwrap(),
            None
        );
        let mut changed = t.clone();
        let last = changed.pop().unwrap();
        changed.push(if last == '0' { '1' } else { '0' });
        assert_eq!(
            s.check_list_token(&changed, TokenPurpose::Confirm).unwrap(),
            None
        );
        for bad in ["", "x", "1-", "1-zz", "-1-00"] {
            assert_eq!(
                s.check_list_token(bad, TokenPurpose::Confirm).unwrap(),
                None
            );
        }
        // The same secret serves again: tokens stay good.
        assert_eq!(s.list_token(id, TokenPurpose::Confirm).unwrap(), t);

        // The unsubscribe-by-mail address.
        let mailto = s.list_unsubscribe_address(&l.address, id).unwrap();
        assert!(mailto.starts_with(&format!("news+unsub-{id}-")) && mailto.ends_with("@x.org"));
        assert_eq!(
            s.list_target(&mailto).unwrap(),
            Some(ListTarget::Unsubscribe(id))
        );
        assert_eq!(s.list_target(&mailto.replacen("-", "-9", 2)).unwrap(), None);
        assert_eq!(
            s.list_target("NEWS@x.org").unwrap(),
            Some(ListTarget::Post(l.id))
        );
        assert_eq!(s.list_target("ann@x.org").unwrap(), None);
    }

    #[test]
    fn subscribing_confirming_and_leaving() {
        let (_d, s, _, l) = setup();
        let out = s.request_subscription(l.id, "A@y.org", 10).unwrap();
        let SubscribeOutcome::Confirm(id) = out else {
            panic!("{out:?}")
        };
        s.confirmation_sent(id).unwrap();
        // Asking again right away sends nothing more.
        assert_eq!(
            s.request_subscription(l.id, "a@y.org", 10).unwrap(),
            SubscribeOutcome::Nothing
        );
        assert_eq!(s.mailing_list(l.id).unwrap().unwrap().pending, 1);
        assert!(s.confirm_subscriber(id).unwrap().is_some());
        let sub = s.subscriber(id).unwrap().unwrap();
        assert_eq!(sub.status, SubscriberStatus::Confirmed);
        assert_eq!(sub.address, "a@y.org");
        assert!(sub.confirmed_at.is_some());
        assert_eq!(
            s.request_subscription(l.id, "a@y.org", 10).unwrap(),
            SubscribeOutcome::Nothing
        );
        s.unsubscribe(id).unwrap();
        assert_eq!(
            s.subscriber(id).unwrap().unwrap().status,
            SubscriberStatus::Unsubscribed
        );
        assert!(
            s.confirm_subscriber(id).unwrap().is_none(),
            "no way back by an old link"
        );
        // Coming back through the form asks for confirmation again.
        assert_eq!(
            s.request_subscription(l.id, "a@y.org", 10).unwrap(),
            SubscribeOutcome::Confirm(id)
        );
        // A full list takes nobody new.
        assert_eq!(
            s.request_subscription(l.id, "b@y.org", 1).unwrap(),
            SubscribeOutcome::Nothing
        );
        // Single opt-in lists subscribe at once.
        let st = ListSettings {
            double_opt_in: false,
            ..Default::default()
        };
        s.update_list(l.id, &st).unwrap();
        assert!(matches!(
            s.request_subscription(l.id, "c@y.org", 10).unwrap(),
            SubscribeOutcome::Subscribed(_)
        ));
    }

    #[test]
    fn imports_respect_people_who_left() {
        let (_d, s, _, l) = setup();
        let SubscribeOutcome::Confirm(left) =
            s.request_subscription(l.id, "gone@y.org", 10).unwrap()
        else {
            panic!()
        };
        s.unsubscribe(left).unwrap();
        let list: Vec<String> = [
            "a@y.org",
            "B@y.org",
            "gone@y.org",
            "not an address",
            "a@y.org",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(s.import_subscribers(l.id, &list, 100).unwrap(), (2, 3));
        let l2 = s.mailing_list(l.id).unwrap().unwrap();
        assert_eq!((l2.confirmed, l2.unsubscribed), (2, 1));
        assert_eq!(
            s.subscribers(l.id, "b@", None, 10, 0).unwrap()[0].source,
            "import"
        );
        assert_eq!(
            s.subscribers(l.id, "", Some(SubscriberStatus::Unsubscribed), 10, 0)
                .unwrap()
                .len(),
            1
        );
        // The cap counts.
        assert_eq!(
            s.import_subscribers(l.id, &["c@y.org".into()], 2).unwrap(),
            (0, 1)
        );
    }

    #[test]
    fn campaigns_go_to_confirmed_subscribers_and_bounces_stop_them() {
        let (_d, s, _, l) = setup();
        let list: Vec<String> = ["a@y.org", "b@y.org", "c@y.org"].map(String::from).to_vec();
        s.import_subscribers(l.id, &list, 100).unwrap();
        s.request_subscription(l.id, "pending@y.org", 100).unwrap();
        let c = s.create_campaign(l.id, "Hi", "Hello", "").unwrap();
        assert_eq!((c.recipients, c.sent, c.status.as_str()), (3, 0, "sending"));
        let batch = s.campaign_batch(c.id, 2).unwrap();
        assert_eq!(batch.len(), 2);
        for (id, _) in &batch {
            s.mark_list_sent(c.id, *id, now()).unwrap();
        }
        assert_eq!(s.list_sent_since(l.id, now() - 10).unwrap(), 2);
        assert!(!s.finish_campaign_if_done(c.id).unwrap());
        // Mail to c@ fails three times: c@ bounced, and gets nothing more.
        assert!(!s.record_list_bounce("ann@x.org", "c@y.org").unwrap());
        for _ in 0..3 {
            assert!(s.record_list_bounce("news@x.org", "C@y.org").unwrap());
        }
        let c_sub = &s.subscribers(l.id, "c@", None, 10, 0).unwrap()[0];
        assert_eq!(
            (c_sub.status, c_sub.bounces),
            (SubscriberStatus::Bounced, 3)
        );
        assert!(s.campaign_batch(c.id, 10).unwrap().is_empty());
        assert!(s.finish_campaign_if_done(c.id).unwrap());
        let c = s.campaign(c.id).unwrap().unwrap();
        assert_eq!((c.status.as_str(), c.sent), ("sent", 2));
        assert!(c.sent_at.is_some());
        // Bounced addresses can't sign up again by themselves.
        assert_eq!(
            s.request_subscription(l.id, "c@y.org", 100).unwrap(),
            SubscribeOutcome::Nothing
        );
        // A cancelled post sends nothing more.
        let c2 = s.create_campaign(l.id, "Again", "x", "").unwrap();
        assert!(s.cancel_campaign(c2.id).unwrap());
        assert!(s.campaign_batch(c2.id, 10).unwrap().is_empty());
        assert_eq!(s.campaigns(l.id).unwrap().len(), 2);
        assert!(s.sending_campaigns().unwrap().is_empty());
    }
}

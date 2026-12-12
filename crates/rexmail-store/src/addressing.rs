//! How addresses find their way to accounts beyond plain addresses and
//! aliases: catch-alls, tagged addresses (`name+tag@`), alias domains,
//! temporary aliases, recipient maps, BCC maps, send-as grants and
//! domain footers.
//!
//! Every one of these is off until an admin, or for temporary aliases
//! the account itself, turns it on. A fresh domain has no catch-all,
//! refuses tagged addresses it doesn't know, adds no footer and copies
//! nothing anywhere.

use crate::{Result, Store, StoreError, domain_of, normalize_address, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE domain_options (
        domain TEXT PRIMARY KEY REFERENCES domains(name) ON DELETE CASCADE,
        catch_all INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
        plus_mode TEXT NOT NULL DEFAULT 'off',
        footer_on INTEGER NOT NULL DEFAULT 0,
        footer_text TEXT NOT NULL DEFAULT '',
        footer_html TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE alias_domains (
        name TEXT PRIMARY KEY,
        target TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE,
        created_at INTEGER NOT NULL
    );
    ALTER TABLE aliases ADD COLUMN expires_at INTEGER;
    ALTER TABLE aliases ADD COLUMN note TEXT NOT NULL DEFAULT '';
    ALTER TABLE aliases ADD COLUMN created_by INTEGER;
    CREATE TABLE send_as (
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        address TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (account_id, address)
    );
    CREATE TABLE bcc_maps (
        id INTEGER PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind IN ('sender', 'recipient')),
        pattern TEXT NOT NULL,
        bcc TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL,
        UNIQUE (kind, pattern, bcc)
    );
    CREATE TABLE recipient_maps (
        original TEXT PRIMARY KEY,
        target TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
"#;

/// Most temporary aliases one account may hold at once.
pub const MAX_TEMPORARY_ALIASES: usize = 50;
/// Longest a temporary alias may live.
pub const MAX_TEMPORARY_DAYS: i64 = 366;
const MAX_BCC_MAPS: usize = 500;
const MAX_RECIPIENT_MAPS: usize = 2000;
const MAX_FOOTER: usize = 8 * 1024;

/// What a domain does with `name+tag@domain` when only `name` exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlusMode {
    /// Tagged addresses are unknown addresses, refused like any other.
    #[default]
    Off,
    /// Delivered to the inbox like the plain address.
    Inbox,
    /// Filed in a folder named after the tag, made when missing.
    Folder,
    /// Delivered with `[tag]` in front of the subject.
    Subject,
}

impl PlusMode {
    pub fn as_str(self) -> &'static str {
        match self {
            PlusMode::Off => "off",
            PlusMode::Inbox => "inbox",
            PlusMode::Folder => "folder",
            PlusMode::Subject => "subject",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "off" => PlusMode::Off,
            "inbox" => PlusMode::Inbox,
            "folder" => PlusMode::Folder,
            "subject" => PlusMode::Subject,
            other => {
                return Err(StoreError::Invalid(format!(
                    "{other:?} is not a way to handle tagged addresses"
                )));
            }
        })
    }
}

/// A domain's address options, all off by default.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DomainOptions {
    pub domain: String,
    /// The account that gets mail for addresses nobody has, if any.
    pub catch_all: Option<String>,
    pub plus_mode: PlusMode,
    pub footer_on: bool,
    pub footer_text: String,
    pub footer_html: String,
}

/// Where an incoming address leads, with the tag it carried when the
/// domain accepts tagged addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub account_id: i64,
    pub tag: Option<String>,
    pub plus_mode: PlusMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasDomain {
    pub name: String,
    pub target: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporaryAlias {
    pub address: String,
    pub target: String,
    pub note: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendAsGrant {
    pub account: String,
    pub address: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BccKind {
    /// Copies mail that an account on this server sends.
    Sender,
    /// Copies mail that arrives for an account on this server.
    Recipient,
}

impl BccKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BccKind::Sender => "sender",
            BccKind::Recipient => "recipient",
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "sender" => Ok(BccKind::Sender),
            "recipient" => Ok(BccKind::Recipient),
            o => Err(StoreError::Invalid(format!(
                "{o:?} is not sender or recipient"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BccMap {
    pub id: i64,
    pub kind: BccKind,
    /// An address, or `@domain` for every address there.
    pub pattern: String,
    pub bcc: String,
    pub active: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientMap {
    pub original: String,
    pub target: String,
    pub created_at: i64,
}

/// Reads an address or `@domain`.
fn parse_pattern(s: &str) -> Result<String> {
    let s = s.trim().to_lowercase();
    if let Some(d) = s.strip_prefix('@') {
        if d.is_empty() || !d.contains('.') || d.contains('@') {
            return Err(StoreError::Invalid(format!("{s:?} is not a domain")));
        }
        return Ok(s);
    }
    normalize_address(&s)
}

/// Folder names made from tags keep to letters, digits and `.-_`.
pub fn tag_folder(tag: &str) -> Option<String> {
    let t: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    let t = t.trim_matches('.').to_owned();
    (!t.is_empty()).then_some(t)
}

impl Store {
    // ----- domain options -----

    pub fn domain_options(&self, domain: &str) -> Result<DomainOptions> {
        let domain = domain.to_lowercase();
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT a.address, o.plus_mode, o.footer_on, o.footer_text, o.footer_html
                 FROM domain_options o LEFT JOIN accounts a ON a.id = o.catch_all
                 WHERE o.domain = ?1",
                [&domain],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)? != 0,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        Ok(match row {
            None => DomainOptions {
                domain,
                ..Default::default()
            },
            Some((catch_all, mode, footer_on, footer_text, footer_html)) => DomainOptions {
                domain,
                catch_all,
                plus_mode: PlusMode::parse(&mode).unwrap_or_default(),
                footer_on,
                footer_text,
                footer_html,
            },
        })
    }

    /// Saves a domain's options. The catch-all account must be on the
    /// same domain, so a catch-all never sends one company's stray mail
    /// to another's mailbox.
    pub fn set_domain_options(&self, o: &DomainOptions) -> Result<()> {
        let domain = o.domain.to_lowercase();
        if !self.is_local_domain(&domain)? {
            return Err(StoreError::NotFound(domain));
        }
        let catch_all = match o.catch_all.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(addr) => {
                let acc = self
                    .account_by_address(addr)?
                    .ok_or_else(|| StoreError::NotFound(addr.to_owned()))?;
                if domain_of(&acc.address) != domain {
                    return Err(StoreError::Invalid(format!(
                        "the catch-all must be an account on {domain}"
                    )));
                }
                Some(acc.id)
            }
        };
        if o.footer_text.len() > MAX_FOOTER || o.footer_html.len() > MAX_FOOTER {
            return Err(StoreError::Invalid("the footer is too long".into()));
        }
        if o.footer_on && o.footer_text.trim().is_empty() {
            return Err(StoreError::Invalid(
                "write the footer's text before turning it on".into(),
            ));
        }
        self.conn().execute(
            "INSERT INTO domain_options(domain, catch_all, plus_mode, footer_on, footer_text, footer_html)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(domain) DO UPDATE SET catch_all = ?2, plus_mode = ?3,
                footer_on = ?4, footer_text = ?5, footer_html = ?6",
            params![
                domain,
                catch_all,
                o.plus_mode.as_str(),
                o.footer_on as i64,
                o.footer_text,
                o.footer_html
            ],
        )?;
        Ok(())
    }

    // ----- alias domains -----

    pub fn alias_domains(&self) -> Result<Vec<AliasDomain>> {
        let conn = self.conn();
        let mut st =
            conn.prepare("SELECT name, target, created_at FROM alias_domains ORDER BY name")?;
        let rows = st.query_map([], |r| {
            Ok(AliasDomain {
                name: r.get(0)?,
                target: r.get(1)?,
                created_at: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Makes every address at `name` reach the same address at `target`.
    pub fn add_alias_domain(&self, name: &str, target: &str) -> Result<()> {
        let name = name.trim().trim_end_matches('.').to_lowercase();
        let target = target.trim().to_lowercase();
        if name.is_empty() || !name.contains('.') || name.contains('@') || name.contains(' ') {
            return Err(StoreError::Invalid(format!("{name:?} is not a domain")));
        }
        if self.is_local_domain(&name)? {
            return Err(StoreError::Exists(name));
        }
        if !self.is_local_domain(&target)? {
            return Err(StoreError::NotFound(target));
        }
        let r = self.conn().execute(
            "INSERT INTO alias_domains(name, target, created_at) VALUES (?1, ?2, ?3)",
            params![name, target, now()],
        );
        match r {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::Exists(name))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn delete_alias_domain(&self, name: &str) -> Result<()> {
        let n = self.conn().execute(
            "DELETE FROM alias_domains WHERE name = ?1",
            [name.trim().to_lowercase()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(name.to_owned()));
        }
        Ok(())
    }

    /// The real domain behind `domain`: itself, or the domain an alias
    /// domain points at.
    pub fn real_domain(&self, domain: &str) -> Result<Option<String>> {
        let domain = domain.to_lowercase();
        if self.is_local_domain(&domain)? {
            return Ok(Some(domain));
        }
        Ok(self
            .conn()
            .query_row(
                "SELECT target FROM alias_domains WHERE name = ?1",
                [&domain],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// True when this server takes mail for `domain`, alias domains
    /// included.
    pub fn accepts_domain(&self, domain: &str) -> Result<bool> {
        Ok(self.real_domain(domain)?.is_some())
    }

    /// The address with an alias domain swapped for its real domain.
    fn unalias(&self, address: &str) -> Result<String> {
        let d = domain_of(address);
        match self.real_domain(d)? {
            Some(real) if real != d => {
                let local = &address[..address.len() - d.len() - 1];
                Ok(format!("{local}@{real}"))
            }
            _ => Ok(address.to_owned()),
        }
    }

    // ----- resolving -----

    /// The account that owns `address` itself: its own address, a live
    /// alias, or either through an alias domain. Catch-alls, tags and
    /// recipient maps don't count, since they only route mail in.
    pub fn owner_of(&self, address: &str) -> Result<Option<i64>> {
        let Ok(address) = normalize_address(address) else {
            return Ok(None);
        };
        let address = self.unalias(&address)?;
        self.exact_owner(&address)
    }

    fn exact_owner(&self, address: &str) -> Result<Option<i64>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id FROM accounts WHERE address = ?1
                 UNION ALL SELECT account_id FROM aliases WHERE address = ?1
                    AND (expires_at IS NULL OR expires_at > ?2)
                 LIMIT 1",
                params![address, now()],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Where mail for `address` goes, in this order: a recipient map, the
    /// address or alias itself (through an alias domain too), the
    /// address without its tag when the domain takes tags, then the
    /// domain's catch-all.
    pub fn resolve_detail(&self, address: &str) -> Result<Option<Resolved>> {
        let Ok(mut address) = normalize_address(address) else {
            return Ok(None);
        };
        address = self.unalias(&address)?;
        let mapped: Option<String> = self
            .conn()
            .query_row(
                "SELECT target FROM recipient_maps WHERE original = ?1",
                [&address],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(t) = mapped {
            address = self.unalias(&t)?;
        }
        let found = |account_id| Resolved {
            account_id,
            tag: None,
            plus_mode: PlusMode::Off,
        };
        if let Some(id) = self.exact_owner(&address)? {
            return Ok(Some(found(id)));
        }
        let domain = domain_of(&address).to_owned();
        let opts = self.domain_options(&domain)?;
        let local = &address[..address.len() - domain.len() - 1];
        if opts.plus_mode != PlusMode::Off
            && let Some((base, tag)) = local.split_once('+')
            && !base.is_empty()
            && !tag.is_empty()
            && let Some(id) = self.exact_owner(&format!("{base}@{domain}"))?
        {
            return Ok(Some(Resolved {
                account_id: id,
                tag: Some(tag.to_owned()),
                plus_mode: opts.plus_mode,
            }));
        }
        if opts.catch_all.is_some() {
            let id: Option<i64> = self
                .conn()
                .query_row(
                    "SELECT a.id FROM domain_options o JOIN accounts a ON a.id = o.catch_all
                     WHERE o.domain = ?1 AND a.disabled = 0",
                    [&domain],
                    |r| r.get(0),
                )
                .optional()?;
            return Ok(id.map(found));
        }
        Ok(None)
    }

    // ----- temporary aliases -----

    /// Adds an alias that stops working at `expires_at`. `created_by` is
    /// the account that asked, for its own list.
    pub fn add_temporary_alias(
        &self,
        alias: &str,
        account_id: i64,
        expires_at: i64,
        note: &str,
    ) -> Result<()> {
        let alias = normalize_address(alias)?;
        if !self.is_local_domain(domain_of(&alias))? {
            return Err(StoreError::Invalid(format!(
                "domain {} is not configured",
                domain_of(&alias)
            )));
        }
        let t = now();
        if expires_at <= t || expires_at > t + MAX_TEMPORARY_DAYS * 86_400 {
            return Err(StoreError::Invalid(format!(
                "a temporary alias lasts between a minute and {MAX_TEMPORARY_DAYS} days"
            )));
        }
        let note: String = note.trim().chars().take(200).collect();
        self.sweep_aliases()?;
        if self.temporary_aliases(account_id)?.len() >= MAX_TEMPORARY_ALIASES {
            return Err(StoreError::Invalid(format!(
                "an account may keep at most {MAX_TEMPORARY_ALIASES} temporary aliases"
            )));
        }
        if self.exact_owner(&alias)?.is_some() {
            return Err(StoreError::Exists(alias));
        }
        let r = self.conn().execute(
            "INSERT INTO aliases(address, account_id, expires_at, note, created_by)
             VALUES (?1, ?2, ?3, ?4, ?2)",
            params![alias, account_id, expires_at, note],
        );
        match r {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::Exists(alias))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// An account's temporary aliases, soonest to end first.
    pub fn temporary_aliases(&self, account_id: i64) -> Result<Vec<TemporaryAlias>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT x.address, a.address, x.note, x.expires_at FROM aliases x
             JOIN accounts a ON a.id = x.account_id
             WHERE x.account_id = ?1 AND x.expires_at IS NOT NULL AND x.expires_at > ?2
             ORDER BY x.expires_at, x.address",
        )?;
        let rows = st.query_map(params![account_id, now()], |r| {
            Ok(TemporaryAlias {
                address: r.get(0)?,
                target: r.get(1)?,
                note: r.get(2)?,
                expires_at: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Ends one of an account's temporary aliases now.
    pub fn delete_temporary_alias(&self, account_id: i64, alias: &str) -> Result<()> {
        let alias = normalize_address(alias)?;
        let n = self.conn().execute(
            "DELETE FROM aliases WHERE address = ?1 AND account_id = ?2
             AND expires_at IS NOT NULL",
            params![alias, account_id],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(alias));
        }
        Ok(())
    }

    /// Drops aliases whose time is up. Returns how many went.
    pub fn sweep_aliases(&self) -> Result<usize> {
        Ok(self.conn().execute(
            "DELETE FROM aliases WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            [now()],
        )?)
    }

    // ----- send as -----

    /// Lets an account send as an address it doesn't receive at: a
    /// shared address such as `info@`, or another account's address.
    pub fn grant_send_as(&self, account_id: i64, address: &str) -> Result<()> {
        let address = normalize_address(address)?;
        if !self.accepts_domain(domain_of(&address))? {
            return Err(StoreError::Invalid(format!(
                "{} is not a domain on this server",
                domain_of(&address)
            )));
        }
        if self.owner_of(&address)? == Some(account_id) {
            return Err(StoreError::Invalid(
                "the account already sends as that address".into(),
            ));
        }
        let r = self.conn().execute(
            "INSERT INTO send_as(account_id, address, created_at) VALUES (?1, ?2, ?3)",
            params![account_id, address, now()],
        );
        match r {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::Exists(address))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn revoke_send_as(&self, account_id: i64, address: &str) -> Result<()> {
        let address = normalize_address(address)?;
        let n = self.conn().execute(
            "DELETE FROM send_as WHERE account_id = ?1 AND address = ?2",
            params![account_id, address],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(address));
        }
        Ok(())
    }

    /// Every grant, or one account's.
    pub fn send_as_grants(&self, account_id: Option<i64>) -> Result<Vec<SendAsGrant>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT a.address, s.address, s.created_at FROM send_as s
             JOIN accounts a ON a.id = s.account_id
             WHERE ?1 IS NULL OR s.account_id = ?1
             ORDER BY a.address, s.address",
        )?;
        let rows = st.query_map([account_id], |r| {
            Ok(SendAsGrant {
                account: r.get(0)?,
                address: r.get(1)?,
                created_at: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub(crate) fn has_send_as(&self, account_id: i64, address: &str) -> Result<bool> {
        let Ok(address) = normalize_address(address) else {
            return Ok(false);
        };
        let address = self.unalias(&address)?;
        Ok(self
            .conn()
            .query_row(
                "SELECT 1 FROM send_as WHERE account_id = ?1 AND address = ?2",
                params![account_id, address],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    // ----- BCC maps -----

    pub fn bcc_maps(&self) -> Result<Vec<BccMap>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, kind, pattern, bcc, active, created_at FROM bcc_maps
             ORDER BY kind, pattern, bcc",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)? != 0,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, kind, pattern, bcc, active, created_at) = row?;
            out.push(BccMap {
                id,
                kind: BccKind::parse(&kind)?,
                pattern,
                bcc,
                active,
                created_at,
            });
        }
        Ok(out)
    }

    /// Adds a BCC map. The pattern must be on this server, since a map
    /// only ever copies this server's own mail.
    pub fn add_bcc_map(&self, kind: BccKind, pattern: &str, bcc: &str) -> Result<i64> {
        let pattern = parse_pattern(pattern)?;
        let bcc = normalize_address(bcc)?;
        let d = pattern.rsplit('@').next().unwrap_or_default();
        if !self.accepts_domain(d)? {
            return Err(StoreError::Invalid(format!(
                "{d} is not a domain on this server"
            )));
        }
        if pattern == bcc {
            return Err(StoreError::Invalid(
                "a map can't copy an address to itself".into(),
            ));
        }
        if self.bcc_maps()?.len() >= MAX_BCC_MAPS {
            return Err(StoreError::Invalid(format!(
                "the server keeps at most {MAX_BCC_MAPS} BCC maps"
            )));
        }
        let conn = self.conn();
        let r = conn.execute(
            "INSERT INTO bcc_maps(kind, pattern, bcc, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![kind.as_str(), pattern, bcc, now()],
        );
        match r {
            Ok(_) => Ok(conn.last_insert_rowid()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::Invalid("that map is already there".into()))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn set_bcc_map_active(&self, id: i64, active: bool) -> Result<()> {
        let n = self.conn().execute(
            "UPDATE bcc_maps SET active = ?2 WHERE id = ?1",
            params![id, active as i64],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("BCC map {id}")));
        }
        Ok(())
    }

    pub fn delete_bcc_map(&self, id: i64) -> Result<BccMap> {
        let m = self
            .bcc_maps()?
            .into_iter()
            .find(|m| m.id == id)
            .ok_or_else(|| StoreError::NotFound(format!("BCC map {id}")))?;
        self.conn()
            .execute("DELETE FROM bcc_maps WHERE id = ?1", [id])?;
        Ok(m)
    }

    /// The addresses that get a copy of mail matching `address`, from
    /// active maps of `kind` naming the address or its domain.
    pub fn bcc_for(&self, kind: BccKind, address: &str) -> Result<Vec<String>> {
        let Ok(address) = normalize_address(address) else {
            return Ok(Vec::new());
        };
        let address = self.unalias(&address)?;
        let domain = format!("@{}", domain_of(&address));
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT DISTINCT bcc FROM bcc_maps WHERE kind = ?1 AND active = 1
             AND pattern IN (?2, ?3) ORDER BY bcc",
        )?;
        let rows = st.query_map(params![kind.as_str(), address, domain], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ----- recipient maps -----

    pub fn recipient_maps(&self) -> Result<Vec<RecipientMap>> {
        let conn = self.conn();
        let mut st = conn
            .prepare("SELECT original, target, created_at FROM recipient_maps ORDER BY original")?;
        let rows = st.query_map([], |r| {
            Ok(RecipientMap {
                original: r.get(0)?,
                target: r.get(1)?,
                created_at: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Sends mail for `original` to `target` instead. Both are on this
    /// server and the target must already reach an account; a map
    /// never sends mail away.
    pub fn add_recipient_map(&self, original: &str, target: &str) -> Result<()> {
        let original = normalize_address(original)?;
        let target = normalize_address(target)?;
        if !self.accepts_domain(domain_of(&original))? {
            return Err(StoreError::Invalid(format!(
                "{} is not a domain on this server",
                domain_of(&original)
            )));
        }
        if original == target {
            return Err(StoreError::Invalid(
                "an address can't be mapped to itself".into(),
            ));
        }
        if self.owner_of(&target)?.is_none() {
            return Err(StoreError::Invalid(format!(
                "{target} doesn't reach an account on this server"
            )));
        }
        if self.recipient_maps()?.len() >= MAX_RECIPIENT_MAPS {
            return Err(StoreError::Invalid(format!(
                "the server keeps at most {MAX_RECIPIENT_MAPS} recipient maps"
            )));
        }
        let r = self.conn().execute(
            "INSERT INTO recipient_maps(original, target, created_at) VALUES (?1, ?2, ?3)",
            params![original, target, now()],
        );
        match r {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::Exists(original))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn delete_recipient_map(&self, original: &str) -> Result<()> {
        let original = normalize_address(original)?;
        let n = self.conn().execute(
            "DELETE FROM recipient_maps WHERE original = ?1",
            [&original],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(original));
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
        s.add_domain("example.com").unwrap();
        s.add_domain("example.org").unwrap();
        s.create_account("ana@example.com", "x").unwrap();
        s.create_account("bob@example.com", "x").unwrap();
        s.create_account("eve@example.org", "x").unwrap();
        (dir, s)
    }

    fn id(s: &Store, a: &str) -> i64 {
        s.account_by_address(a).unwrap().unwrap().id
    }

    #[test]
    fn everything_is_off_on_a_new_domain() {
        let (_d, s) = store();
        let o = s.domain_options("example.com").unwrap();
        assert_eq!(o.catch_all, None);
        assert_eq!(o.plus_mode, PlusMode::Off);
        assert!(!o.footer_on);
        assert_eq!(s.resolve_detail("nobody@example.com").unwrap(), None);
        assert_eq!(s.resolve_detail("ana+news@example.com").unwrap(), None);
        assert!(
            s.bcc_for(BccKind::Sender, "ana@example.com")
                .unwrap()
                .is_empty()
        );
        assert!(
            s.bcc_for(BccKind::Recipient, "ana@example.com")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn catch_all_tags_and_alias_domains() {
        let (_d, s) = store();
        let ana = id(&s, "ana@example.com");
        let mut o = s.domain_options("example.com").unwrap();
        o.plus_mode = PlusMode::Folder;
        s.set_domain_options(&o).unwrap();
        let r = s.resolve_detail("ana+News@example.com").unwrap().unwrap();
        assert_eq!((r.account_id, r.tag.as_deref()), (ana, Some("news")));
        assert_eq!(s.resolve_detail("nobody@example.com").unwrap(), None);

        // The catch-all must live on the same domain.
        o.catch_all = Some("eve@example.org".into());
        assert!(s.set_domain_options(&o).is_err());
        o.catch_all = Some("bob@example.com".into());
        s.set_domain_options(&o).unwrap();
        let bob = id(&s, "bob@example.com");
        assert_eq!(
            s.resolve_detail("nobody@example.com")
                .unwrap()
                .unwrap()
                .account_id,
            bob
        );
        // Real addresses still go to their owners, and a catch-all
        // never lets anyone send as a stray address.
        assert_eq!(
            s.resolve_detail("ana@example.com")
                .unwrap()
                .unwrap()
                .account_id,
            ana
        );
        assert_eq!(s.owner_of("nobody@example.com").unwrap(), None);
        assert!(!s.may_send_as(bob, "nobody@example.com").unwrap());

        s.add_alias_domain("example.net", "example.com").unwrap();
        assert!(s.accepts_domain("example.net").unwrap());
        assert!(!s.is_local_domain("example.net").unwrap());
        assert_eq!(s.owner_of("ANA@example.net").unwrap(), Some(ana));
        assert!(s.may_send_as(ana, "ana@example.net").unwrap());
        assert!(s.add_alias_domain("example.org", "example.com").is_err());
        s.delete_alias_domain("example.net").unwrap();
        assert_eq!(s.owner_of("ana@example.net").unwrap(), None);
    }

    #[test]
    fn temporary_aliases_end() {
        let (_d, s) = store();
        let ana = id(&s, "ana@example.com");
        s.add_temporary_alias("shop-1@example.com", ana, now() + 3600, "a shop")
            .unwrap();
        assert_eq!(s.owner_of("shop-1@example.com").unwrap(), Some(ana));
        assert!(
            s.add_temporary_alias("bob@example.com", ana, now() + 3600, "")
                .is_err()
        );
        assert!(
            s.add_temporary_alias("x@example.com", ana, now() + 400 * 86_400, "")
                .is_err()
        );
        s.conn()
            .execute(
                "UPDATE aliases SET expires_at = 1 WHERE address = 'shop-1@example.com'",
                [],
            )
            .unwrap();
        assert_eq!(s.owner_of("shop-1@example.com").unwrap(), None);
        assert!(s.temporary_aliases(ana).unwrap().is_empty());
        assert!(
            !s.account_addresses(ana)
                .unwrap()
                .contains(&"shop-1@example.com".into())
        );
        assert_eq!(s.sweep_aliases().unwrap(), 1);
    }

    #[test]
    fn send_as_bcc_and_recipient_maps() {
        let (_d, s) = store();
        let ana = id(&s, "ana@example.com");
        let bob = id(&s, "bob@example.com");
        assert!(!s.may_send_as(bob, "info@example.com").unwrap());
        s.grant_send_as(bob, "info@example.com").unwrap();
        assert!(s.may_send_as(bob, "info@example.com").unwrap());
        assert!(!s.may_send_as(ana, "info@example.com").unwrap());
        assert!(s.grant_send_as(bob, "x@elsewhere.example").is_err());
        s.revoke_send_as(bob, "info@example.com").unwrap();
        assert!(!s.may_send_as(bob, "info@example.com").unwrap());

        assert!(
            s.add_bcc_map(BccKind::Sender, "@elsewhere.example", "a@b.example")
                .is_err()
        );
        let m = s
            .add_bcc_map(BccKind::Recipient, "@example.com", "archive@example.org")
            .unwrap();
        assert_eq!(
            s.bcc_for(BccKind::Recipient, "ana@example.com").unwrap(),
            vec!["archive@example.org".to_string()]
        );
        assert!(
            s.bcc_for(BccKind::Sender, "ana@example.com")
                .unwrap()
                .is_empty()
        );
        s.set_bcc_map_active(m, false).unwrap();
        assert!(
            s.bcc_for(BccKind::Recipient, "ana@example.com")
                .unwrap()
                .is_empty()
        );

        assert!(
            s.add_recipient_map("old@example.com", "gone@example.com")
                .is_err()
        );
        s.add_recipient_map("old@example.com", "ana@example.com")
            .unwrap();
        assert_eq!(
            s.resolve_detail("old@example.com")
                .unwrap()
                .unwrap()
                .account_id,
            ana
        );
        // A map routes mail in; it gives nobody the right to send as it.
        assert!(!s.may_send_as(ana, "old@example.com").unwrap());
    }
}

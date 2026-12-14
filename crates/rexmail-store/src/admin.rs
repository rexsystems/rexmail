//! What the web panel needs: roles, disabled accounts, quotas, aliases,
//! sessions, second factors (TOTP and passkeys) and an audit log.

use crate::{Result, Store, StoreError, domain_of, normalize_address, now};
use rusqlite::{Connection, OptionalExtension, params};

/// Schema changes after the first release, in order. `PRAGMA user_version`
/// holds how many have run.
const MIGRATIONS: &[&str] = &[
    // 1: the web panel.
    r#"
    ALTER TABLE accounts ADD COLUMN role TEXT NOT NULL DEFAULT 'user';
    ALTER TABLE accounts ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
    ALTER TABLE accounts ADD COLUMN quota_bytes INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE accounts ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE accounts ADD COLUMN totp_secret BLOB;
    ALTER TABLE accounts ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE domains ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE web_sessions (
        token_hash BLOB PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        ip TEXT NOT NULL DEFAULT '',
        user_agent TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX web_sessions_account ON web_sessions(account_id);
    CREATE TABLE passkeys (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        credential_id BLOB NOT NULL UNIQUE,
        name TEXT NOT NULL,
        data TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_used INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY,
        at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        ip TEXT NOT NULL DEFAULT ''
    );
    "#,
    // 2: the webmail.
    crate::mail::MIGRATION,
    // 3: app passwords.
    crate::apppass::MIGRATION,
    // 4: JMAP uploads.
    crate::jmap::MIGRATION,
    // 5: API keys, relay hosts and settings.
    crate::apikeys::MIGRATION,
    // 6: the spam filter.
    crate::spam::MIGRATION,
    // 7: forwarding, automatic replies and Sieve scripts.
    crate::rules::MIGRATION,
    // 8: TLS rules for mail between servers.
    crate::tls::MIGRATION,
    // 9: domain limits, sending limits and quota warnings.
    crate::quota::MIGRATION,
    // 10: domain admins and resource accounts.
    crate::delegation::MIGRATION,
    // 11: forwarding hosts.
    crate::forwarding::MIGRATION,
    // 12: catch-alls, tags, alias domains, temporary aliases, send-as,
    // BCC and recipient maps, domain footers.
    crate::addressing::MIGRATION,
    // 13: automatic replies per address and saved reply texts.
    crate::autoreply::MIGRATION,
    // 14: mail held to send later.
    crate::scheduled::MIGRATION,
    // 15: folders shared with other accounts (IMAP ACL).
    crate::sharing::MIGRATION,
    // 16: delivery and sign-in logs.
    crate::logs::MIGRATION,
    // 17: summaries of held mail.
    crate::spam::NOTIFY_MIGRATION,
    // 18: counts for TLS reports to other domains.
    crate::tlsrpt::MIGRATION,
    // 19: webhooks for new mail.
    crate::webhooks::MIGRATION,
    // 20: webhook events for sent mail.
    crate::webhooks::EVENTS_MIGRATION,
    // 21: snoozed mail.
    crate::snooze::MIGRATION,
    // 22: Web Push notifications.
    crate::push::MIGRATION,
    // 23: DMARC aggregate reports.
    crate::dmarc_reports::MIGRATION,
    // 24: BIMI logos.
    crate::bimi::MIGRATION,
    // 25: OpenPGP keys for WKD and Autocrypt.
    crate::openpgp::MIGRATION,
    // 26: help from Claude in the webmail.
    crate::ai::MIGRATION,
    // 27: mailing lists and their posts.
    crate::lists::MIGRATION,
];

pub(crate) fn migrate(conn: &mut Connection) -> rusqlite::Result<()> {
    let done: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(done.max(0) as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", i as i64 + 1)?;
        tx.commit()?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Manages the whole server.
    Admin,
    /// Has a mailbox.
    User,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::User => "user",
        }
    }

    fn parse(s: &str) -> Role {
        if s == "admin" {
            Role::Admin
        } else {
            Role::User
        }
    }
}

/// An account as the panel shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    pub id: i64,
    pub address: String,
    pub display_name: String,
    pub role: Role,
    pub disabled: bool,
    /// 0 means no limit.
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub aliases: u32,
    pub totp: bool,
    pub passkeys: u32,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainInfo {
    pub name: String,
    pub accounts: u32,
    pub aliases: u32,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    pub address: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSession {
    pub account_id: i64,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_seen: i64,
    pub ip: String,
    pub user_agent: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passkey {
    pub id: i64,
    pub account_id: i64,
    pub credential_id: Vec<u8>,
    pub name: String,
    /// The stored credential, as the WebAuthn library serializes it.
    pub data: String,
    pub created_at: i64,
    pub last_used: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub at: i64,
    pub actor: String,
    pub action: String,
    pub detail: String,
    pub ip: String,
}

const INFO_SQL: &str = "
    SELECT a.id, a.address, a.display_name, a.role, a.disabled, a.quota_bytes,
           COALESCE((SELECT SUM(m.size) FROM messages m
                     JOIN mailboxes b ON b.id = m.mailbox_id
                     WHERE b.account_id = a.id), 0),
           (SELECT COUNT(*) FROM aliases x WHERE x.account_id = a.id),
           a.totp_secret IS NOT NULL,
           (SELECT COUNT(*) FROM passkeys p WHERE p.account_id = a.id),
           a.created_at
    FROM accounts a";

fn row_to_info(r: &rusqlite::Row<'_>) -> rusqlite::Result<AccountInfo> {
    Ok(AccountInfo {
        id: r.get(0)?,
        address: r.get(1)?,
        display_name: r.get(2)?,
        role: Role::parse(&r.get::<_, String>(3)?),
        disabled: r.get::<_, i64>(4)? != 0,
        quota_bytes: r.get::<_, i64>(5)?.max(0) as u64,
        used_bytes: r.get::<_, i64>(6)?.max(0) as u64,
        aliases: r.get(7)?,
        totp: r.get(8)?,
        passkeys: r.get(9)?,
        created_at: r.get(10)?,
    })
}

impl Store {
    // ----- accounts -----

    pub fn account_infos(&self) -> Result<Vec<AccountInfo>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!("{INFO_SQL} ORDER BY a.address"))?;
        let rows = st.query_map([], row_to_info)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn account_info(&self, id: i64) -> Result<Option<AccountInfo>> {
        Ok(self
            .conn()
            .query_row(&format!("{INFO_SQL} WHERE a.id = ?1"), [id], row_to_info)
            .optional()?)
    }

    /// The account a login may use: found by its own address and not
    /// disabled.
    pub fn login_account(&self, address: &str) -> Result<Option<crate::Account>> {
        let Some(acc) = self.account_by_address(address)? else {
            return Ok(None);
        };
        let disabled: bool = self.conn().query_row(
            "SELECT disabled FROM accounts WHERE id = ?1",
            [acc.id],
            |r| r.get::<_, i64>(0).map(|d| d != 0),
        )?;
        Ok((!disabled).then_some(acc))
    }

    fn update_account(&self, id: i64, sql: &str, value: impl rusqlite::ToSql) -> Result<()> {
        let n = self.conn().execute(sql, params![value, id])?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("account {id}")));
        }
        Ok(())
    }

    pub fn set_role(&self, id: i64, role: Role) -> Result<()> {
        if role == Role::User && self.is_last_admin(id)? {
            return Err(StoreError::Invalid(
                "this is the last admin; make someone else an admin first".into(),
            ));
        }
        self.update_account(
            id,
            "UPDATE accounts SET role = ?1 WHERE id = ?2",
            role.as_str(),
        )
    }

    pub fn set_disabled(&self, id: i64, disabled: bool) -> Result<()> {
        if disabled && self.is_last_admin(id)? {
            return Err(StoreError::Invalid(
                "the last admin can't be disabled".into(),
            ));
        }
        self.update_account(
            id,
            "UPDATE accounts SET disabled = ?1 WHERE id = ?2",
            disabled as i64,
        )?;
        if disabled {
            self.delete_sessions_of(id)?;
        }
        Ok(())
    }

    pub fn set_display_name(&self, id: i64, name: &str) -> Result<()> {
        let name = name.trim();
        if name.chars().count() > 100 || name.chars().any(char::is_control) {
            return Err(StoreError::Invalid(
                "the name is too long or has odd characters".into(),
            ));
        }
        self.update_account(
            id,
            "UPDATE accounts SET display_name = ?1 WHERE id = ?2",
            name,
        )
    }

    pub fn set_quota(&self, id: i64, bytes: u64) -> Result<()> {
        let bytes =
            i64::try_from(bytes).map_err(|_| StoreError::Invalid("quota too big".into()))?;
        self.update_account(
            id,
            "UPDATE accounts SET quota_bytes = ?1 WHERE id = ?2",
            bytes,
        )
    }

    pub fn set_password_hash_by_id(&self, id: i64, hash: &str) -> Result<()> {
        self.update_account(
            id,
            "UPDATE accounts SET password_hash = ?1 WHERE id = ?2",
            hash,
        )
    }

    pub fn delete_account_by_id(&self, id: i64) -> Result<()> {
        if self.is_last_admin(id)? {
            return Err(StoreError::Invalid(
                "the last admin can't be deleted".into(),
            ));
        }
        let _changing = self.changing();
        let n = self
            .conn()
            .execute("DELETE FROM accounts WHERE id = ?1", [id])?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("account {id}")));
        }
        Ok(())
    }

    fn is_last_admin(&self, id: i64) -> Result<bool> {
        let (is_admin, admins): (bool, i64) = self
            .conn()
            .query_row(
                "SELECT role = 'admin',
                        (SELECT COUNT(*) FROM accounts WHERE role = 'admin' AND disabled = 0)
                 FROM accounts WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((false, 0));
        Ok(is_admin && admins <= 1)
    }

    pub fn admin_count(&self) -> Result<u32> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM accounts WHERE role = 'admin' AND disabled = 0",
            [],
            |r| r.get(0),
        )?)
    }

    // ----- domains -----

    pub fn domain_infos(&self) -> Result<Vec<DomainInfo>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT d.name,
                    (SELECT COUNT(*) FROM accounts a
                     WHERE a.address LIKE '%@' || d.name),
                    (SELECT COUNT(*) FROM aliases x
                     WHERE x.address LIKE '%@' || d.name),
                    d.created_at
             FROM domains d ORDER BY d.name",
        )?;
        let rows = st.query_map([], |r| {
            Ok(DomainInfo {
                name: r.get(0)?,
                accounts: r.get(1)?,
                aliases: r.get(2)?,
                created_at: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Removes a domain that has no accounts or aliases left, and its DKIM
    /// keys.
    pub fn delete_domain(&self, name: &str) -> Result<()> {
        let name = name.trim().to_lowercase();
        let info = self
            .domain_infos()?
            .into_iter()
            .find(|d| d.name == name)
            .ok_or_else(|| StoreError::NotFound(name.clone()))?;
        if info.accounts > 0 || info.aliases > 0 {
            return Err(StoreError::Invalid(format!(
                "{name} still has {} accounts and {} aliases; remove them first",
                info.accounts, info.aliases
            )));
        }
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM dkim_keys WHERE domain = ?1", [&name])?;
        tx.execute("DELETE FROM domains WHERE name = ?1", [&name])?;
        tx.commit()?;
        Ok(())
    }

    // ----- aliases -----

    pub fn aliases(&self) -> Result<Vec<Alias>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT x.address, a.address FROM aliases x
             JOIN accounts a ON a.id = x.account_id
             WHERE x.expires_at IS NULL OR x.expires_at > ?1 ORDER BY x.address",
        )?;
        let rows = st.query_map([crate::now()], |r| {
            Ok(Alias {
                address: r.get(0)?,
                target: r.get(1)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn delete_alias(&self, alias: &str) -> Result<()> {
        let alias = normalize_address(alias)?;
        let n = self
            .conn()
            .execute("DELETE FROM aliases WHERE address = ?1", [&alias])?;
        if n == 0 {
            return Err(StoreError::NotFound(alias));
        }
        Ok(())
    }

    // ----- web sessions -----

    pub fn create_session(
        &self,
        token_hash: &[u8],
        account_id: i64,
        expires_at: i64,
        ip: &str,
        user_agent: &str,
    ) -> Result<()> {
        let t = now();
        let ua: String = user_agent.chars().take(300).collect();
        self.conn().execute(
            "INSERT INTO web_sessions(token_hash, account_id, created_at, expires_at, last_seen, ip, user_agent)
             VALUES (?1, ?2, ?3, ?4, ?3, ?5, ?6)",
            params![token_hash, account_id, t, expires_at, ip, ua],
        )?;
        Ok(())
    }

    /// Finds a live session and marks it as just used. Expired sessions,
    /// and sessions of disabled accounts, are not returned.
    pub fn touch_session(&self, token_hash: &[u8], idle_limit: i64) -> Result<Option<WebSession>> {
        let t = now();
        let conn = self.conn();
        let s = conn
            .query_row(
                "SELECT s.account_id, s.created_at, s.expires_at, s.last_seen, s.ip, s.user_agent
                 FROM web_sessions s JOIN accounts a ON a.id = s.account_id
                 WHERE s.token_hash = ?1 AND s.expires_at > ?2 AND s.last_seen > ?3
                   AND a.disabled = 0",
                params![token_hash, t, t - idle_limit],
                |r| {
                    Ok(WebSession {
                        account_id: r.get(0)?,
                        created_at: r.get(1)?,
                        expires_at: r.get(2)?,
                        last_seen: r.get(3)?,
                        ip: r.get(4)?,
                        user_agent: r.get(5)?,
                    })
                },
            )
            .optional()?;
        if s.is_some() {
            conn.execute(
                "UPDATE web_sessions SET last_seen = ?1 WHERE token_hash = ?2",
                params![t, token_hash],
            )?;
        }
        Ok(s)
    }

    pub fn delete_session(&self, token_hash: &[u8]) -> Result<()> {
        self.conn().execute(
            "DELETE FROM web_sessions WHERE token_hash = ?1",
            [token_hash],
        )?;
        Ok(())
    }

    /// Signs an account out everywhere, for example after a password change.
    pub fn delete_sessions_of(&self, account_id: i64) -> Result<()> {
        self.conn().execute(
            "DELETE FROM web_sessions WHERE account_id = ?1",
            [account_id],
        )?;
        Ok(())
    }

    pub fn delete_expired_sessions(&self) -> Result<usize> {
        Ok(self
            .conn()
            .execute("DELETE FROM web_sessions WHERE expires_at <= ?1", [now()])?)
    }

    // ----- TOTP -----

    pub fn totp_secret(&self, account_id: i64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT totp_secret FROM accounts WHERE id = ?1",
                [account_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten())
    }

    pub fn set_totp_secret(&self, account_id: i64, secret: Option<&[u8]>) -> Result<()> {
        let n = self.conn().execute(
            "UPDATE accounts SET totp_secret = ?1, totp_last_step = 0 WHERE id = ?2",
            params![secret, account_id],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("account {account_id}")));
        }
        Ok(())
    }

    /// Records that the code for `step` was used. Returns false when that
    /// step, or a later one, was used already, so a code works only once.
    pub fn use_totp_step(&self, account_id: i64, step: i64) -> Result<bool> {
        let n = self.conn().execute(
            "UPDATE accounts SET totp_last_step = ?1 WHERE id = ?2 AND totp_last_step < ?1",
            params![step, account_id],
        )?;
        Ok(n == 1)
    }

    // ----- passkeys -----

    pub fn add_passkey(
        &self,
        account_id: i64,
        credential_id: &[u8],
        name: &str,
        data: &str,
    ) -> Result<i64> {
        let name: String = name
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(60)
            .collect();
        let name = if name.is_empty() {
            "Passkey".to_owned()
        } else {
            name
        };
        let conn = self.conn();
        match conn.execute(
            "INSERT INTO passkeys(account_id, credential_id, name, data, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![account_id, credential_id, name, data, now()],
        ) {
            Ok(_) => Ok(conn.last_insert_rowid()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::Exists("this passkey".into()))
            }
            Err(e) => Err(e.into()),
        }
    }

    fn row_to_passkey(r: &rusqlite::Row<'_>) -> rusqlite::Result<Passkey> {
        Ok(Passkey {
            id: r.get(0)?,
            account_id: r.get(1)?,
            credential_id: r.get(2)?,
            name: r.get(3)?,
            data: r.get(4)?,
            created_at: r.get(5)?,
            last_used: r.get(6)?,
        })
    }

    pub fn passkeys(&self, account_id: i64) -> Result<Vec<Passkey>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, account_id, credential_id, name, data, created_at, last_used
             FROM passkeys WHERE account_id = ?1 ORDER BY created_at",
        )?;
        let rows = st.query_map([account_id], Self::row_to_passkey)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn passkey_by_credential(&self, credential_id: &[u8]) -> Result<Option<Passkey>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, account_id, credential_id, name, data, created_at, last_used
                 FROM passkeys WHERE credential_id = ?1",
                [credential_id],
                Self::row_to_passkey,
            )
            .optional()?)
    }

    pub fn update_passkey_data(&self, id: i64, data: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE passkeys SET data = ?1, last_used = ?2 WHERE id = ?3",
            params![data, now(), id],
        )?;
        Ok(())
    }

    pub fn delete_passkey(&self, account_id: i64, id: i64) -> Result<()> {
        let n = self.conn().execute(
            "DELETE FROM passkeys WHERE id = ?1 AND account_id = ?2",
            params![id, account_id],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound("passkey".into()));
        }
        Ok(())
    }

    // ----- audit log -----

    pub fn audit(&self, actor: &str, action: &str, detail: &str, ip: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO audit_log(at, actor, action, detail, ip) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now(), actor, action, detail, ip],
        )?;
        Ok(())
    }

    pub fn audit_log(&self, limit: u32) -> Result<Vec<AuditEntry>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT at, actor, action, detail, ip FROM audit_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = st.query_map([limit], |r| {
            Ok(AuditEntry {
                at: r.get(0)?,
                actor: r.get(1)?,
                action: r.get(2)?,
                detail: r.get(3)?,
                ip: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Sets when a domain was added; new domains get it in `add_domain`.
    pub(crate) fn stamp_domain(&self, name: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE domains SET created_at = ?1 WHERE name = ?2 AND created_at = 0",
            params![now(), name],
        )?;
        Ok(())
    }

    /// The domain part of an account's address, for checks in the panel.
    pub fn account_domain(&self, id: i64) -> Result<Option<String>> {
        Ok(self
            .account_info(id)?
            .map(|a| domain_of(&a.address).to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.add_domain("x.org").unwrap();
        (dir, s)
    }

    #[test]
    fn migrations_run_once() {
        let dir = tempfile::tempdir().unwrap();
        Store::open(dir.path()).unwrap();
        // Opening again must not run the ALTER TABLEs twice.
        let s = Store::open(dir.path()).unwrap();
        s.add_domain("x.org").unwrap();
        assert!(s.domain_infos().unwrap()[0].created_at > 0);
    }

    #[test]
    fn last_admin_is_protected() {
        let (_d, s) = store();
        let a = s.create_account("a@x.org", "h").unwrap();
        let b = s.create_account("b@x.org", "h").unwrap();
        s.set_role(a.id, Role::Admin).unwrap();
        assert!(s.set_role(a.id, Role::User).is_err());
        assert!(s.set_disabled(a.id, true).is_err());
        assert!(s.delete_account_by_id(a.id).is_err());
        s.set_role(b.id, Role::Admin).unwrap();
        s.set_role(a.id, Role::User).unwrap();
        assert_eq!(s.admin_count().unwrap(), 1);
    }

    #[test]
    fn disabled_accounts_cannot_log_in_and_lose_sessions() {
        let (_d, s) = store();
        let a = s.create_account("a@x.org", "h").unwrap();
        s.create_session(b"tok", a.id, now() + 100, "192.0.2.1", "test")
            .unwrap();
        assert!(s.touch_session(b"tok", 100).unwrap().is_some());
        s.set_disabled(a.id, true).unwrap();
        assert!(s.login_account("a@x.org").unwrap().is_none());
        assert!(s.touch_session(b"tok", 100).unwrap().is_none());
        s.set_disabled(a.id, false).unwrap();
        assert!(s.login_account("A@X.org").unwrap().is_some());
    }

    #[test]
    fn sessions_expire() {
        let (_d, s) = store();
        let a = s.create_account("a@x.org", "h").unwrap();
        s.create_session(b"old", a.id, now() - 1, "", "").unwrap();
        assert!(s.touch_session(b"old", 100).unwrap().is_none());
        assert_eq!(s.delete_expired_sessions().unwrap(), 1);
    }

    #[test]
    fn totp_steps_are_used_once() {
        let (_d, s) = store();
        let a = s.create_account("a@x.org", "h").unwrap();
        s.set_totp_secret(a.id, Some(b"secret")).unwrap();
        assert!(s.account_info(a.id).unwrap().unwrap().totp);
        assert!(s.use_totp_step(a.id, 100).unwrap());
        assert!(!s.use_totp_step(a.id, 100).unwrap());
        assert!(!s.use_totp_step(a.id, 99).unwrap());
        assert!(s.use_totp_step(a.id, 101).unwrap());
    }

    #[test]
    fn domains_aliases_and_usage() {
        let (_d, s) = store();
        let a = s.create_account("a@x.org", "h").unwrap();
        s.add_alias("info@x.org", "a@x.org").unwrap();
        let blob = s.put_blob(b"Subject: hi\r\n\r\nhello").unwrap();
        s.deliver_to_inbox(a.id, &blob, 20).unwrap();
        let info = s.account_info(a.id).unwrap().unwrap();
        assert_eq!((info.used_bytes, info.aliases), (20, 1));
        assert_eq!(s.aliases().unwrap()[0].target, "a@x.org");
        assert!(s.delete_domain("x.org").is_err());
        s.delete_alias("info@x.org").unwrap();
        s.delete_account_by_id(a.id).unwrap();
        s.delete_domain("x.org").unwrap();
        assert!(s.domains().unwrap().is_empty());
    }

    #[test]
    fn passkeys() {
        let (_d, s) = store();
        let a = s.create_account("a@x.org", "h").unwrap();
        let id = s.add_passkey(a.id, b"cred", " Laptop\n", "{}").unwrap();
        assert!(s.add_passkey(a.id, b"cred", "again", "{}").is_err());
        let p = s.passkey_by_credential(b"cred").unwrap().unwrap();
        assert_eq!(p.name, "Laptop");
        s.update_passkey_data(id, "{\"n\":1}").unwrap();
        assert!(s.passkeys(a.id).unwrap()[0].last_used > 0);
        assert!(s.delete_passkey(a.id + 1, id).is_err());
        s.delete_passkey(a.id, id).unwrap();
    }
}

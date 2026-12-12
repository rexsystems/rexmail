//! App passwords: long random passwords a mail app uses instead of the
//! account password. Once an account has a second factor, the mail
//! protocols take only these, so a stolen account password alone can't
//! read or send mail.
//!
//! They carry ~100 bits of randomness, so a plain SHA-256 is enough to
//! store them and lets every login check them without Argon2's cost.

use crate::{Result, Store, StoreError, now};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE app_passwords (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        hash BLOB NOT NULL UNIQUE,
        protocols TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_used INTEGER NOT NULL DEFAULT 0,
        last_ip TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX app_passwords_account ON app_passwords(account_id);
"#;

/// Where a login comes from. App passwords can be limited to some of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Imap,
    Smtp,
    /// JMAP and the HTTP API.
    Jmap,
    /// CalDAV and CardDAV.
    Dav,
    /// ManageSieve, for editing filter scripts from mail apps.
    Sieve,
}

impl Protocol {
    pub const ALL: [Protocol; 5] = [
        Protocol::Imap,
        Protocol::Smtp,
        Protocol::Jmap,
        Protocol::Dav,
        Protocol::Sieve,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Imap => "imap",
            Protocol::Smtp => "smtp",
            Protocol::Jmap => "jmap",
            Protocol::Dav => "dav",
            Protocol::Sieve => "sieve",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPassword {
    pub id: i64,
    pub account_id: i64,
    pub name: String,
    pub protocols: Vec<Protocol>,
    pub created_at: i64,
    pub last_used: i64,
    pub last_ip: String,
}

/// The hash an app password is stored under. Spaces, dashes and case are
/// ignored, so "abcd efgh" and "ABCD-EFGH" are the same password.
pub fn app_password_hash(secret: &str) -> Vec<u8> {
    let clean: String = secret
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    Sha256::digest(clean.as_bytes()).to_vec()
}

fn protocols_text(p: &[Protocol]) -> String {
    p.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(",")
}

fn parse_protocols(s: &str) -> Vec<Protocol> {
    s.split(',').filter_map(Protocol::parse).collect()
}

impl Store {
    pub fn add_app_password(
        &self,
        account_id: i64,
        name: &str,
        secret: &str,
        protocols: &[Protocol],
    ) -> Result<AppPassword> {
        if protocols.is_empty() {
            return Err(StoreError::Invalid("pick at least one protocol".into()));
        }
        let created_at = now();
        let conn = self.conn();
        conn.execute(
            "INSERT INTO app_passwords(account_id, name, hash, protocols, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                account_id,
                name,
                app_password_hash(secret),
                protocols_text(protocols),
                created_at
            ],
        )?;
        Ok(AppPassword {
            id: conn.last_insert_rowid(),
            account_id,
            name: name.to_owned(),
            protocols: protocols.to_vec(),
            created_at,
            last_used: 0,
            last_ip: String::new(),
        })
    }

    pub fn app_passwords(&self, account_id: i64) -> Result<Vec<AppPassword>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, account_id, name, protocols, created_at, last_used, last_ip
             FROM app_passwords WHERE account_id = ?1 ORDER BY created_at DESC, id DESC",
        )?;
        let rows = st.query_map([account_id], |r| {
            Ok(AppPassword {
                id: r.get(0)?,
                account_id: r.get(1)?,
                name: r.get(2)?,
                protocols: parse_protocols(&r.get::<_, String>(3)?),
                created_at: r.get(4)?,
                last_used: r.get(5)?,
                last_ip: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn delete_app_password(&self, account_id: i64, id: i64) -> Result<()> {
        let n = self.conn().execute(
            "DELETE FROM app_passwords WHERE id = ?1 AND account_id = ?2",
            params![id, account_id],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("app password {id}")));
        }
        Ok(())
    }

    pub fn delete_app_passwords_of(&self, account_id: i64) -> Result<()> {
        self.conn().execute(
            "DELETE FROM app_passwords WHERE account_id = ?1",
            [account_id],
        )?;
        Ok(())
    }

    /// Finds the account's app password matching `secret` that may be used
    /// for `protocol`, and records the use.
    pub fn use_app_password(
        &self,
        account_id: i64,
        secret: &str,
        protocol: Protocol,
        ip: &str,
    ) -> Result<Option<i64>> {
        let conn = self.conn();
        let found: Option<(i64, String)> = conn
            .query_row(
                "SELECT id, protocols FROM app_passwords WHERE account_id = ?1 AND hash = ?2",
                params![account_id, app_password_hash(secret)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((id, protocols)) = found else {
            return Ok(None);
        };
        if !parse_protocols(&protocols).contains(&protocol) {
            return Ok(None);
        }
        conn.execute(
            "UPDATE app_passwords SET last_used = ?2, last_ip = ?3 WHERE id = ?1",
            params![id, now(), ip],
        )?;
        Ok(Some(id))
    }

    /// Whether the account signs in to the panel with a second factor
    /// (authenticator app or passkey).
    pub fn has_second_factor(&self, account_id: i64) -> Result<bool> {
        Ok(self.conn().query_row(
            "SELECT (SELECT totp_secret IS NOT NULL FROM accounts WHERE id = ?1)
                 OR EXISTS(SELECT 1 FROM passkeys WHERE account_id = ?1)",
            [account_id],
            |r| r.get::<_, Option<bool>>(0).map(|v| v.unwrap_or(false)),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.add_domain("example.com").unwrap();
        let a = s.create_account("a@example.com", "x").unwrap();
        let b = s.create_account("b@example.com", "x").unwrap();
        let p = s
            .add_app_password(a.id, "Phone", "abcd-efgh-ijkl", &[Protocol::Imap])
            .unwrap();
        assert_eq!(
            s.use_app_password(a.id, "ABCD EFGH IJKL", Protocol::Imap, "192.0.2.1")
                .unwrap(),
            Some(p.id)
        );
        assert_eq!(
            s.use_app_password(a.id, "abcdefghijkl", Protocol::Smtp, "")
                .unwrap(),
            None,
            "protocol not allowed"
        );
        assert_eq!(
            s.use_app_password(b.id, "abcdefghijkl", Protocol::Imap, "")
                .unwrap(),
            None,
            "another account"
        );
        let list = s.app_passwords(a.id).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].last_ip, "192.0.2.1");
        assert!(s.delete_app_password(b.id, p.id).is_err());
        s.delete_app_password(a.id, p.id).unwrap();
        assert!(s.app_passwords(a.id).unwrap().is_empty());
        assert!(!s.has_second_factor(a.id).unwrap());
        s.set_totp_secret(a.id, Some(b"secret")).unwrap();
        assert!(s.has_second_factor(a.id).unwrap());
    }
}

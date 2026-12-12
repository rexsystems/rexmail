//! Rules for encrypting mail between servers: what an admin set for some
//! destinations, what each account asks for, and the MTA-STS policies we
//! learned from other domains. Applying them lives in rexmail-queue and
//! rexmail-smtp; this keeps them.

use crate::{Result, Store, StoreError, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE tls_policies (
        domain TEXT PRIMARY KEY,
        policy TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
    );
    CREATE TABLE account_tls (
        account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        require_in INTEGER NOT NULL DEFAULT 0,
        require_out INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE mta_sts (
        domain TEXT PRIMARY KEY,
        policy_id TEXT NOT NULL,
        mode TEXT NOT NULL,
        mx TEXT NOT NULL,
        max_age INTEGER NOT NULL,
        fetched_at INTEGER NOT NULL,
        checked_at INTEGER NOT NULL
    );
"#;

/// Most destination rules an admin may keep.
pub const MAX_TLS_POLICIES: usize = 1000;

/// How mail to a destination is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsPolicy {
    /// Never try STARTTLS: only for servers whose TLS is broken.
    None,
    /// Encrypt when the server offers it (the default).
    May,
    /// Always encrypt; any certificate is accepted.
    Encrypt,
    /// Always encrypt, and the certificate must be valid for the MX name.
    Verify,
}

impl TlsPolicy {
    pub const ALL: [TlsPolicy; 4] = [Self::None, Self::May, Self::Encrypt, Self::Verify];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::May => "may",
            Self::Encrypt => "encrypt",
            Self::Verify => "verify",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }
}

/// One destination rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPolicyEntry {
    /// `example.org` for that domain, `.example.org` for every name under it.
    pub domain: String,
    pub policy: TlsPolicy,
    pub note: String,
    pub created_at: i64,
}

/// What one account asks of the servers it trades mail with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccountTls {
    /// Refuse mail for this account sent without TLS.
    pub require_in: bool,
    /// Hold mail this account sends until the other server takes it over TLS.
    pub require_out: bool,
}

/// A domain's MTA-STS policy as we last fetched it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSts {
    /// The `id` from the domain's `_mta-sts` TXT record.
    pub policy_id: String,
    /// `enforce`, `testing` or `none`.
    pub mode: String,
    /// The `mx` patterns.
    pub mx: Vec<String>,
    /// Seconds the policy may be used after it was fetched.
    pub max_age: i64,
    pub fetched_at: i64,
    /// When we last looked at the TXT record.
    pub checked_at: i64,
}

impl StoredSts {
    pub fn is_fresh(&self, at: i64) -> bool {
        at < self.fetched_at.saturating_add(self.max_age)
    }
}

/// Checks a destination pattern and returns it in lower case.
pub fn valid_tls_domain(d: &str) -> Result<String> {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    let bare = d.strip_prefix('.').unwrap_or(&d);
    let ok = bare.len() <= 253
        && bare.contains('.')
        && bare.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(d)
    } else {
        Err(StoreError::Invalid(format!(
            "{d} is not a domain (use example.org, or .example.org for the names under it)"
        )))
    }
}

impl Store {
    pub fn tls_policies(&self) -> Result<Vec<TlsPolicyEntry>> {
        let c = self.conn();
        let mut st =
            c.prepare("SELECT domain, policy, note, created_at FROM tls_policies ORDER BY domain")?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|(domain, p, note, created_at)| {
                Some(TlsPolicyEntry {
                    domain,
                    policy: TlsPolicy::parse(&p)?,
                    note,
                    created_at,
                })
            })
            .collect())
    }

    /// Adds or replaces the rule for `domain`.
    pub fn set_tls_policy(
        &self,
        domain: &str,
        policy: TlsPolicy,
        note: &str,
    ) -> Result<TlsPolicyEntry> {
        let domain = valid_tls_domain(domain)?;
        let note = note.trim();
        if note.chars().count() > 200 {
            return Err(StoreError::Invalid(
                "the note is 200 characters at most".into(),
            ));
        }
        let c = self.conn();
        let exists: bool = c
            .query_row(
                "SELECT 1 FROM tls_policies WHERE domain = ?1",
                [&domain],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !exists {
            let n: i64 = c.query_row("SELECT COUNT(*) FROM tls_policies", [], |r| r.get(0))?;
            if n >= MAX_TLS_POLICIES as i64 {
                return Err(StoreError::Invalid(format!(
                    "keep {MAX_TLS_POLICIES} rules at most"
                )));
            }
        }
        let ts = now();
        c.execute(
            "INSERT INTO tls_policies (domain, policy, note, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(domain) DO UPDATE SET policy = excluded.policy, note = excluded.note",
            params![domain, policy.as_str(), note, ts],
        )?;
        let created_at: i64 = c.query_row(
            "SELECT created_at FROM tls_policies WHERE domain = ?1",
            [&domain],
            |r| r.get(0),
        )?;
        Ok(TlsPolicyEntry {
            domain,
            policy,
            note: note.to_owned(),
            created_at,
        })
    }

    pub fn delete_tls_policy(&self, domain: &str) -> Result<()> {
        let domain = domain.trim().to_ascii_lowercase();
        let n = self
            .conn()
            .execute("DELETE FROM tls_policies WHERE domain = ?1", [&domain])?;
        if n == 0 {
            return Err(StoreError::NotFound(domain));
        }
        Ok(())
    }

    /// The admin's rule for mail to `domain`: an exact rule first, then
    /// `.parent` rules from the closest parent up.
    pub fn tls_policy_for(&self, domain: &str) -> Result<Option<TlsPolicy>> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut keys = vec![domain.clone()];
        let mut rest = domain.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            keys.push(format!(".{parent}"));
            rest = parent;
        }
        let c = self.conn();
        for k in keys {
            let p: Option<String> = c
                .query_row(
                    "SELECT policy FROM tls_policies WHERE domain = ?1",
                    [&k],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(p) = p.as_deref().and_then(TlsPolicy::parse) {
                return Ok(Some(p));
            }
        }
        Ok(None)
    }

    pub fn account_tls(&self, account_id: i64) -> Result<AccountTls> {
        Ok(self
            .conn()
            .query_row(
                "SELECT require_in, require_out FROM account_tls WHERE account_id = ?1",
                [account_id],
                |r| {
                    Ok(AccountTls {
                        require_in: r.get(0)?,
                        require_out: r.get(1)?,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    pub fn set_account_tls(&self, account_id: i64, t: AccountTls) -> Result<()> {
        self.conn().execute(
            "INSERT INTO account_tls (account_id, require_in, require_out) VALUES (?1, ?2, ?3)
             ON CONFLICT(account_id) DO UPDATE SET require_in = excluded.require_in,
                 require_out = excluded.require_out",
            params![account_id, t.require_in, t.require_out],
        )?;
        Ok(())
    }

    /// Whether mail sent by `address` (an account or one of its aliases)
    /// must leave over TLS.
    pub fn sender_requires_tls(&self, address: &str) -> Result<bool> {
        if address.is_empty() {
            return Ok(false);
        }
        match self.resolve_recipient(address)? {
            Some(id) => Ok(self.account_tls(id)?.require_out),
            None => Ok(false),
        }
    }

    pub fn mta_sts(&self, domain: &str) -> Result<Option<StoredSts>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT policy_id, mode, mx, max_age, fetched_at, checked_at FROM mta_sts
                 WHERE domain = ?1",
                [domain.to_ascii_lowercase()],
                |r| {
                    let mx: String = r.get(2)?;
                    Ok(StoredSts {
                        policy_id: r.get(0)?,
                        mode: r.get(1)?,
                        mx: mx.lines().map(str::to_owned).collect(),
                        max_age: r.get(3)?,
                        fetched_at: r.get(4)?,
                        checked_at: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn put_mta_sts(&self, domain: &str, p: &StoredSts) -> Result<()> {
        self.conn().execute(
            "INSERT INTO mta_sts (domain, policy_id, mode, mx, max_age, fetched_at, checked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(domain) DO UPDATE SET policy_id = excluded.policy_id,
                 mode = excluded.mode, mx = excluded.mx, max_age = excluded.max_age,
                 fetched_at = excluded.fetched_at, checked_at = excluded.checked_at",
            params![
                domain.to_ascii_lowercase(),
                p.policy_id,
                p.mode,
                p.mx.join("\n"),
                p.max_age,
                p.fetched_at,
                p.checked_at
            ],
        )?;
        Ok(())
    }

    /// Notes that the TXT record still names the policy we have.
    pub fn touch_mta_sts(&self, domain: &str, at: i64) -> Result<()> {
        self.conn().execute(
            "UPDATE mta_sts SET checked_at = ?2 WHERE domain = ?1",
            params![domain.to_ascii_lowercase(), at],
        )?;
        Ok(())
    }

    /// The policies we know, for the panel.
    pub fn mta_sts_known(&self) -> Result<Vec<(String, StoredSts)>> {
        let c = self.conn();
        let mut st = c.prepare(
            "SELECT domain, policy_id, mode, mx, max_age, fetched_at, checked_at FROM mta_sts
             ORDER BY domain",
        )?;
        let rows = st
            .query_map([], |r| {
                let mx: String = r.get(3)?;
                Ok((
                    r.get(0)?,
                    StoredSts {
                        policy_id: r.get(1)?,
                        mode: r.get(2)?,
                        mx: mx.lines().map(str::to_owned).collect(),
                        max_age: r.get(4)?,
                        fetched_at: r.get(5)?,
                        checked_at: r.get(6)?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Forgets policies whose lifetime ended. Returns how many went.
    pub fn mta_sts_expire(&self) -> Result<usize> {
        Ok(self.conn().execute(
            "DELETE FROM mta_sts WHERE fetched_at + max_age < ?1",
            [now()],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        (d, s)
    }

    #[test]
    fn destination_rules_match_closest_first() {
        let (_d, s) = store();
        s.set_tls_policy(".example.org", TlsPolicy::Encrypt, "")
            .unwrap();
        s.set_tls_policy("mx.example.org", TlsPolicy::Verify, "bank")
            .unwrap();
        assert_eq!(s.tls_policy_for("example.org").unwrap(), None);
        assert_eq!(
            s.tls_policy_for("a.example.org").unwrap(),
            Some(TlsPolicy::Encrypt)
        );
        assert_eq!(
            s.tls_policy_for("b.a.example.org").unwrap(),
            Some(TlsPolicy::Encrypt)
        );
        assert_eq!(
            s.tls_policy_for("MX.example.org.").unwrap(),
            Some(TlsPolicy::Verify)
        );
        s.set_tls_policy("mx.example.org", TlsPolicy::None, "broken")
            .unwrap();
        assert_eq!(s.tls_policies().unwrap().len(), 2);
        assert_eq!(
            s.tls_policy_for("mx.example.org").unwrap(),
            Some(TlsPolicy::None)
        );
        s.delete_tls_policy("mx.example.org").unwrap();
        assert!(s.delete_tls_policy("mx.example.org").is_err());
        for bad in ["localhost", "-x.example", "a..example", "exa mple.org", ""] {
            assert!(s.set_tls_policy(bad, TlsPolicy::May, "").is_err(), "{bad}");
        }
    }

    #[test]
    fn account_settings_and_sts_cache() {
        let (_d, s) = store();
        s.add_domain("example.com").unwrap();
        let id = s.create_account("ana@example.com", "x").unwrap().id;
        assert_eq!(s.account_tls(id).unwrap(), AccountTls::default());
        s.set_account_tls(
            id,
            AccountTls {
                require_in: false,
                require_out: true,
            },
        )
        .unwrap();
        assert!(s.sender_requires_tls("ana@example.com").unwrap());
        assert!(!s.sender_requires_tls("other@example.net").unwrap());
        assert!(!s.sender_requires_tls("").unwrap());

        let p = StoredSts {
            policy_id: "20261212".into(),
            mode: "enforce".into(),
            mx: vec!["mx1.example.net".into(), "*.example.net".into()],
            max_age: 86400,
            fetched_at: now(),
            checked_at: now(),
        };
        s.put_mta_sts("Example.net", &p).unwrap();
        assert_eq!(s.mta_sts("example.net").unwrap(), Some(p.clone()));
        assert!(p.is_fresh(now()));
        assert_eq!(s.mta_sts_expire().unwrap(), 0);
        s.put_mta_sts("old.example", &StoredSts { fetched_at: 0, ..p })
            .unwrap();
        assert_eq!(s.mta_sts_expire().unwrap(), 1);
        assert_eq!(s.mta_sts_known().unwrap().len(), 1);
    }
}

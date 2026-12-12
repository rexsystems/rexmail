//! What happens to mail after it is accepted, per account: forwarding,
//! an automatic reply while away, and the person's own Sieve scripts.
//! Running them lives in the rexmail-rules crate; this keeps them.

use crate::{Result, Store, StoreError, normalize_address, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE mail_rules (
        account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        forward_to TEXT NOT NULL DEFAULT '',
        forward_keep INTEGER NOT NULL DEFAULT 1,
        vacation INTEGER NOT NULL DEFAULT 0,
        vacation_subject TEXT NOT NULL DEFAULT '',
        vacation_body TEXT NOT NULL DEFAULT '',
        vacation_start INTEGER,
        vacation_end INTEGER,
        vacation_days INTEGER NOT NULL DEFAULT 3,
        updated_at INTEGER NOT NULL
    );
    CREATE TABLE sieve_scripts (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        content TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL,
        UNIQUE (account_id, name)
    );
    CREATE TABLE sieve_seen (
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        id TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY (account_id, id)
    );
"#;

/// Most addresses one account may forward to.
pub const MAX_FORWARDS: usize = 5;
/// Largest Sieve script, in bytes.
pub const MAX_SCRIPT_BYTES: usize = 64 * 1024;
/// Most Sieve scripts one account may keep.
pub const MAX_SCRIPTS: usize = 20;
/// Longest automatic reply, in bytes.
pub const MAX_VACATION_BYTES: usize = 8 * 1024;

/// An account's forwarding and away settings.
#[derive(Debug, Clone, PartialEq)]
pub struct MailRules {
    pub forward_to: Vec<String>,
    /// Keep a copy here when forwarding.
    pub forward_keep: bool,
    pub vacation: bool,
    pub vacation_subject: String,
    pub vacation_body: String,
    /// Unix times; the reply only goes out between them, where given.
    pub vacation_start: Option<i64>,
    pub vacation_end: Option<i64>,
    /// Days before the same sender gets the reply again.
    pub vacation_days: u32,
}

impl Default for MailRules {
    fn default() -> Self {
        MailRules {
            forward_to: Vec::new(),
            forward_keep: true,
            vacation: false,
            vacation_subject: String::new(),
            vacation_body: String::new(),
            vacation_start: None,
            vacation_end: None,
            vacation_days: 3,
        }
    }
}

impl MailRules {
    /// Whether any of it does something.
    pub fn is_active(&self) -> bool {
        !self.forward_to.is_empty() || self.vacation
    }

    /// Checks the settings and puts the addresses in their usual form.
    pub fn validate(&mut self, own: &str) -> Result<()> {
        let mut out: Vec<String> = Vec::new();
        for a in &self.forward_to {
            let a = a.trim();
            if a.is_empty() {
                continue;
            }
            let n = normalize_address(a)
                .map_err(|_| StoreError::Invalid(format!("{a} is not an email address")))?;
            if n == own {
                return Err(StoreError::Invalid(
                    "forwarding to your own address would loop".into(),
                ));
            }
            if !out.contains(&n) {
                out.push(n);
            }
        }
        if out.len() > MAX_FORWARDS {
            return Err(StoreError::Invalid(format!(
                "forward to {MAX_FORWARDS} addresses at most"
            )));
        }
        self.forward_to = out;
        self.vacation_subject = self.vacation_subject.trim().replace(['\r', '\n'], " ");
        if self.vacation_subject.chars().count() > 200 {
            return Err(StoreError::Invalid("the subject is too long".into()));
        }
        if self.vacation_body.len() > MAX_VACATION_BYTES {
            return Err(StoreError::Invalid("the reply is too long".into()));
        }
        if self.vacation && self.vacation_body.trim().is_empty() {
            return Err(StoreError::Invalid("write the reply people get".into()));
        }
        if let (Some(s), Some(e)) = (self.vacation_start, self.vacation_end)
            && e < s
        {
            return Err(StoreError::Invalid(
                "the reply ends before it starts".into(),
            ));
        }
        if !(1..=60).contains(&self.vacation_days) {
            return Err(StoreError::Invalid(
                "the same sender gets the reply again after 1 to 60 days".into(),
            ));
        }
        Ok(())
    }
}

/// One of an account's Sieve scripts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SieveScript {
    pub id: i64,
    pub name: String,
    pub content: String,
    pub active: bool,
    pub updated_at: i64,
}

/// Checks a script's name: what ManageSieve allows, kept short.
pub fn valid_script_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.chars().count() > 128
        || name
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err(StoreError::Invalid(format!("script name {name:?}")));
    }
    Ok(())
}

impl Store {
    pub fn mail_rules(&self, account_id: i64) -> Result<MailRules> {
        let row = self
            .conn()
            .query_row(
                "SELECT forward_to, forward_keep, vacation, vacation_subject, vacation_body,
                        vacation_start, vacation_end, vacation_days
                 FROM mail_rules WHERE account_id = ?1",
                [account_id],
                |r| {
                    let to: String = r.get(0)?;
                    Ok(MailRules {
                        forward_to: to
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect(),
                        forward_keep: r.get(1)?,
                        vacation: r.get(2)?,
                        vacation_subject: r.get(3)?,
                        vacation_body: r.get(4)?,
                        vacation_start: r.get(5)?,
                        vacation_end: r.get(6)?,
                        vacation_days: r.get(7)?,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or_default())
    }

    /// Saves already validated settings.
    pub fn set_mail_rules(&self, account_id: i64, r: &MailRules) -> Result<()> {
        self.conn().execute(
            "INSERT INTO mail_rules(account_id, forward_to, forward_keep, vacation,
                 vacation_subject, vacation_body, vacation_start, vacation_end,
                 vacation_days, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(account_id) DO UPDATE SET forward_to = ?2, forward_keep = ?3,
                 vacation = ?4, vacation_subject = ?5, vacation_body = ?6,
                 vacation_start = ?7, vacation_end = ?8, vacation_days = ?9,
                 updated_at = ?10",
            params![
                account_id,
                r.forward_to.join(","),
                r.forward_keep,
                r.vacation,
                r.vacation_subject,
                r.vacation_body,
                r.vacation_start,
                r.vacation_end,
                r.vacation_days,
                now()
            ],
        )?;
        Ok(())
    }

    /// The addresses an account receives mail at: its own and its aliases,
    /// catch-alls left out.
    pub fn account_addresses(&self, account_id: i64) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut out: Vec<String> = Vec::new();
        if let Some(a) = conn
            .query_row(
                "SELECT address FROM accounts WHERE id = ?1",
                [account_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            out.push(a);
        }
        let mut st = conn.prepare_cached(
            "SELECT address FROM aliases WHERE account_id = ?1 AND address NOT LIKE '@%'
             AND (expires_at IS NULL OR expires_at > strftime('%s', 'now'))
             ORDER BY address",
        )?;
        for a in st.query_map([account_id], |r| r.get::<_, String>(0))? {
            out.push(a?);
        }
        Ok(out)
    }

    pub fn sieve_scripts(&self, account_id: i64) -> Result<Vec<SieveScript>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT id, name, content, active, updated_at FROM sieve_scripts
             WHERE account_id = ?1 ORDER BY name",
        )?;
        let rows = st.query_map([account_id], row_to_script)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn sieve_script(&self, account_id: i64, name: &str) -> Result<Option<SieveScript>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, name, content, active, updated_at FROM sieve_scripts
                 WHERE account_id = ?1 AND name = ?2",
                params![account_id, name],
                row_to_script,
            )
            .optional()?)
    }

    /// The script that runs on new mail, if one is switched on.
    pub fn active_sieve(&self, account_id: i64) -> Result<Option<SieveScript>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, name, content, active, updated_at FROM sieve_scripts
                 WHERE account_id = ?1 AND active = 1",
                [account_id],
                row_to_script,
            )
            .optional()?)
    }

    /// Adds or replaces a script that has already been checked. A new
    /// script starts switched off.
    pub fn put_sieve_script(&self, account_id: i64, name: &str, content: &str) -> Result<()> {
        valid_script_name(name)?;
        if content.len() > MAX_SCRIPT_BYTES {
            return Err(StoreError::Invalid(format!(
                "scripts are {} KB at most",
                MAX_SCRIPT_BYTES / 1024
            )));
        }
        let conn = self.conn();
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sieve_scripts WHERE account_id = ?1 AND name = ?2)",
            params![account_id, name],
            |r| r.get(0),
        )?;
        if !exists {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sieve_scripts WHERE account_id = ?1",
                [account_id],
                |r| r.get(0),
            )?;
            if count >= MAX_SCRIPTS as i64 {
                return Err(StoreError::Invalid(format!(
                    "keep {MAX_SCRIPTS} scripts at most"
                )));
            }
        }
        conn.execute(
            "INSERT INTO sieve_scripts(account_id, name, content, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id, name) DO UPDATE SET content = ?3, updated_at = ?4",
            params![account_id, name, content, now()],
        )?;
        Ok(())
    }

    /// Switches one script on and the others off, or all off for `None`.
    pub fn set_active_sieve(&self, account_id: i64, name: Option<&str>) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        if let Some(name) = name {
            let found = tx.execute(
                "UPDATE sieve_scripts SET active = 1 WHERE account_id = ?1 AND name = ?2",
                params![account_id, name],
            )?;
            if found == 0 {
                return Err(StoreError::NotFound(format!("script {name}")));
            }
        }
        tx.execute(
            "UPDATE sieve_scripts SET active = 0
             WHERE account_id = ?1 AND (?2 IS NULL OR name <> ?2)",
            params![account_id, name],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn rename_sieve_script(&self, account_id: i64, from: &str, to: &str) -> Result<()> {
        valid_script_name(to)?;
        if from != to && self.sieve_script(account_id, to)?.is_some() {
            return Err(StoreError::Exists(format!("script {to}")));
        }
        let n = self.conn().execute(
            "UPDATE sieve_scripts SET name = ?3, updated_at = ?4
             WHERE account_id = ?1 AND name = ?2",
            params![account_id, from, to, now()],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("script {from}")));
        }
        Ok(())
    }

    /// Deletes a script; the one switched on can't be deleted, as
    /// ManageSieve asks.
    pub fn delete_sieve_script(&self, account_id: i64, name: &str) -> Result<()> {
        match self.sieve_script(account_id, name)? {
            None => Err(StoreError::NotFound(format!("script {name}"))),
            Some(s) if s.active => Err(StoreError::Invalid(
                "switch the script off before deleting it".into(),
            )),
            Some(_) => {
                self.conn().execute(
                    "DELETE FROM sieve_scripts WHERE account_id = ?1 AND name = ?2",
                    params![account_id, name],
                )?;
                Ok(())
            }
        }
    }

    /// Whether `id` was seen for this account before it expired, and
    /// remembers it for `expiry` seconds from now. Used for "reply once
    /// every few days" and Sieve's duplicate test.
    pub fn sieve_seen(&self, account_id: i64, id: &str, expiry: u64) -> Result<bool> {
        let t = now();
        let conn = self.conn();
        let seen: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sieve_seen
             WHERE account_id = ?1 AND id = ?2 AND expires_at > ?3)",
            params![account_id, id, t],
            |r| r.get(0),
        )?;
        if !seen {
            let expires = t.saturating_add(i64::try_from(expiry).unwrap_or(i64::MAX / 2));
            conn.execute(
                "INSERT INTO sieve_seen(account_id, id, expires_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(account_id, id) DO UPDATE SET expires_at = ?3",
                params![account_id, id, expires],
            )?;
        }
        Ok(seen)
    }

    /// Forgets expired entries. Returns how many.
    pub fn sieve_seen_expire(&self) -> Result<usize> {
        Ok(self
            .conn()
            .execute("DELETE FROM sieve_seen WHERE expires_at <= ?1", [now()])?)
    }
}

fn row_to_script(r: &rusqlite::Row<'_>) -> rusqlite::Result<SieveScript> {
    Ok(SieveScript {
        id: r.get(0)?,
        name: r.get(1)?,
        content: r.get(2)?,
        active: r.get(3)?,
        updated_at: r.get(4)?,
    })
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

    #[test]
    fn rules_round_trip_and_checks() {
        let (_d, st, a) = store();
        assert_eq!(st.mail_rules(a).unwrap(), MailRules::default());
        let mut r = MailRules {
            forward_to: vec![" Bob@Example.org ".into(), "bob@example.org".into()],
            vacation: true,
            vacation_body: "Back on Monday".into(),
            ..MailRules::default()
        };
        r.validate("ana@example.com").unwrap();
        assert_eq!(r.forward_to, vec!["bob@example.org"]);
        st.set_mail_rules(a, &r).unwrap();
        assert_eq!(st.mail_rules(a).unwrap(), r);

        let mut own = MailRules {
            forward_to: vec!["ana@example.com".into()],
            ..MailRules::default()
        };
        assert!(own.validate("ana@example.com").is_err());
        let mut empty = MailRules {
            vacation: true,
            ..MailRules::default()
        };
        assert!(empty.validate("ana@example.com").is_err());
    }

    #[test]
    fn scripts_one_active_and_protected() {
        let (_d, st, a) = store();
        st.put_sieve_script(a, "main", "keep;").unwrap();
        st.put_sieve_script(a, "other", "discard;").unwrap();
        assert!(st.active_sieve(a).unwrap().is_none());
        st.set_active_sieve(a, Some("main")).unwrap();
        st.set_active_sieve(a, Some("other")).unwrap();
        let active: Vec<_> = st
            .sieve_scripts(a)
            .unwrap()
            .into_iter()
            .filter(|s| s.active)
            .collect();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].name, "other");
        assert!(st.delete_sieve_script(a, "other").is_err());
        st.rename_sieve_script(a, "other", "filters").unwrap();
        assert_eq!(st.active_sieve(a).unwrap().unwrap().name, "filters");
        assert!(st.set_active_sieve(a, Some("nope")).is_err());
        st.set_active_sieve(a, None).unwrap();
        st.delete_sieve_script(a, "filters").unwrap();
        assert!(st.put_sieve_script(a, "a/b", "keep;").is_err());
    }

    #[test]
    fn seen_ids_expire() {
        let (_d, st, a) = store();
        assert!(!st.sieve_seen(a, "x", 100).unwrap());
        assert!(st.sieve_seen(a, "x", 100).unwrap());
        assert!(!st.sieve_seen(a, "y", 0).unwrap());
        assert!(!st.sieve_seen(a, "y", 0).unwrap(), "expired at once");
        assert_eq!(st.sieve_seen_expire().unwrap(), 1);
    }
}

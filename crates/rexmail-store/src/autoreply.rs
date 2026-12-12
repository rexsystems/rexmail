//! Automatic replies for one address of an account (an alias, say
//! `info@`), and the reply texts a person keeps to reuse. The away reply
//! for all of an account's addresses stays in [`crate::MailRules`].
//!
//! Every reply starts switched off: nothing answers mail until its owner
//! turns it on.

use crate::{MAX_VACATION_BYTES, Result, Store, StoreError, normalize_address, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE auto_replies (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        address TEXT NOT NULL,
        subject TEXT NOT NULL DEFAULT '',
        body TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 0,
        start_at INTEGER,
        end_at INTEGER,
        days INTEGER NOT NULL DEFAULT 3,
        updated_at INTEGER NOT NULL,
        UNIQUE (account_id, address)
    );
    CREATE TABLE reply_templates (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        subject TEXT NOT NULL DEFAULT '',
        body TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        UNIQUE (account_id, name)
    );
"#;

/// Most per-address replies one account may keep.
pub const MAX_AUTO_REPLIES: usize = 50;
/// Most saved reply texts one account may keep.
pub const MAX_TEMPLATES: usize = 50;

/// An automatic reply for one of an account's addresses.
#[derive(Debug, Clone, PartialEq)]
pub struct AutoReply {
    pub id: i64,
    /// The address mail must be sent to for this reply to go out; the
    /// reply comes from it too.
    pub address: String,
    pub subject: String,
    pub body: String,
    /// Off until the owner turns it on.
    pub active: bool,
    /// Unix times; where given, the reply only goes out between them.
    /// With neither, it answers for as long as it is on.
    pub start_at: Option<i64>,
    pub end_at: Option<i64>,
    /// Days before the same sender gets the reply again.
    pub days: u32,
}

impl AutoReply {
    /// A new reply for `address`, switched off.
    pub fn new(address: &str, body: &str) -> Self {
        AutoReply {
            id: 0,
            address: address.to_owned(),
            subject: String::new(),
            body: body.to_owned(),
            active: false,
            start_at: None,
            end_at: None,
            days: 3,
        }
    }

    /// Whether it answers mail at Unix time `t`.
    pub fn answers_at(&self, t: i64) -> bool {
        self.active && self.start_at.is_none_or(|s| t >= s) && self.end_at.is_none_or(|e| t < e)
    }
}

/// A reply text kept to reuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyTemplate {
    pub id: i64,
    pub name: String,
    pub subject: String,
    pub body: String,
}

fn clean_subject(s: &str) -> Result<String> {
    let s = s.trim().replace(['\r', '\n'], " ");
    if s.chars().count() > 200 {
        return Err(StoreError::Invalid("the subject is too long".into()));
    }
    Ok(s)
}

fn check_body(b: &str) -> Result<()> {
    if b.trim().is_empty() {
        return Err(StoreError::Invalid("write the reply people get".into()));
    }
    if b.len() > MAX_VACATION_BYTES {
        return Err(StoreError::Invalid("the reply is too long".into()));
    }
    Ok(())
}

fn row_reply(r: &rusqlite::Row<'_>) -> rusqlite::Result<AutoReply> {
    Ok(AutoReply {
        id: r.get(0)?,
        address: r.get(1)?,
        subject: r.get(2)?,
        body: r.get(3)?,
        active: r.get(4)?,
        start_at: r.get(5)?,
        end_at: r.get(6)?,
        days: r.get(7)?,
    })
}

const REPLY_COLUMNS: &str = "id, address, subject, body, active, start_at, end_at, days";

impl Store {
    /// An account's per-address replies, by address.
    pub fn auto_replies(&self, account_id: i64) -> Result<Vec<AutoReply>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(&format!(
            "SELECT {REPLY_COLUMNS} FROM auto_replies WHERE account_id = ?1 ORDER BY address"
        ))?;
        let out = st
            .query_map([account_id], row_reply)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(out)
    }

    /// Adds or changes the reply for one address (matched by address,
    /// not id). The address must be one the account receives at.
    pub fn save_auto_reply(&self, account_id: i64, reply: &AutoReply) -> Result<AutoReply> {
        let mut r = reply.clone();
        r.address = normalize_address(&r.address)
            .map_err(|_| StoreError::Invalid(format!("{} is not an email address", r.address)))?;
        if !self.account_addresses(account_id)?.contains(&r.address) {
            return Err(StoreError::Invalid(format!(
                "{} is not one of your addresses",
                r.address
            )));
        }
        r.subject = clean_subject(&r.subject)?;
        check_body(&r.body)?;
        if let (Some(s), Some(e)) = (r.start_at, r.end_at)
            && e <= s
        {
            return Err(StoreError::Invalid(
                "the reply ends before it starts".into(),
            ));
        }
        if !(1..=60).contains(&r.days) {
            return Err(StoreError::Invalid(
                "the same sender gets the reply again after 1 to 60 days".into(),
            ));
        }
        let conn = self.conn();
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM auto_replies WHERE account_id = ?1 AND address = ?2)",
            params![account_id, r.address],
            |row| row.get(0),
        )?;
        if !exists {
            let n: i64 = conn.query_row(
                "SELECT COUNT(*) FROM auto_replies WHERE account_id = ?1",
                [account_id],
                |row| row.get(0),
            )?;
            if n as usize >= MAX_AUTO_REPLIES {
                return Err(StoreError::Invalid(format!(
                    "keep {MAX_AUTO_REPLIES} replies at most"
                )));
            }
        }
        let id: i64 = conn.query_row(
            "INSERT INTO auto_replies(account_id, address, subject, body, active, start_at,
                 end_at, days, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(account_id, address) DO UPDATE SET
                 subject = ?3, body = ?4, active = ?5, start_at = ?6, end_at = ?7,
                 days = ?8, updated_at = ?9
             RETURNING id",
            params![
                account_id,
                r.address,
                r.subject,
                r.body,
                r.active,
                r.start_at,
                r.end_at,
                r.days,
                now()
            ],
            |row| row.get(0),
        )?;
        r.id = id;
        Ok(r)
    }

    /// Removes one of an account's replies; true when there was one.
    pub fn delete_auto_reply(&self, account_id: i64, id: i64) -> Result<bool> {
        let n = self.conn().execute(
            "DELETE FROM auto_replies WHERE account_id = ?1 AND id = ?2",
            params![account_id, id],
        )?;
        Ok(n > 0)
    }

    /// The reply for mail sent to one of the addresses in `to`, if one
    /// is on right now. The first matching address wins.
    pub fn auto_reply_for(
        &self,
        account_id: i64,
        to: &[String],
        t: i64,
    ) -> Result<Option<AutoReply>> {
        if to.is_empty() {
            return Ok(None);
        }
        let replies = {
            let conn = self.conn();
            let mut st = conn.prepare_cached(&format!(
                "SELECT {REPLY_COLUMNS} FROM auto_replies WHERE account_id = ?1 AND active = 1"
            ))?;
            st.query_map([account_id], row_reply)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        Ok(to.iter().find_map(|a| {
            replies
                .iter()
                .find(|r| r.address.eq_ignore_ascii_case(a) && r.answers_at(t))
                .cloned()
        }))
    }

    /// An account's saved reply texts, by name.
    pub fn reply_templates(&self, account_id: i64) -> Result<Vec<ReplyTemplate>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT id, name, subject, body FROM reply_templates WHERE account_id = ?1
             ORDER BY name COLLATE NOCASE",
        )?;
        let out = st
            .query_map([account_id], |r| {
                Ok(ReplyTemplate {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    subject: r.get(2)?,
                    body: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(out)
    }

    /// Saves a reply text under its name, replacing one of the same name.
    pub fn save_reply_template(
        &self,
        account_id: i64,
        name: &str,
        subject: &str,
        body: &str,
    ) -> Result<ReplyTemplate> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 80 || name.contains(['\r', '\n']) {
            return Err(StoreError::Invalid(
                "give the template a name of 80 characters at most".into(),
            ));
        }
        let subject = clean_subject(subject)?;
        check_body(body)?;
        let conn = self.conn();
        let existing: Option<i64> = conn
            .query_row(
                "SELECT id FROM reply_templates WHERE account_id = ?1 AND name = ?2",
                params![account_id, name],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_none() {
            let n: i64 = conn.query_row(
                "SELECT COUNT(*) FROM reply_templates WHERE account_id = ?1",
                [account_id],
                |r| r.get(0),
            )?;
            if n as usize >= MAX_TEMPLATES {
                return Err(StoreError::Invalid(format!(
                    "keep {MAX_TEMPLATES} templates at most"
                )));
            }
        }
        let id: i64 = conn.query_row(
            "INSERT INTO reply_templates(account_id, name, subject, body, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(account_id, name) DO UPDATE SET subject = ?3, body = ?4, updated_at = ?5
             RETURNING id",
            params![account_id, name, subject, body, now()],
            |r| r.get(0),
        )?;
        Ok(ReplyTemplate {
            id,
            name: name.to_owned(),
            subject,
            body: body.to_owned(),
        })
    }

    /// Removes one saved reply text; true when there was one.
    pub fn delete_reply_template(&self, account_id: i64, id: i64) -> Result<bool> {
        let n = self.conn().execute(
            "DELETE FROM reply_templates WHERE account_id = ?1 AND id = ?2",
            params![account_id, id],
        )?;
        Ok(n > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store, i64) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        st.create_account("ana@example.com", "x").unwrap();
        st.add_alias("info@example.com", "ana@example.com").unwrap();
        let id = st
            .account_by_address("ana@example.com")
            .unwrap()
            .unwrap()
            .id;
        (dir, st, id)
    }

    #[test]
    fn replies_start_off_and_only_for_own_addresses() {
        let (_d, st, id) = store();
        let r = st
            .save_auto_reply(
                id,
                &AutoReply::new("Info@Example.com", "We answer within a day."),
            )
            .unwrap();
        assert!(!r.active);
        assert_eq!(r.address, "info@example.com");
        // Off, so nothing answers.
        assert!(
            st.auto_reply_for(id, &["info@example.com".into()], now())
                .unwrap()
                .is_none()
        );
        assert!(
            st.save_auto_reply(id, &AutoReply::new("someone@example.org", "x"))
                .is_err()
        );
        assert!(
            st.save_auto_reply(id, &AutoReply::new("info@example.com", "  "))
                .is_err()
        );
    }

    #[test]
    fn a_reply_answers_while_on_and_in_its_dates() {
        let (_d, st, id) = store();
        let mut r = AutoReply::new("info@example.com", "We answer within a day.");
        r.active = true;
        st.save_auto_reply(id, &r).unwrap();
        let to = vec!["ana@example.com".to_owned(), "info@example.com".to_owned()];
        let got = st.auto_reply_for(id, &to, now()).unwrap().unwrap();
        assert_eq!(got.body, "We answer within a day.");
        assert!(
            st.auto_reply_for(id, &["ana@example.com".into()], now())
                .unwrap()
                .is_none()
        );
        r.start_at = Some(now() + 3600);
        st.save_auto_reply(id, &r).unwrap();
        assert!(st.auto_reply_for(id, &to, now()).unwrap().is_none());
        assert_eq!(st.auto_replies(id).unwrap().len(), 1);
        assert!(st.delete_auto_reply(id, got.id).unwrap());
        assert!(st.auto_replies(id).unwrap().is_empty());
    }

    #[test]
    fn templates_are_kept_by_name() {
        let (_d, st, id) = store();
        st.save_reply_template(id, "Holiday", "Away", "Back on the 5th.")
            .unwrap();
        st.save_reply_template(id, "Holiday", "Away", "Back on the 6th.")
            .unwrap();
        st.save_reply_template(id, "Support", "", "We got your message.")
            .unwrap();
        let t = st.reply_templates(id).unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].body, "Back on the 6th.");
        assert!(st.save_reply_template(id, " ", "", "x").is_err());
        assert!(st.delete_reply_template(id, t[1].id).unwrap());
        assert_eq!(st.reply_templates(id).unwrap().len(), 1);
    }
}

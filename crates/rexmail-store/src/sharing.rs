//! Folders one person shares with others, with IMAP ACL rights
//! (RFC 4314). Nothing is shared until the folder's owner shares it.

use crate::{Mailbox, Result, Store, StoreError, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE mailbox_acl (
        mailbox_id INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        rights TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (mailbox_id, account_id)
    );
    CREATE INDEX mailbox_acl_account ON mailbox_acl(account_id);
"#;

/// Rights the owner of a folder holds, in RFC 4314 letters.
pub const OWNER_RIGHTS: &str = "lrswipkxtea";
/// Rights an owner can give someone else: see the folder (l), read (r),
/// keep seen state (s), change other flags (w), add messages (i), post
/// (p), mark deleted (t) and expunge (e). Creating and removing folders
/// and changing who has access stay with the owner.
pub const GRANTABLE_RIGHTS: &str = "lrswipte";
/// Most people one folder can be shared with.
pub const MAX_SHARES_PER_FOLDER: usize = 100;

/// Puts RFC 4314 rights letters in their usual order, mapping the old
/// `d` right (RFC 2086) onto `t` and `e`. Letters outside `allowed` are
/// refused.
pub fn normalize_rights(rights: &str, allowed: &str) -> Result<String> {
    let mut want = String::new();
    for c in rights.chars() {
        match c {
            'd' => want.push_str("te"),
            c if allowed.contains(c) => want.push(c),
            c => {
                return Err(StoreError::Invalid(format!(
                    "the right {c:?} can't be given here"
                )));
            }
        }
    }
    Ok(OWNER_RIGHTS.chars().filter(|c| want.contains(*c)).collect())
}

/// One person a folder is shared with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxShare {
    pub address: String,
    pub rights: String,
}

/// A folder someone else shares with this account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedMailbox {
    pub mailbox: Mailbox,
    pub owner: String,
    pub rights: String,
}

/// One of an owner's folders and someone it's shared with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareGrant {
    pub mailbox_id: i64,
    pub mailbox: String,
    pub address: String,
    pub rights: String,
}

impl Store {
    /// Gives `grantee` the `rights` on one of `owner`'s folders, replacing
    /// what they had; empty rights stop sharing it with them.
    pub fn share_mailbox(
        &self,
        owner: i64,
        mailbox: &str,
        grantee: &str,
        rights: &str,
    ) -> Result<()> {
        let _changing = self.changing();
        let rights = normalize_rights(rights, GRANTABLE_RIGHTS)?;
        let mb = self
            .mailbox(owner, mailbox)?
            .ok_or_else(|| StoreError::NotFound(mailbox.to_owned()))?;
        let who = self
            .account_by_address(grantee)?
            .ok_or_else(|| StoreError::NotFound(grantee.to_owned()))?;
        if who.id == owner {
            return Err(StoreError::Invalid(
                "a folder can't be shared with its owner".into(),
            ));
        }
        let conn = self.conn();
        if rights.is_empty() {
            conn.execute(
                "DELETE FROM mailbox_acl WHERE mailbox_id = ?1 AND account_id = ?2",
                params![mb.id, who.id],
            )?;
            return Ok(());
        }
        let existing: i64 = conn.query_row(
            "SELECT COUNT(*) FROM mailbox_acl WHERE mailbox_id = ?1 AND account_id != ?2",
            params![mb.id, who.id],
            |r| r.get(0),
        )?;
        if existing as usize >= MAX_SHARES_PER_FOLDER {
            return Err(StoreError::Invalid(format!(
                "a folder can be shared with at most {MAX_SHARES_PER_FOLDER} people"
            )));
        }
        conn.execute(
            "INSERT INTO mailbox_acl(mailbox_id, account_id, rights, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(mailbox_id, account_id) DO UPDATE SET rights = excluded.rights",
            params![mb.id, who.id, rights, now()],
        )?;
        Ok(())
    }

    /// Who a folder is shared with and what each may do.
    pub fn mailbox_acl(&self, mailbox_id: i64) -> Result<Vec<MailboxShare>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT a.address, m.rights FROM mailbox_acl m JOIN accounts a ON a.id = m.account_id
             WHERE m.mailbox_id = ?1 ORDER BY a.address",
        )?;
        let rows = st.query_map([mailbox_id], |r| {
            Ok(MailboxShare {
                address: r.get(0)?,
                rights: r.get(1)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every share an owner has made, folder by folder.
    pub fn shares_by(&self, owner: i64) -> Result<Vec<ShareGrant>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT b.id, b.name, a.address, m.rights FROM mailbox_acl m
             JOIN mailboxes b ON b.id = m.mailbox_id
             JOIN accounts a ON a.id = m.account_id
             WHERE b.account_id = ?1 ORDER BY b.name, a.address",
        )?;
        let rows = st.query_map([owner], |r| {
            Ok(ShareGrant {
                mailbox_id: r.get(0)?,
                mailbox: r.get(1)?,
                address: r.get(2)?,
                rights: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn shared_rows(
        &self,
        account: i64,
        extra: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<SharedMailbox>> {
        let conn = self.conn();
        let sql = format!(
            "SELECT b.id, b.account_id, b.name, b.uid_validity, b.uid_next, b.subscribed,
                    o.address, m.rights
             FROM mailbox_acl m
             JOIN mailboxes b ON b.id = m.mailbox_id
             JOIN accounts o ON o.id = b.account_id
             WHERE m.account_id = ?1 AND instr(m.rights, 'l') > 0 {extra}
             ORDER BY o.address, b.name"
        );
        let mut st = conn.prepare(&sql)?;
        let mut all: Vec<&dyn rusqlite::ToSql> = vec![&account];
        all.extend_from_slice(args);
        let rows = st.query_map(all.as_slice(), |r| {
            Ok(SharedMailbox {
                mailbox: Mailbox {
                    id: r.get(0)?,
                    account_id: r.get(1)?,
                    name: r.get(2)?,
                    uid_validity: r.get(3)?,
                    uid_next: r.get(4)?,
                    subscribed: r.get::<_, i64>(5)? != 0,
                },
                owner: r.get(6)?,
                rights: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Folders other people share with this account and that it may see.
    pub fn shared_with(&self, account: i64) -> Result<Vec<SharedMailbox>> {
        self.shared_rows(account, "", &[])
    }

    /// One folder another person shares with this account, by owner and
    /// name.
    pub fn shared_mailbox(
        &self,
        account: i64,
        owner: &str,
        name: &str,
    ) -> Result<Option<SharedMailbox>> {
        let name = if name.eq_ignore_ascii_case("INBOX") {
            "INBOX"
        } else {
            name
        };
        let owner = owner.to_ascii_lowercase();
        Ok(self
            .shared_rows(
                account,
                "AND o.address = ?2 AND b.name = ?3",
                &[&owner, &name],
            )?
            .into_iter()
            .next())
    }

    /// Whether `account` may read a message stored as `blob` in a folder
    /// that `owner` shares with it.
    pub fn shared_blob(&self, account: i64, owner: i64, blob: &str) -> Result<bool> {
        Ok(self
            .conn()
            .query_row(
                "SELECT 1 FROM messages m
                 JOIN mailboxes b ON b.id = m.mailbox_id
                 JOIN mailbox_acl a ON a.mailbox_id = b.id
                 WHERE m.blob = ?3 AND b.account_id = ?2 AND a.account_id = ?1
                   AND instr(a.rights, 'l') > 0 AND instr(a.rights, 'r') > 0
                 LIMIT 1",
                params![account, owner, blob],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// What an account may do in a folder: everything in its own, what it
    /// was given in a shared one, and `None` otherwise.
    pub fn rights_on(&self, account: i64, mailbox_id: i64) -> Result<Option<String>> {
        let conn = self.conn();
        let owner: Option<i64> = conn
            .query_row(
                "SELECT account_id FROM mailboxes WHERE id = ?1",
                [mailbox_id],
                |r| r.get(0),
            )
            .optional()?;
        match owner {
            None => Ok(None),
            Some(o) if o == account => Ok(Some(OWNER_RIGHTS.to_owned())),
            Some(_) => Ok(conn
                .query_row(
                    "SELECT rights FROM mailbox_acl WHERE mailbox_id = ?1 AND account_id = ?2",
                    params![mailbox_id, account],
                    |r| r.get(0),
                )
                .optional()?),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.add_domain("example.com").unwrap();
        s.create_account("ana@example.com", "x").unwrap();
        s.create_account("bob@example.com", "x").unwrap();
        (dir, s)
    }

    #[test]
    fn rights_are_put_in_order_and_checked() {
        assert_eq!(normalize_rights("rl", GRANTABLE_RIGHTS).unwrap(), "lr");
        assert_eq!(normalize_rights("lrd", GRANTABLE_RIGHTS).unwrap(), "lrte");
        assert_eq!(normalize_rights("", GRANTABLE_RIGHTS).unwrap(), "");
        assert!(normalize_rights("lra", GRANTABLE_RIGHTS).is_err());
        assert!(normalize_rights("lrx", GRANTABLE_RIGHTS).is_err());
    }

    #[test]
    fn nothing_is_shared_until_the_owner_shares_it() {
        let (_d, s) = store();
        let ana = s.account_by_address("ana@example.com").unwrap().unwrap().id;
        let bob = s.account_by_address("bob@example.com").unwrap().unwrap().id;
        let inbox = s.mailbox(ana, "INBOX").unwrap().unwrap();
        assert!(s.shared_with(bob).unwrap().is_empty());
        assert_eq!(s.rights_on(bob, inbox.id).unwrap(), None);
        assert_eq!(
            s.rights_on(ana, inbox.id).unwrap().as_deref(),
            Some(OWNER_RIGHTS)
        );

        s.share_mailbox(ana, "INBOX", "bob@example.com", "rls")
            .unwrap();
        let shared = s.shared_with(bob).unwrap();
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].owner, "ana@example.com");
        assert_eq!(shared[0].rights, "lrs");
        assert_eq!(
            s.shared_mailbox(bob, "ANA@example.com", "inbox")
                .unwrap()
                .unwrap()
                .mailbox
                .id,
            inbox.id
        );
        assert!(
            s.shared_mailbox(ana, "bob@example.com", "INBOX")
                .unwrap()
                .is_none()
        );
        assert_eq!(s.mailbox_acl(inbox.id).unwrap().len(), 1);
        assert_eq!(s.shares_by(ana).unwrap()[0].address, "bob@example.com");

        // Self, admin rights and unknown people are refused.
        assert!(
            s.share_mailbox(ana, "INBOX", "ana@example.com", "lr")
                .is_err()
        );
        assert!(
            s.share_mailbox(ana, "INBOX", "bob@example.com", "lra")
                .is_err()
        );
        assert!(
            s.share_mailbox(ana, "INBOX", "nobody@example.com", "lr")
                .is_err()
        );

        // Without `l` the folder isn't listed.
        s.share_mailbox(ana, "INBOX", "bob@example.com", "r")
            .unwrap();
        assert!(s.shared_with(bob).unwrap().is_empty());

        s.share_mailbox(ana, "INBOX", "bob@example.com", "")
            .unwrap();
        assert_eq!(s.rights_on(bob, inbox.id).unwrap(), None);

        // Deleting the folder ends its shares.
        s.create_mailbox(ana, "Team").unwrap();
        s.share_mailbox(ana, "Team", "bob@example.com", "lr")
            .unwrap();
        s.delete_mailbox(ana, "Team").unwrap();
        assert!(s.shared_with(bob).unwrap().is_empty());
    }
}

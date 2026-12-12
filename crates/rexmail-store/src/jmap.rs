//! What JMAP needs beyond IMAP's view of the store: messages by their
//! stable id across folders, and blobs a client uploaded before using them
//! in a message.
//!
//! Blob ids are content hashes, so knowing one proves nothing: an account
//! may only read a blob that one of its messages or its own uploads use.

use crate::{ListedMessage, MessageMeta, Result, Store, Summary, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE uploads (
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        blob TEXT NOT NULL,
        ctype TEXT NOT NULL,
        size INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (account_id, blob)
    );
    CREATE INDEX uploads_blob ON uploads(blob);

    -- Every change to a message or folder, so JMAP clients can ask what
    -- changed since their last look. Kept by triggers, so IMAP, SMTP and
    -- the webmail all feed it. kind: 'e' message, 'm' folder.
    CREATE TABLE changes (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        -- No foreign key: deleting an account deletes its folders, whose
        -- trigger writes here. Pruning clears what's left.
        account_id INTEGER NOT NULL,
        kind TEXT NOT NULL,
        item INTEGER NOT NULL,
        created INTEGER NOT NULL DEFAULT 0,
        destroyed INTEGER NOT NULL DEFAULT 0,
        at INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER))
    );
    CREATE INDEX changes_account ON changes(account_id, kind, seq);
    -- Changes up to here were dropped; older states can't be caught up.
    CREATE TABLE changes_floor (seq INTEGER NOT NULL);
    INSERT INTO changes_floor(seq) VALUES (0);

    CREATE TRIGGER changes_message_insert AFTER INSERT ON messages BEGIN
        INSERT INTO changes(account_id, kind, item, created)
            SELECT account_id, 'e', NEW.id, 1 FROM mailboxes WHERE id = NEW.mailbox_id;
        INSERT INTO changes(account_id, kind, item)
            SELECT account_id, 'm', id FROM mailboxes WHERE id = NEW.mailbox_id;
    END;
    CREATE TRIGGER changes_message_update AFTER UPDATE OF mailbox_id, flags ON messages
    WHEN OLD.mailbox_id IS NOT NEW.mailbox_id OR OLD.flags IS NOT NEW.flags BEGIN
        INSERT INTO changes(account_id, kind, item)
            SELECT account_id, 'e', NEW.id FROM mailboxes WHERE id = NEW.mailbox_id;
        INSERT INTO changes(account_id, kind, item)
            SELECT account_id, 'm', id FROM mailboxes WHERE id IN (OLD.mailbox_id, NEW.mailbox_id);
    END;
    CREATE TRIGGER changes_message_delete AFTER DELETE ON messages BEGIN
        INSERT INTO changes(account_id, kind, item, destroyed)
            SELECT account_id, 'e', OLD.id, 1 FROM mailboxes WHERE id = OLD.mailbox_id;
        INSERT INTO changes(account_id, kind, item)
            SELECT account_id, 'm', id FROM mailboxes WHERE id = OLD.mailbox_id;
    END;
    CREATE TRIGGER changes_mailbox_insert AFTER INSERT ON mailboxes BEGIN
        INSERT INTO changes(account_id, kind, item, created) VALUES (NEW.account_id, 'm', NEW.id, 1);
    END;
    CREATE TRIGGER changes_mailbox_update AFTER UPDATE OF name, subscribed ON mailboxes
    WHEN OLD.name IS NOT NEW.name OR OLD.subscribed IS NOT NEW.subscribed BEGIN
        INSERT INTO changes(account_id, kind, item) VALUES (NEW.account_id, 'm', NEW.id);
    END;
    -- Before, so the folder's messages can still be found: deleting the
    -- folder takes them along.
    CREATE TRIGGER changes_mailbox_delete BEFORE DELETE ON mailboxes BEGIN
        INSERT INTO changes(account_id, kind, item, destroyed)
            SELECT OLD.account_id, 'e', id, 1 FROM messages WHERE mailbox_id = OLD.id;
        INSERT INTO changes(account_id, kind, item, destroyed) VALUES (OLD.account_id, 'm', OLD.id, 1);
    END;
"#;

/// What a change log covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Email,
    Mailbox,
}

impl ChangeKind {
    fn tag(self) -> &'static str {
        match self {
            ChangeKind::Email => "e",
            ChangeKind::Mailbox => "m",
        }
    }
}

/// What changed since a state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    pub created: Vec<i64>,
    pub updated: Vec<i64>,
    pub destroyed: Vec<i64>,
    /// The state these changes lead to.
    pub new_state: u64,
    pub has_more: bool,
}

/// An uploaded blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    pub blob: String,
    pub ctype: String,
    pub size: u64,
    pub created_at: i64,
}

impl Store {
    /// The latest change of this kind for an account; 0 if none.
    pub fn change_state(&self, account_id: i64, kind: ChangeKind) -> Result<u64> {
        Ok(self.conn().query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM changes WHERE account_id = ?1 AND kind = ?2",
            params![account_id, kind.tag()],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }

    /// What changed after `since`, at most `max` items. `None` when
    /// `since` is older than the kept log, so the caller must start over.
    pub fn changes_since(
        &self,
        account_id: i64,
        kind: ChangeKind,
        since: u64,
        max: usize,
    ) -> Result<Option<Changes>> {
        let conn = self.conn();
        let floor: i64 = conn.query_row("SELECT seq FROM changes_floor", [], |r| r.get(0))?;
        if (since as i64) < floor {
            return Ok(None);
        }
        let latest: i64 = conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM changes WHERE account_id = ?1 AND kind = ?2",
            params![account_id, kind.tag()],
            |r| r.get(0),
        )?;
        if since as i64 > latest {
            return Ok(None);
        }
        let mut st = conn.prepare_cached(
            "SELECT seq, item, created, destroyed FROM changes
             WHERE account_id = ?1 AND kind = ?2 AND seq > ?3 ORDER BY seq",
        )?;
        let rows = st.query_map(params![account_id, kind.tag(), since as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, bool>(2)?,
                r.get::<_, bool>(3)?,
            ))
        })?;
        // Per item, in first-seen order: (created, destroyed).
        let mut order: Vec<i64> = Vec::new();
        let mut seen: std::collections::HashMap<i64, (bool, bool)> = Default::default();
        let mut new_state = since as i64;
        let mut has_more = false;
        for row in rows {
            let (seq, item, created, destroyed) = row?;
            let e = match seen.entry(item) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    if order.len() >= max.max(1) {
                        has_more = true;
                        break;
                    }
                    order.push(item);
                    v.insert((false, false))
                }
            };
            e.0 |= created;
            // A later row that isn't a destroy means the item came back,
            // which can't happen with these ids; keep the latest word.
            e.1 = destroyed;
            new_state = seq;
        }
        let mut out = Changes {
            new_state: new_state as u64,
            has_more,
            ..Default::default()
        };
        for item in order {
            match seen[&item] {
                (true, true) => {}
                (true, false) => out.created.push(item),
                (false, true) => out.destroyed.push(item),
                (false, false) => out.updated.push(item),
            }
        }
        Ok(Some(out))
    }

    /// Drops change log entries older than `max_age` seconds.
    pub fn prune_changes(&self, max_age: i64) -> Result<usize> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let cutoff = now() - max_age;
        let top: Option<i64> = tx.query_row(
            "SELECT MAX(seq) FROM changes WHERE at < ?1",
            [cutoff],
            |r| r.get(0),
        )?;
        let Some(top) = top else { return Ok(0) };
        let n = tx.execute("DELETE FROM changes WHERE seq <= ?1", [top])?;
        tx.execute("UPDATE changes_floor SET seq = MAX(seq, ?1)", [top])?;
        tx.commit()?;
        Ok(n)
    }

    /// One message of an account by its id, which stays the same when the
    /// message moves to another folder.
    pub fn message_by_id(&self, account_id: i64, id: i64) -> Result<Option<MessageMeta>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT m.id, m.mailbox_id, m.uid, m.blob, m.size, m.internal_date, m.flags
                 FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
                 WHERE m.id = ?1 AND b.account_id = ?2",
                params![id, account_id],
                Store::row_to_message,
            )
            .optional()?)
    }

    /// Every message of an account (or of one of its folders) with its
    /// summary, and its search text if asked for. Messages without a summary yet are
    /// left out.
    pub fn account_messages(
        &self,
        account_id: i64,
        mailbox_id: Option<i64>,
        with_search: bool,
    ) -> Result<Vec<ListedMessage>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT m.id, m.mailbox_id, m.uid, m.blob, m.size, m.internal_date, m.flags,
                    s.subject, s.from_name, s.from_addr, s.recipients, s.sent_at, s.preview,
                    s.attachments, CASE WHEN ?3 THEN s.search ELSE '' END
             FROM messages m
             JOIN mailboxes b ON b.id = m.mailbox_id
             JOIN summaries s ON s.blob = m.blob
             WHERE b.account_id = ?1 AND (?2 IS NULL OR m.mailbox_id = ?2)",
        )?;
        let rows = st.query_map(params![account_id, mailbox_id, with_search], |r| {
            Ok(ListedMessage {
                meta: Store::row_to_message(r)?,
                summary: Summary {
                    subject: r.get(7)?,
                    from_name: r.get(8)?,
                    from_addr: r.get(9)?,
                    recipients: r.get(10)?,
                    sent_at: r.get(11)?,
                    preview: r.get(12)?,
                    attachments: r.get(13)?,
                    search: r.get(14)?,
                },
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Records that an account uploaded a blob. Uploading the same bytes
    /// again only refreshes the time.
    pub fn add_upload(&self, account_id: i64, blob: &str, ctype: &str, size: u64) -> Result<()> {
        self.conn().execute(
            "INSERT INTO uploads(account_id, blob, ctype, size, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(account_id, blob) DO UPDATE SET created_at = excluded.created_at,
                ctype = excluded.ctype",
            params![account_id, blob, ctype, size as i64, now()],
        )?;
        Ok(())
    }

    pub fn upload(&self, account_id: i64, blob: &str) -> Result<Option<Upload>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT blob, ctype, size, created_at FROM uploads
                 WHERE account_id = ?1 AND blob = ?2",
                params![account_id, blob],
                |r| {
                    Ok(Upload {
                        blob: r.get(0)?,
                        ctype: r.get(1)?,
                        size: r.get::<_, i64>(2)? as u64,
                        created_at: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    /// Whether an account may read a blob: one of its messages or uploads
    /// uses it.
    pub fn account_has_blob(&self, account_id: i64, blob: &str) -> Result<bool> {
        Ok(self
            .conn()
            .query_row(
                "SELECT 1 FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
                   WHERE m.blob = ?2 AND b.account_id = ?1
                 UNION ALL
                 SELECT 1 FROM uploads WHERE blob = ?2 AND account_id = ?1
                 LIMIT 1",
                params![account_id, blob],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Total bytes an account has uploaded and not yet used or dropped.
    pub fn upload_bytes(&self, account_id: i64) -> Result<u64> {
        Ok(self.conn().query_row(
            "SELECT COALESCE(SUM(size), 0) FROM uploads WHERE account_id = ?1",
            [account_id],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }

    /// Drops uploads older than `max_age` seconds and the blobs nothing
    /// else uses. Returns how many uploads went.
    pub fn sweep_uploads(&self, max_age: i64) -> Result<usize> {
        let cutoff = now() - max_age;
        let blobs: Vec<String> = {
            let conn = self.conn();
            let mut st =
                conn.prepare("DELETE FROM uploads WHERE created_at < ?1 RETURNING blob")?;
            let rows = st.query_map([cutoff], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for b in &blobs {
            self.collect_blob(b)?;
        }
        Ok(blobs.len())
    }
}

#[cfg(test)]
mod tests {
    use crate::Store;

    #[test]
    fn blobs_are_scoped_to_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("a@example.com", "x").unwrap();
        let b = st.create_account("b@example.com", "x").unwrap();
        let blob = st.put_blob(b"Subject: hi\r\n\r\nhello\r\n").unwrap();
        assert!(!st.account_has_blob(a.id, &blob).unwrap());
        st.add_upload(a.id, &blob, "message/rfc822", 22).unwrap();
        assert!(st.account_has_blob(a.id, &blob).unwrap());
        assert!(!st.account_has_blob(b.id, &blob).unwrap());
        assert_eq!(st.upload_bytes(a.id).unwrap(), 22);

        let inbox = st.mailbox(b.id, "INBOX").unwrap().unwrap();
        let uid = st.append(inbox.id, &blob, 22, 0, &[]).unwrap();
        assert!(st.account_has_blob(b.id, &blob).unwrap());
        let m = st.message_by_uid(inbox.id, uid).unwrap().unwrap();
        assert!(st.message_by_id(b.id, m.id).unwrap().is_some());
        assert!(st.message_by_id(a.id, m.id).unwrap().is_none());

        // The upload goes, but the blob stays while b's message uses it.
        assert_eq!(st.sweep_uploads(-10).unwrap(), 1);
        assert!(!st.account_has_blob(a.id, &blob).unwrap());
        assert!(st.read_blob(&blob).is_ok());
    }

    #[test]
    fn changes_follow_every_write() {
        use super::ChangeKind::{Email, Mailbox};
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("a@example.com", "x").unwrap();
        let s0 = st.change_state(a.id, Email).unwrap();
        let m0 = st.change_state(a.id, Mailbox).unwrap();
        let inbox = st.mailbox(a.id, "INBOX").unwrap().unwrap();
        let blob = st.put_blob(b"Subject: x\r\n\r\nx\r\n").unwrap();
        let u1 = st.append(inbox.id, &blob, 10, 0, &[]).unwrap();
        let u2 = st.append(inbox.id, &blob, 10, 0, &[]).unwrap();
        let id1 = st.message_by_uid(inbox.id, u1).unwrap().unwrap().id;
        let id2 = st.message_by_uid(inbox.id, u2).unwrap().unwrap().id;
        let c = st.changes_since(a.id, Email, s0, 100).unwrap().unwrap();
        assert_eq!(c.created, vec![id1, id2]);
        assert!(c.updated.is_empty() && c.destroyed.is_empty());
        let s1 = c.new_state;
        assert_eq!(s1, st.change_state(a.id, Email).unwrap());
        let mb = st.changes_since(a.id, Mailbox, m0, 100).unwrap().unwrap();
        assert_eq!(mb.updated, vec![inbox.id]);

        // Same flags again is no change; new flags are.
        st.set_flags(inbox.id, u1, &[]).unwrap();
        assert_eq!(st.change_state(a.id, Email).unwrap(), s1);
        st.set_flags(inbox.id, u1, &["\\Seen".into()]).unwrap();
        let trash = st.mailbox(a.id, "Trash").unwrap().unwrap();
        st.move_messages(inbox.id, &[u2], trash.id).unwrap();
        let c = st.changes_since(a.id, Email, s1, 100).unwrap().unwrap();
        assert_eq!(c.updated, vec![id1, id2]);

        // Limits.
        let c = st.changes_since(a.id, Email, s1, 1).unwrap().unwrap();
        assert_eq!(c.updated, vec![id1]);
        assert!(c.has_more);

        // Deleting a folder destroys its messages; created-then-gone
        // items don't show.
        let f = st.create_mailbox(a.id, "Tmp").unwrap();
        let s2 = st.change_state(a.id, Email).unwrap();
        let m2 = st.change_state(a.id, Mailbox).unwrap();
        st.append(f.id, &blob, 10, 0, &[]).unwrap();
        st.delete_mailbox(a.id, "Tmp").unwrap();
        let c = st.changes_since(a.id, Email, s2, 100).unwrap().unwrap();
        assert!(c.created.is_empty() && c.destroyed.is_empty() && c.updated.is_empty());
        let mb = st.changes_since(a.id, Mailbox, m2, 100).unwrap().unwrap();
        assert_eq!(mb.destroyed, vec![f.id]);
        assert!(mb.created.is_empty());
        assert!(
            st.changes_since(a.id, Email, 1_000_000, 100)
                .unwrap()
                .is_none()
        );

        // Pruned history can't be caught up.
        assert!(st.prune_changes(-10).unwrap() > 0);
        assert!(st.changes_since(a.id, Email, s0, 100).unwrap().is_none());
        let now_state = st.change_state(a.id, Email).unwrap();
        assert_eq!(now_state, 0);
    }
}

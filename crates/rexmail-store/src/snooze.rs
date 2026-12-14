//! Snoozed mail: a message put away until a time. It waits in the
//! account's Snoozed folder and goes back where it came from when its time
//! comes, unread and with that time as its arrival, so it shows at the top.
//!
//! Each snooze points at the message by its id, which stays the same when
//! the message moves. Deleting the message deletes the snooze with it, and
//! a trigger drops the snooze when anything (IMAP, JMAP, the webmail) moves
//! the message out of Snoozed, so the person's own choice always wins.

use crate::{Mailbox, Result, Store, StoreError, join_flags, now, split_flags};
use rusqlite::{OptionalExtension, params};
use std::collections::HashMap;

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE snoozes (
        message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        until INTEGER NOT NULL,
        -- Where it goes back to; INBOX when that folder is gone.
        return_to INTEGER REFERENCES mailboxes(id) ON DELETE SET NULL,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX snoozes_until ON snoozes(until);
    CREATE INDEX snoozes_account ON snoozes(account_id);
    CREATE INDEX snoozes_return_to ON snoozes(return_to);
    -- Moved somewhere by hand: the person changed their mind.
    CREATE TRIGGER snoozes_message_moved AFTER UPDATE OF mailbox_id ON messages
    WHEN OLD.mailbox_id IS NOT NEW.mailbox_id BEGIN
        DELETE FROM snoozes WHERE message_id = NEW.id;
    END;
"#;

/// The folder snoozed mail waits in, made when first needed.
pub const SNOOZED_FOLDER: &str = "Snoozed";
/// Most messages one account may have snoozed.
pub const MAX_SNOOZED: usize = 10_000;
/// How far ahead a message may be snoozed, in seconds (a year and a day).
pub const MAX_SNOOZE_AHEAD: i64 = 366 * 86_400;

/// Checks a time to snooze until: in the future, within a year and a day.
pub fn check_snooze_until(until: i64, t: i64) -> Result<()> {
    if until <= t {
        return Err(StoreError::Invalid("pick a time that hasn't passed".into()));
    }
    if until > t + MAX_SNOOZE_AHEAD {
        return Err(StoreError::Invalid(
            "mail can be snoozed for a year at most".into(),
        ));
    }
    Ok(())
}

/// A message to bring back: its id, its account and where it goes.
struct Due {
    message_id: i64,
    account_id: i64,
    return_to: Option<i64>,
}

impl Store {
    /// The account's Snoozed folder, made if it isn't there yet.
    pub fn snooze_folder(&self, account_id: i64) -> Result<Mailbox> {
        if let Some(m) = self.mailbox(account_id, SNOOZED_FOLDER)? {
            return Ok(m);
        }
        match self.create_mailbox(account_id, SNOOZED_FOLDER) {
            Ok(m) => Ok(m),
            // Made by someone else in between.
            Err(StoreError::Exists(_)) => self
                .mailbox(account_id, SNOOZED_FOLDER)?
                .ok_or_else(|| StoreError::NotFound(SNOOZED_FOLDER.into())),
            Err(e) => Err(e),
        }
    }

    /// Snoozes messages of one of the account's own folders until `until`:
    /// they move to Snoozed and come back to this folder then. Messages
    /// already in Snoozed just get the new time. Returns how many were
    /// snoozed; UIDs that aren't there are skipped.
    pub fn snooze(
        &self,
        account_id: i64,
        mailbox_id: i64,
        uids: &[u32],
        until: i64,
    ) -> Result<usize> {
        let t = now();
        check_snooze_until(until, t)?;
        let from = match self.mailbox_by_id(mailbox_id)? {
            Some(m) if m.account_id == account_id => m,
            _ => return Err(StoreError::NotFound("folder".into())),
        };
        let snoozed = self.snooze_folder(account_id)?;
        let _changing = self.changing();
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let ids: Vec<(i64, u32)> = {
            let mut st = tx.prepare_cached(
                "SELECT id, uid FROM messages WHERE mailbox_id = ?1 ORDER BY uid",
            )?;
            let all = st
                .query_map([from.id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<(i64, u32)>>>()?;
            all.into_iter()
                .filter(|(_, uid)| uids.contains(uid))
                .collect()
        };
        let have: i64 = tx.query_row(
            "SELECT COUNT(*) FROM snoozes WHERE account_id = ?1",
            [account_id],
            |r| r.get(0),
        )?;
        if have as usize + ids.len() > MAX_SNOOZED {
            return Err(StoreError::Invalid(format!(
                "{MAX_SNOOZED} messages are snoozed already"
            )));
        }
        for (id, _) in &ids {
            let return_to = if from.id == snoozed.id {
                // Snoozed again: keep where it was going back to.
                tx.query_row(
                    "SELECT return_to FROM snoozes WHERE message_id = ?1",
                    [id],
                    |r| r.get::<_, Option<i64>>(0),
                )
                .optional()?
                .flatten()
            } else {
                let uid: u32 = tx.query_row(
                    "UPDATE mailboxes SET uid_next = uid_next + 1 WHERE id = ?1
                     RETURNING uid_next - 1",
                    [snoozed.id],
                    |r| r.get(0),
                )?;
                tx.execute(
                    "UPDATE messages SET mailbox_id = ?2, uid = ?3 WHERE id = ?1",
                    params![id, snoozed.id, uid],
                )?;
                Some(from.id)
            };
            tx.execute(
                "INSERT OR REPLACE INTO snoozes(message_id, account_id, until, return_to, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, account_id, until, return_to, t],
            )?;
        }
        tx.commit()?;
        Ok(ids.len())
    }

    /// When the snoozed messages of a folder come back, by UID.
    pub fn snoozes_in(&self, mailbox_id: i64) -> Result<HashMap<u32, i64>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT m.uid, s.until FROM snoozes s JOIN messages m ON m.id = s.message_id
             WHERE m.mailbox_id = ?1",
        )?;
        let rows = st.query_map([mailbox_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Brings snoozed messages of one of the account's folders back now,
    /// as they are (read stays read). Returns how many came back.
    pub fn unsnooze(&self, account_id: i64, mailbox_id: i64, uids: &[u32]) -> Result<usize> {
        match self.mailbox_by_id(mailbox_id)? {
            Some(m) if m.account_id == account_id => {}
            _ => return Err(StoreError::NotFound("folder".into())),
        }
        let due: Vec<Due> = {
            let conn = self.conn();
            let mut st = conn.prepare_cached(
                "SELECT s.message_id, s.account_id, s.return_to, m.uid
                 FROM snoozes s JOIN messages m ON m.id = s.message_id
                 WHERE m.mailbox_id = ?1 AND s.account_id = ?2",
            )?;
            let all = st
                .query_map(params![mailbox_id, account_id], |r| {
                    Ok((
                        Due {
                            message_id: r.get(0)?,
                            account_id: r.get(1)?,
                            return_to: r.get(2)?,
                        },
                        r.get::<_, u32>(3)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            all.into_iter()
                .filter(|(_, uid)| uids.contains(uid))
                .map(|(d, _)| d)
                .collect()
        };
        self.bring_back(&due, now(), false)
    }

    /// Brings back up to `limit` messages whose time has come, unread.
    /// Returns how many came back.
    pub fn wake_snoozed(&self, t: i64, limit: usize) -> Result<usize> {
        let due: Vec<Due> = {
            let conn = self.conn();
            let mut st = conn.prepare_cached(
                "SELECT message_id, account_id, return_to FROM snoozes
                 WHERE until <= ?1 ORDER BY until LIMIT ?2",
            )?;
            let rows = st.query_map(params![t, limit as i64], |r| {
                Ok(Due {
                    message_id: r.get(0)?,
                    account_id: r.get(1)?,
                    return_to: r.get(2)?,
                })
            })?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        self.bring_back(&due, t, true)
    }

    /// When the next snoozed message is due, if any is.
    pub fn next_snooze(&self) -> Result<Option<i64>> {
        Ok(self
            .conn()
            .query_row("SELECT MIN(until) FROM snoozes", [], |r| r.get(0))?)
    }

    /// Moves messages back to where they were snoozed from (INBOX if
    /// that folder is gone), with `t` as their arrival time so they show
    /// at the top, and drops their snoozes. All in one transaction, like
    /// any other move, so IMAP and JMAP clients see one change.
    fn bring_back(&self, due: &[Due], t: i64, unread: bool) -> Result<usize> {
        if due.is_empty() {
            return Ok(0);
        }
        let _changing = self.changing();
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let mut n = 0;
        for d in due {
            let current: Option<(i64, String)> = tx
                .query_row(
                    "SELECT mailbox_id, flags FROM messages WHERE id = ?1",
                    [d.message_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((current, flags)) = current else {
                tx.execute("DELETE FROM snoozes WHERE message_id = ?1", [d.message_id])?;
                continue;
            };
            let back: Option<i64> = match d.return_to {
                Some(id) => tx
                    .query_row(
                        "SELECT id FROM mailboxes WHERE id = ?1 AND account_id = ?2",
                        params![id, d.account_id],
                        |r| r.get(0),
                    )
                    .optional()?,
                None => None,
            };
            let to = match back {
                Some(id) => id,
                None => tx.query_row(
                    "SELECT id FROM mailboxes WHERE account_id = ?1 AND name = 'INBOX'",
                    [d.account_id],
                    |r| r.get(0),
                )?,
            };
            let mut flags = split_flags(&flags);
            if unread {
                flags.retain(|f| !f.eq_ignore_ascii_case("\\Seen"));
            }
            if to == current {
                tx.execute(
                    "UPDATE messages SET internal_date = ?2, flags = ?3 WHERE id = ?1",
                    params![d.message_id, t, join_flags(&flags)],
                )?;
            } else {
                let uid: u32 = tx.query_row(
                    "UPDATE mailboxes SET uid_next = uid_next + 1 WHERE id = ?1
                     RETURNING uid_next - 1",
                    [to],
                    |r| r.get(0),
                )?;
                tx.execute(
                    "UPDATE messages SET mailbox_id = ?2, uid = ?3, internal_date = ?4, flags = ?5
                     WHERE id = ?1",
                    params![d.message_id, to, uid, t, join_flags(&flags)],
                )?;
            }
            tx.execute("DELETE FROM snoozes WHERE message_id = ?1", [d.message_id])?;
            n += 1;
        }
        tx.commit()?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChangeKind;

    fn setup() -> (tempfile::TempDir, Store, i64) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("ana@example.com", "x").unwrap().id;
        (dir, st, a)
    }

    fn add(st: &Store, mailbox: i64, flags: &[&str]) -> u32 {
        let blob = st.put_blob(b"Subject: hi\r\n\r\nbody\r\n").unwrap();
        let flags: Vec<String> = flags.iter().map(|f| (*f).to_owned()).collect();
        st.append(mailbox, &blob, 21, 1000, &flags).unwrap()
    }

    #[test]
    fn times_must_be_ahead_and_within_a_year() {
        let t = 1_000_000;
        assert!(check_snooze_until(t, t).is_err());
        assert!(check_snooze_until(t + 60, t).is_ok());
        assert!(check_snooze_until(t + MAX_SNOOZE_AHEAD + 1, t).is_err());
    }

    #[test]
    fn snoozed_mail_comes_back_unread_at_the_top() {
        let (_d, st, a) = setup();
        let inbox = st.mailbox(a, "INBOX").unwrap().unwrap();
        let one = add(&st, inbox.id, &["\\Seen", "\\Flagged"]);
        let two = add(&st, inbox.id, &[]);
        assert!(st.mailbox(a, SNOOZED_FOLDER).unwrap().is_none());
        let until = now() + 3600;
        let jmap_before = st.change_state(a, ChangeKind::Email).unwrap();
        assert_eq!(st.snooze(a, inbox.id, &[one, 99], until).unwrap(), 1);
        let snoozed = st.mailbox(a, SNOOZED_FOLDER).unwrap().unwrap();
        let there = st.messages(snoozed.id).unwrap();
        assert_eq!(there.len(), 1);
        assert_eq!(st.messages(inbox.id).unwrap().len(), 1);
        assert_eq!(
            st.snoozes_in(snoozed.id).unwrap(),
            HashMap::from([(there[0].uid, until)])
        );
        // JMAP clients see the move.
        let changes = st
            .changes_since(a, ChangeKind::Email, jmap_before, 100)
            .unwrap()
            .unwrap();
        assert_eq!(changes.updated, vec![there[0].id]);

        // Not due yet.
        assert_eq!(st.wake_snoozed(until - 1, 10).unwrap(), 0);
        assert_eq!(st.next_snooze().unwrap(), Some(until));
        assert_eq!(st.wake_snoozed(until, 10).unwrap(), 1);
        let back = st.messages(inbox.id).unwrap();
        assert_eq!(back.len(), 2);
        let m = back.iter().find(|m| m.id == there[0].id).unwrap();
        assert!(m.uid > two, "a new UID, so IMAP clients see it arrive");
        assert_eq!(m.internal_date, until);
        assert_eq!(m.flags, vec!["\\Flagged".to_owned()]);
        assert!(st.messages(snoozed.id).unwrap().is_empty());
        assert_eq!(st.next_snooze().unwrap(), None);
    }

    #[test]
    fn mail_goes_back_to_its_folder_or_the_inbox() {
        let (_d, st, a) = setup();
        let work = st.create_mailbox(a, "Work").unwrap();
        let gone = st.create_mailbox(a, "Gone").unwrap();
        let w = add(&st, work.id, &[]);
        let g = add(&st, gone.id, &[]);
        let until = now() + 60;
        st.snooze(a, work.id, &[w], until).unwrap();
        st.snooze(a, gone.id, &[g], until).unwrap();
        st.delete_mailbox(a, "Gone").unwrap();
        assert_eq!(st.wake_snoozed(until, 10).unwrap(), 2);
        assert_eq!(st.messages(work.id).unwrap().len(), 1);
        let inbox = st.mailbox(a, "INBOX").unwrap().unwrap();
        assert_eq!(st.messages(inbox.id).unwrap().len(), 1);
    }

    #[test]
    fn moving_or_deleting_drops_the_snooze() {
        let (_d, st, a) = setup();
        let inbox = st.mailbox(a, "INBOX").unwrap().unwrap();
        let archive = st.mailbox(a, "Archive").unwrap().unwrap();
        let one = add(&st, inbox.id, &[]);
        let two = add(&st, inbox.id, &[]);
        let until = now() + 60;
        st.snooze(a, inbox.id, &[one, two], until).unwrap();
        let snoozed = st.snooze_folder(a).unwrap();
        let uids: Vec<u32> = st
            .messages(snoozed.id)
            .unwrap()
            .iter()
            .map(|m| m.uid)
            .collect();
        assert_eq!(uids.len(), 2);
        // One moved away by hand, the other deleted.
        st.move_messages(snoozed.id, &uids[..1], archive.id)
            .unwrap();
        st.set_flags(snoozed.id, uids[1], &["\\Deleted".into()])
            .unwrap();
        st.expunge(snoozed.id, None).unwrap();
        assert!(st.snoozes_in(snoozed.id).unwrap().is_empty());
        assert_eq!(st.next_snooze().unwrap(), None);
        assert_eq!(st.wake_snoozed(until, 10).unwrap(), 0);
        assert_eq!(st.messages(archive.id).unwrap().len(), 1);
    }

    #[test]
    fn snoozing_again_keeps_the_way_back() {
        let (_d, st, a) = setup();
        let work = st.create_mailbox(a, "Work").unwrap();
        let w = add(&st, work.id, &[]);
        st.snooze(a, work.id, &[w], now() + 60).unwrap();
        let snoozed = st.snooze_folder(a).unwrap();
        let uid = st.messages(snoozed.id).unwrap()[0].uid;
        let later = now() + 7200;
        assert_eq!(st.snooze(a, snoozed.id, &[uid], later).unwrap(), 1);
        assert_eq!(st.snoozes_in(snoozed.id).unwrap()[&uid], later);
        assert_eq!(st.wake_snoozed(now() + 120, 10).unwrap(), 0);
        assert_eq!(st.wake_snoozed(later, 10).unwrap(), 1);
        assert_eq!(st.messages(work.id).unwrap().len(), 1);
    }

    #[test]
    fn unsnoozing_brings_mail_back_as_it_is() {
        let (_d, st, a) = setup();
        let inbox = st.mailbox(a, "INBOX").unwrap().unwrap();
        let one = add(&st, inbox.id, &["\\Seen"]);
        st.snooze(a, inbox.id, &[one], now() + 3600).unwrap();
        let snoozed = st.snooze_folder(a).unwrap();
        let uid = st.messages(snoozed.id).unwrap()[0].uid;
        assert_eq!(st.unsnooze(a, snoozed.id, &[uid]).unwrap(), 1);
        let back = st.messages(inbox.id).unwrap();
        assert_eq!(back[0].flags, vec!["\\Seen".to_owned()]);
        assert_eq!(st.next_snooze().unwrap(), None);
    }

    #[test]
    fn only_the_owner_snoozes() {
        let (_d, st, a) = setup();
        let b = st.create_account("bob@example.com", "x").unwrap().id;
        let inbox = st.mailbox(a, "INBOX").unwrap().unwrap();
        let one = add(&st, inbox.id, &[]);
        assert!(matches!(
            st.snooze(b, inbox.id, &[one], now() + 60),
            Err(StoreError::NotFound(_))
        ));
        assert!(st.snooze(a, inbox.id, &[one], now() - 1).is_err());
        st.snooze(a, inbox.id, &[one], now() + 60).unwrap();
        let snoozed = st.snooze_folder(a).unwrap();
        let uid = st.messages(snoozed.id).unwrap()[0].uid;
        assert!(st.unsnooze(b, snoozed.id, &[uid]).is_err());
        assert_eq!(st.snoozes_in(snoozed.id).unwrap().len(), 1);
    }
}

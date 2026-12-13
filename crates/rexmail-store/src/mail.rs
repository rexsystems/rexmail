//! What the webmail and JMAP need on top of IMAP's view: a short summary
//! of each message (sender, subject, preview, text for searching), folder
//! counts and paged, searchable lists.
//!
//! Summaries are keyed by blob, so a message copied to three folders is
//! parsed once. They are filled in lazily by whoever reads them first.

use crate::{MessageMeta, Result, Store};
use rusqlite::{OptionalExtension, params};

/// What a message list shows about one message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub subject: String,
    pub from_name: String,
    pub from_addr: String,
    /// To and Cc, as display text.
    pub recipients: String,
    /// The Date header, seconds since the epoch, if it could be read.
    pub sent_at: Option<i64>,
    /// The start of the text, on one line.
    pub preview: String,
    pub attachments: u32,
    /// Lowercased subject, people and body text, for searching.
    pub search: String,
}

/// A message with its summary.
#[derive(Debug, Clone)]
pub struct ListedMessage {
    pub meta: MessageMeta,
    pub summary: Summary,
}

/// Which messages a list should hold.
#[derive(Debug, Clone, Default)]
pub struct ListFilter {
    /// Words that must all appear in the subject, people or text. Also
    /// understood: `"an exact phrase"`, `from:`, `to:`, `subject:`,
    /// `has:attachment`, `is:unread`, `is:read`, `is:flagged`, and
    /// `after:` and `before:` with a date like 2026-12-31.
    pub query: Option<String>,
    pub unread_only: bool,
    pub flagged_only: bool,
}

/// Messages and unread messages in one folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxCounts {
    pub mailbox_id: i64,
    pub total: u64,
    pub unread: u64,
}

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE summaries (
        blob TEXT PRIMARY KEY,
        subject TEXT NOT NULL,
        from_name TEXT NOT NULL,
        from_addr TEXT NOT NULL,
        recipients TEXT NOT NULL,
        sent_at INTEGER,
        preview TEXT NOT NULL,
        attachments INTEGER NOT NULL,
        search TEXT NOT NULL
    );
    CREATE INDEX messages_mailbox_date ON messages(mailbox_id, internal_date);
"#;

const UNSEEN: &str = "(' ' || m.flags || ' ') NOT LIKE '% \\Seen %'";
const FLAGGED: &str = "(' ' || m.flags || ' ') LIKE '% \\Flagged %'";

/// Most words and conditions one search may have.
const MAX_TERMS: usize = 12;

/// Splits a search at spaces, keeping what is in quotes together. The
/// flag tells whether the term started with a quote, which makes it plain
/// text even when it looks like an operator.
fn search_terms(q: &str) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut literal) = (false, false);
    for c in q.chars() {
        match c {
            '"' => {
                literal |= !quoted && cur.is_empty();
                quoted = !quoted;
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push((std::mem::take(&mut cur), literal));
                }
                literal = false;
            }
            c => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push((cur, literal));
    }
    out.truncate(MAX_TERMS);
    out
}

fn is_date(s: &str) -> bool {
    s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
}

/// The SQL condition for one search term, with `?` standing for its value.
fn term_condition(term: &str, literal: bool) -> (String, Option<String>) {
    if !literal && let Some((key, value)) = term.split_once(':') {
        let value = value.trim();
        let like = |col: &str| {
            (
                format!("{col} LIKE ? ESCAPE '\\'"),
                Some(like_pattern(value)),
            )
        };
        match (key.to_ascii_lowercase().as_str(), value) {
            (_, "") => {}
            ("from", _) => return like("(s.from_name || ' ' || s.from_addr)"),
            ("to", _) => return like("s.recipients"),
            ("subject", _) => return like("s.subject"),
            ("has", "attachment" | "attachments" | "file") => {
                return ("s.attachments > 0".into(), None);
            }
            ("is", "unread") => return (UNSEEN.into(), None),
            ("is", "read") => return (format!("NOT ({UNSEEN})"), None),
            ("is", "flagged" | "starred") => return (FLAGGED.into(), None),
            ("after" | "before", d) if is_date(d) => {
                let op = if key.eq_ignore_ascii_case("after") {
                    ">="
                } else {
                    "<"
                };
                return (
                    format!("m.internal_date {op} CAST(strftime('%s', ?) AS INTEGER)"),
                    Some(d.to_owned()),
                );
            }
            _ => {}
        }
    }
    (
        "s.search LIKE ? ESCAPE '\\'".into(),
        Some(like_pattern(&term.to_lowercase())),
    )
}

fn like_pattern(word: &str) -> String {
    let mut p = String::with_capacity(word.len() + 2);
    p.push('%');
    for c in word.chars() {
        if matches!(c, '%' | '_' | '\\') {
            p.push('\\');
        }
        p.push(c);
    }
    p.push('%');
    p
}

impl Store {
    /// Blobs in a folder that have no summary yet.
    pub fn blobs_without_summary(&self, mailbox_id: i64, limit: usize) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT DISTINCT m.blob FROM messages m
             LEFT JOIN summaries s ON s.blob = m.blob
             WHERE m.mailbox_id = ?1 AND s.blob IS NULL LIMIT ?2",
        )?;
        let rows = st.query_map(params![mailbox_id, limit as i64], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn put_summary(&self, blob: &str, s: &Summary) -> Result<()> {
        self.conn().execute(
            "INSERT OR REPLACE INTO summaries
             (blob, subject, from_name, from_addr, recipients, sent_at, preview, attachments, search)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                blob,
                s.subject,
                s.from_name,
                s.from_addr,
                s.recipients,
                s.sent_at,
                s.preview,
                s.attachments,
                s.search
            ],
        )?;
        Ok(())
    }

    pub fn summary(&self, blob: &str) -> Result<Option<Summary>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT subject, from_name, from_addr, recipients, sent_at, preview, attachments, search
                 FROM summaries WHERE blob = ?1",
                [blob],
                row_to_summary,
            )
            .optional()?)
    }

    pub(crate) fn forget_summary(&self, blob: &str) -> Result<()> {
        self.conn()
            .execute("DELETE FROM summaries WHERE blob = ?1", [blob])?;
        Ok(())
    }

    /// Message and unread counts for every folder of an account.
    pub fn mailbox_counts(&self, account_id: i64) -> Result<Vec<MailboxCounts>> {
        let conn = self.conn();
        let sql = format!(
            "SELECT b.id, COUNT(m.id), COALESCE(SUM(CASE WHEN m.id IS NOT NULL AND {UNSEEN} THEN 1 ELSE 0 END), 0)
             FROM mailboxes b LEFT JOIN messages m ON m.mailbox_id = b.id
             WHERE b.account_id = ?1 GROUP BY b.id"
        );
        let mut st = conn.prepare_cached(&sql)?;
        let rows = st.query_map([account_id], |r| {
            Ok(MailboxCounts {
                mailbox_id: r.get(0)?,
                total: r.get::<_, i64>(1)? as u64,
                unread: r.get::<_, i64>(2)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// One page of a folder, newest first, with the total that matched.
    /// Messages without a summary yet are left out, so fill summaries in
    /// first with [`Store::blobs_without_summary`].
    pub fn list_messages(
        &self,
        mailbox_id: i64,
        filter: &ListFilter,
        offset: usize,
        limit: usize,
    ) -> Result<(u64, Vec<ListedMessage>)> {
        let mut wh = String::from("m.mailbox_id = ?1");
        let mut args: Vec<String> = Vec::new();
        if filter.unread_only {
            wh.push_str(" AND ");
            wh.push_str(UNSEEN);
        }
        if filter.flagged_only {
            wh.push_str(" AND ");
            wh.push_str(FLAGGED);
        }
        if let Some(q) = &filter.query {
            for (term, literal) in search_terms(q) {
                let (cond, arg) = term_condition(&term, literal);
                wh.push_str(" AND ");
                if let Some(arg) = arg {
                    args.push(arg);
                    wh.push_str(&cond.replace('?', &format!("?{}", args.len() + 1)));
                } else {
                    wh.push_str(&cond);
                }
            }
        }
        let conn = self.conn();
        let mut params: Vec<&dyn rusqlite::ToSql> = vec![&mailbox_id];
        for a in &args {
            params.push(a);
        }
        let total: i64 = conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM messages m JOIN summaries s ON s.blob = m.blob WHERE {wh}"
            ),
            params.as_slice(),
            |r| r.get(0),
        )?;
        let limit_i = limit as i64;
        let offset_i = offset as i64;
        params.push(&limit_i);
        params.push(&offset_i);
        let n = params.len();
        let sql = format!(
            "SELECT m.id, m.mailbox_id, m.uid, m.blob, m.size, m.internal_date, m.flags,
                    s.subject, s.from_name, s.from_addr, s.recipients, s.sent_at, s.preview,
                    s.attachments, ''
             FROM messages m JOIN summaries s ON s.blob = m.blob
             WHERE {wh} ORDER BY m.internal_date DESC, m.uid DESC LIMIT ?{} OFFSET ?{}",
            n - 1,
            n
        );
        let mut st = conn.prepare(&sql)?;
        let rows = st.query_map(params.as_slice(), |r| {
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
                    search: String::new(),
                },
            })
        })?;
        Ok((total as u64, rows.collect::<rusqlite::Result<_>>()?))
    }

    /// One message in a folder by UID.
    pub fn message_by_uid(&self, mailbox_id: i64, uid: u32) -> Result<Option<MessageMeta>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, mailbox_id, uid, blob, size, internal_date, flags
                 FROM messages WHERE mailbox_id = ?1 AND uid = ?2",
                params![mailbox_id, uid],
                Store::row_to_message,
            )
            .optional()?)
    }
}

fn row_to_summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<Summary> {
    Ok(Summary {
        subject: r.get(0)?,
        from_name: r.get(1)?,
        from_addr: r.get(2)?,
        recipients: r.get(3)?,
        sent_at: r.get(4)?,
        preview: r.get(5)?,
        attachments: r.get(6)?,
        search: r.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_counts_and_searches() {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("a@example.com", "x").unwrap();
        let inbox = st.mailbox(a.id, "INBOX").unwrap().unwrap();
        for (i, subject) in ["Invoice 100%", "Lunch on Friday", "Invoice reminder"]
            .iter()
            .enumerate()
        {
            let raw = format!("Subject: {subject}\r\n\r\nbody {i}\r\n");
            let blob = st.put_blob(raw.as_bytes()).unwrap();
            let flags = if i == 1 {
                vec!["\\Seen".to_owned()]
            } else {
                vec![]
            };
            st.append(inbox.id, &blob, raw.len() as u32, 1000 + i as i64, &flags)
                .unwrap();
        }
        let missing = st.blobs_without_summary(inbox.id, 100).unwrap();
        assert_eq!(missing.len(), 3);
        for blob in &missing {
            let raw = String::from_utf8(st.read_blob(blob).unwrap()).unwrap();
            let subject = raw.lines().next().unwrap().trim_start_matches("Subject: ");
            st.put_summary(
                blob,
                &Summary {
                    subject: subject.into(),
                    search: subject.to_lowercase(),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        assert!(st.blobs_without_summary(inbox.id, 100).unwrap().is_empty());

        let counts = st.mailbox_counts(a.id).unwrap();
        let c = counts.iter().find(|c| c.mailbox_id == inbox.id).unwrap();
        assert_eq!((c.total, c.unread), (3, 2));

        let (total, page) = st
            .list_messages(inbox.id, &ListFilter::default(), 0, 2)
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(page[0].summary.subject, "Invoice reminder");
        assert_eq!(page.len(), 2);

        let f = ListFilter {
            query: Some("INVOICE".into()),
            ..Default::default()
        };
        assert_eq!(st.list_messages(inbox.id, &f, 0, 10).unwrap().0, 2);
        let f = ListFilter {
            query: Some("100%".into()),
            ..Default::default()
        };
        assert_eq!(st.list_messages(inbox.id, &f, 0, 10).unwrap().0, 1);
        let f = ListFilter {
            query: Some("_".into()),
            ..Default::default()
        };
        assert_eq!(st.list_messages(inbox.id, &f, 0, 10).unwrap().0, 0);
        let f = ListFilter {
            unread_only: true,
            ..Default::default()
        };
        assert_eq!(st.list_messages(inbox.id, &f, 0, 10).unwrap().0, 2);
        assert!(st.message_by_uid(inbox.id, 2).unwrap().is_some());
        assert!(st.message_by_uid(inbox.id, 9).unwrap().is_none());
    }

    #[test]
    fn searches_with_operators() {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("a@example.com", "x").unwrap();
        let inbox = st.mailbox(a.id, "INBOX").unwrap().unwrap().id;
        // 2026-01-10 and 2026-02-10.
        for (from, to, subject, body, files, date, flags) in [
            (
                "Ana <ana@x.org>",
                "bob@y.org",
                "Trip plan",
                "see you soon",
                0,
                1_768_003_200,
                "\\Seen",
            ),
            (
                "Bob <bob@y.org>",
                "ana@x.org",
                "Re: Trip",
                "plan the trip",
                2,
                1_770_681_600,
                "\\Flagged",
            ),
        ] {
            let blob = st.put_blob(subject.as_bytes()).unwrap();
            st.append(inbox, &blob, 1, date, &[flags.to_owned()])
                .unwrap();
            let (name, addr) = from.trim_end_matches('>').split_once(" <").unwrap();
            st.put_summary(
                &blob,
                &Summary {
                    subject: subject.into(),
                    from_name: name.into(),
                    from_addr: addr.into(),
                    recipients: to.into(),
                    attachments: files,
                    search: format!("{subject} {from} {to} {body} time 12:30").to_lowercase(),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let count = |q: &str| {
            let f = ListFilter {
                query: Some(q.into()),
                ..Default::default()
            };
            st.list_messages(inbox, &f, 0, 10).unwrap().0
        };
        for (q, n) in [
            ("trip", 2),
            ("trip ana", 2),
            ("from:ana", 1),
            ("FROM:Ana", 1),
            ("from:ana@x.org to:bob", 1),
            ("from:ana from:bob", 0),
            ("subject:re", 1),
            ("\"plan the trip\"", 1),
            ("subject:\"trip plan\"", 1),
            ("has:attachment", 1),
            ("is:unread", 1),
            ("is:read", 1),
            ("is:flagged trip", 1),
            ("after:2026-02-01", 1),
            ("before:2026-02-01", 1),
            ("after:2026-01-01 before:2026-03-01", 2),
            // Not operators: searched as they are.
            ("12:30", 2),
            ("after:noon", 0),
            ("\"from:ana\"", 0),
            ("from:%", 0),
            ("\"", 2),
        ] {
            assert_eq!(count(q), n, "{q}");
        }
    }
}

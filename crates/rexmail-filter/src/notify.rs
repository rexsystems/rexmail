//! Summaries of held mail, for the people who asked for them: a short
//! message in their inbox listing what the quarantine kept since the last
//! one, with a link to the page where they can release it.

use rexmail_store::{QuarantineDigest, Store, domain_of, time::rfc5322};

/// Messages one summary lists by name; the rest are counted.
pub const MAX_LISTED: u32 = 50;

/// Where summaries come from and where they point.
#[derive(Debug, Clone)]
pub struct Notices {
    /// This server's name, for the Message-ID.
    pub hostname: String,
    /// The web panel's address, without a trailing slash.
    pub url: String,
}

/// Sends every summary due at `t`. Returns how many went out.
pub fn send_due(st: &Store, notices: &Notices, t: i64) -> rexmail_store::Result<usize> {
    let mut sent = 0;
    for d in st.quarantine_digests_due(t, MAX_LISTED)? {
        let msg = digest_message(notices, &d, t);
        let blob = st.put_blob(&msg)?;
        st.deliver_to_inbox(d.account_id, &blob, msg.len() as u32)?;
        st.quarantine_digest_sent(d.account_id, t, d.last_item)?;
        sent += 1;
    }
    Ok(sent)
}

/// One line of text from what a sender wrote: no control characters,
/// no line breaks, at most `max` characters.
fn clean(s: &str, max: usize) -> String {
    let one: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let one = one.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > max {
        let mut cut: String = one.chars().take(max - 1).collect();
        cut.push('…');
        cut
    } else {
        one
    }
}

/// The summary itself, as a plain text message to the account.
pub fn digest_message(notices: &Notices, d: &QuarantineDigest, t: i64) -> Vec<u8> {
    let subject = if d.total == 1 {
        "1 message is waiting in your quarantine".to_owned()
    } else {
        format!("{} messages are waiting in your quarantine", d.total)
    };
    let mut body = String::from(
        "The spam filter held these messages instead of delivering them. \
         If one of them is mail you want, release it and it goes to your inbox.\r\n\r\n",
    );
    for i in &d.items {
        let from = if i.header_from.is_empty() {
            &i.mail_from
        } else {
            &i.header_from
        };
        let from = if from.is_empty() { "(no sender)" } else { from };
        let subject = if i.subject.trim().is_empty() {
            "(no subject)"
        } else {
            &i.subject
        };
        body.push_str(&format!(
            "{}\r\n  From: {}\r\n  Subject: {}\r\n\r\n",
            rfc5322(i.created_at),
            clean(from, 200),
            clean(subject, 200),
        ));
    }
    let left = d.total.saturating_sub(d.items.len() as u32);
    if left > 0 {
        body.push_str(&format!("And {left} more.\r\n\r\n"));
    }
    body.push_str(&format!(
        "Review them: {}/quarantine\r\n\r\nHeld mail is removed after a while. \
         You can turn these summaries off on the spam settings page.\r\n",
        notices.url
    ));
    format!(
        "From: Mail server <postmaster@{domain}>\r\nTo: <{to}>\r\nSubject: {subject}\r\n\
         Date: {date}\r\nMessage-ID: <quarantine.{account}.{last}.{t:x}@{host}>\r\n\
         Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{body}",
        domain = domain_of(&d.address),
        to = d.address,
        date = rfc5322(t),
        account = d.account_id,
        last = d.last_item,
        host = notices.hostname,
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rexmail_store::QuarantineItem;

    fn item(id: i64, from: &str, subject: &str) -> QuarantineItem {
        QuarantineItem {
            id,
            account_id: 1,
            address: "ana@example.com".into(),
            blob: String::new(),
            size: 10,
            mail_from: "bounce@example.net".into(),
            header_from: from.into(),
            subject: subject.into(),
            score: 12.0,
            reason: "spam".into(),
            created_at: 1_797_000_000,
        }
    }

    #[test]
    fn summaries_list_senders_on_one_line_each() {
        let n = Notices {
            hostname: "mail.example.com".into(),
            url: "https://mail.example.com".into(),
        };
        let d = QuarantineDigest {
            account_id: 1,
            address: "ana@example.com".into(),
            items: vec![
                item(4, "Win <win@example.net>", "Prize\r\nBcc: x@example.org"),
                item(5, "", "  "),
            ],
            total: 7,
            last_item: 9,
        };
        let m = String::from_utf8(digest_message(&n, &d, 1_797_000_100)).unwrap();
        let (head, body) = m.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("Subject: 7 messages are waiting in your quarantine"));
        assert!(head.contains("To: <ana@example.com>"));
        assert!(head.contains("From: Mail server <postmaster@example.com>"));
        assert!(!head.contains("Bcc"));
        assert!(body.contains("  Subject: Prize Bcc: x@example.org\r\n"));
        assert!(body.contains("  From: bounce@example.net\r\n  Subject: (no subject)"));
        assert!(body.contains("And 5 more."));
        assert!(body.contains("https://mail.example.com/quarantine"));
        assert_eq!(clean(&"a".repeat(300), 10).chars().count(), 10);
    }
}

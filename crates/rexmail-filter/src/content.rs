//! What the spam rules look at in a message, and the words Bayes counts.

use mail_parser::MessageParser;

/// Facts about a message's headers and body.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Content {
    pub subject: String,
    /// The From header's address, lowercase.
    pub from_address: String,
    pub from_name: String,
    pub reply_to_address: String,
    pub has_date: bool,
    /// Seconds between the Date header and now (positive: in the future).
    pub date_skew: Option<i64>,
    pub has_message_id: bool,
    /// An HTML body with no plain-text version.
    pub html_only: bool,
    /// Hosts of the links in the body.
    pub link_hosts: Vec<String>,
    pub attachment_names: Vec<String>,
    /// Hashed words for Bayes.
    pub tokens: Vec<u64>,
}

/// The most words one message adds to Bayes.
const MAX_TOKENS: usize = 1500;

pub fn read(raw: &[u8], now: i64) -> Content {
    let Some(parsed) = MessageParser::default().parse(raw) else {
        return Content {
            tokens: tokenize("", &String::from_utf8_lossy(raw)),
            ..Content::default()
        };
    };
    let msg = parsed.root();
    let first = |list: Option<mail_parser::AddressList<'_>>| {
        list.and_then(|l| {
            l.mailboxes().next().map(|m| {
                (
                    m.address().unwrap_or_default().to_ascii_lowercase(),
                    m.name().unwrap_or_default().to_owned(),
                )
            })
        })
        .unwrap_or_default()
    };
    let (from_address, from_name) = first(msg.from());
    let (reply_to_address, _) = first(msg.reply_to());
    let subject = msg.subject().unwrap_or_default().to_owned();
    let date = msg.date().map(|d| d.to_timestamp());

    let mut text = String::new();
    for t in msg.text_bodies().take(4) {
        text.push_str(&t);
        text.push('\n');
    }
    let mut html = String::new();
    for h in msg.html_bodies().take(4) {
        html.push_str(&h);
        html.push('\n');
    }
    // A part without a Content-Type is plain text.
    let has_plain = msg.text_body().any(|p| !p.is_content_type("text", "html"));
    let html_only = !has_plain && msg.html_body().any(|p| p.is_content_type("text", "html"));

    let mut link_hosts = Vec::new();
    for source in [&text, &html] {
        for host in link_hosts_in(source) {
            if link_hosts.len() < 200 && !link_hosts.contains(&host) {
                link_hosts.push(host);
            }
        }
    }
    let attachment_names = msg
        .attachments()
        .filter_map(|p| p.attachment_name().map(|n| n.to_ascii_lowercase()))
        .take(50)
        .collect();

    let mut tokens = tokenize(&subject, &text);
    let from_domain = from_address.rsplit_once('@').map_or("", |(_, d)| d);
    if !from_domain.is_empty() {
        tokens.push(hash("fd:", from_domain));
    }
    for h in &link_hosts {
        tokens.push(hash("url:", h));
    }
    tokens.sort_unstable();
    tokens.dedup();

    Content {
        subject,
        from_address,
        from_name,
        reply_to_address,
        has_date: date.is_some(),
        date_skew: date.map(|d| d - now),
        has_message_id: msg.message_id().is_some(),
        html_only,
        link_hosts,
        attachment_names,
        tokens,
    }
}

/// Hashed words of a subject and a body: lowercase, 3 to 24 letters or
/// digits, each once. Subject words are counted apart from body words.
pub fn tokenize(subject: &str, body: &str) -> Vec<u64> {
    let mut out = Vec::new();
    for (prefix, text) in [("s:", subject), ("", body)] {
        for word in text
            .split(|c: char| !(c.is_alphanumeric() || c == '\'' || c == '$' || c == '€'))
            .map(|w| w.trim_matches('\''))
        {
            let n = word.chars().count();
            if !(3..=24).contains(&n) || word.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            out.push(hash(prefix, &word.to_lowercase()));
            if out.len() >= MAX_TOKENS {
                break;
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// FNV-1a: fixed across builds, so stored counts stay valid after an
/// upgrade.
fn hash(prefix: &str, word: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in prefix.bytes().chain(word.bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn link_hosts_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    for scheme in ["http://", "https://"] {
        let mut rest = lower.as_str();
        while let Some(i) = rest.find(scheme) {
            rest = &rest[i + scheme.len()..];
            let end = rest
                .find(|c: char| {
                    matches!(
                        c,
                        '/' | '"' | '\'' | '<' | '>' | ' ' | '?' | '#' | ')' | '\n' | '\r' | '\t'
                    )
                })
                .unwrap_or(rest.len());
            let authority = &rest[..end];
            let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.split_once(']').map(|(h, _)| h))
                .unwrap_or_else(|| host.split(':').next().unwrap_or(host));
            if !host.is_empty() && host.len() <= 253 {
                out.push(host.trim_end_matches('.').to_owned());
            }
            if out.len() >= 200 {
                return out;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_parts_rules_need() {
        let raw = b"From: \"PayPal <service@example.net>\" <x@example.org>\r\n\
            Reply-To: win@example.net\r\nSubject: CASTIGI ACUM\r\n\
            Content-Type: text/html\r\n\r\n\
            <a href=\"http://192.0.2.4/login\">aici</a> <a href='https://Shop.Example.ORG:8443/x'>x</a>\r\n";
        let c = read(raw, 0);
        assert_eq!(c.from_address, "x@example.org");
        assert_eq!(c.from_name, "PayPal <service@example.net>");
        assert_eq!(c.reply_to_address, "win@example.net");
        assert!(!c.has_date && !c.has_message_id);
        assert!(c.html_only);
        assert_eq!(c.link_hosts, vec!["192.0.2.4", "shop.example.org"]);
        assert!(!c.tokens.is_empty());
    }

    #[test]
    fn plain_text_is_not_html_only() {
        let raw = b"From: a@example.org\r\nDate: Sat, 12 Dec 2026 10:00:00 +0000\r\n\
            Message-ID: <1@example.org>\r\nSubject: hi\r\n\r\nSalut, ce faci?\r\n";
        let c = read(raw, 1_797_069_600);
        assert!(!c.html_only);
        assert!(c.has_date && c.has_message_id);
        assert_eq!(c.date_skew, Some(0));
    }

    #[test]
    fn tokens_are_stable_and_case_blind() {
        assert_eq!(tokenize("", "Hello hello HELLO"), tokenize("", "hello"));
        assert_ne!(tokenize("hello", ""), tokenize("", "hello"));
        assert!(tokenize("", "a an 12345 x").is_empty());
        assert_eq!(hash("", "a"), 0xaf63_dc4c_8601_ec8c);
    }
}

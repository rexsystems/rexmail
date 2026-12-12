//! SEARCH keys: parsing and matching.

use crate::mime::{Entity, header_field};
use crate::parse::{SeqSet, Token};
use mail_parser::MessageParser;
use rexmail_store::MessageMeta;
use rexmail_store::time::parse_imap_date;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    All,
    /// A flag that must be set (`true`) or not set (`false`).
    Flag(String, bool),
    New,
    Old,
    Recent,
    Larger(u32),
    Smaller(u32),
    Uid(SeqSet),
    Seq(SeqSet),
    Not(Box<Key>),
    Or(Box<Key>, Box<Key>),
    And(Vec<Key>),
    Before(i64),
    On(i64),
    Since(i64),
    SentBefore(i64),
    SentOn(i64),
    SentSince(i64),
    /// Header name (lower case) and text to find in it.
    Header(String, String),
    Body(String),
    Text(String),
}

const MAX_KEYS: usize = 256;

/// Parses all search keys of a command (after an optional CHARSET).
pub fn parse_keys(args: &[Token]) -> Result<Key, String> {
    let mut it = args.iter().peekable();
    let mut keys = Vec::new();
    let mut budget = MAX_KEYS;
    while it.peek().is_some() {
        keys.push(parse_key(&mut it, 0, &mut budget)?);
    }
    if keys.is_empty() {
        return Err("missing search keys".into());
    }
    Ok(if keys.len() == 1 {
        keys.remove(0)
    } else {
        Key::And(keys)
    })
}

fn parse_key<'a, I>(
    it: &mut std::iter::Peekable<I>,
    depth: usize,
    budget: &mut usize,
) -> Result<Key, String>
where
    I: Iterator<Item = &'a Token>,
{
    if depth > 16 || *budget == 0 {
        return Err("search too complex".into());
    }
    *budget -= 1;
    let t = it.next().ok_or("missing search key")?;
    let atom = match t {
        Token::List(items) => {
            let mut sub = items.iter().peekable();
            let mut keys = Vec::new();
            while sub.peek().is_some() {
                keys.push(parse_key(&mut sub, depth + 1, budget)?);
            }
            if keys.is_empty() {
                return Err("empty search list".into());
            }
            return Ok(Key::And(keys));
        }
        Token::Atom(a) => a.to_ascii_uppercase(),
        _ => return Err("bad search key".into()),
    };
    let text = |it: &mut std::iter::Peekable<I>| -> Result<String, String> {
        it.next()
            .and_then(Token::text)
            .ok_or_else(|| format!("{atom} needs an argument"))
    };
    let date = |s: String| parse_imap_date(&s).ok_or_else(|| "bad date".to_owned());
    let num = |s: String| s.parse::<u32>().map_err(|_| "bad number".to_owned());
    let flag = |f: &str, on: bool| Key::Flag(f.to_owned(), on);
    Ok(match atom.as_str() {
        "ALL" => Key::All,
        "ANSWERED" => flag("\\Answered", true),
        "DELETED" => flag("\\Deleted", true),
        "DRAFT" => flag("\\Draft", true),
        "FLAGGED" => flag("\\Flagged", true),
        "SEEN" => flag("\\Seen", true),
        "UNANSWERED" => flag("\\Answered", false),
        "UNDELETED" => flag("\\Deleted", false),
        "UNDRAFT" => flag("\\Draft", false),
        "UNFLAGGED" => flag("\\Flagged", false),
        "UNSEEN" => flag("\\Seen", false),
        "KEYWORD" => Key::Flag(text(it)?, true),
        "UNKEYWORD" => Key::Flag(text(it)?, false),
        "NEW" => Key::New,
        "OLD" => Key::Old,
        "RECENT" => Key::Recent,
        "LARGER" => Key::Larger(num(text(it)?)?),
        "SMALLER" => Key::Smaller(num(text(it)?)?),
        "UID" => Key::Uid(SeqSet::parse(&text(it)?).ok_or("bad UID set")?),
        "NOT" => Key::Not(Box::new(parse_key(it, depth + 1, budget)?)),
        "OR" => {
            let a = parse_key(it, depth + 1, budget)?;
            let b = parse_key(it, depth + 1, budget)?;
            Key::Or(Box::new(a), Box::new(b))
        }
        "BEFORE" => Key::Before(date(text(it)?)?),
        "ON" => Key::On(date(text(it)?)?),
        "SINCE" => Key::Since(date(text(it)?)?),
        "SENTBEFORE" => Key::SentBefore(date(text(it)?)?),
        "SENTON" => Key::SentOn(date(text(it)?)?),
        "SENTSINCE" => Key::SentSince(date(text(it)?)?),
        "FROM" | "TO" | "CC" | "BCC" | "SUBJECT" => {
            Key::Header(atom.to_ascii_lowercase(), text(it)?)
        }
        "HEADER" => {
            let name = text(it)?.to_ascii_lowercase();
            Key::Header(name, text(it)?)
        }
        "BODY" => Key::Body(text(it)?),
        "TEXT" => Key::Text(text(it)?),
        _ => match SeqSet::parse(&atom) {
            Some(s) => Key::Seq(s),
            None => return Err(format!("unknown search key {atom}")),
        },
    })
}

/// Whether matching needs the message content.
pub fn needs_content(k: &Key) -> bool {
    match k {
        Key::Header(..) | Key::Body(_) | Key::Text(_) => true,
        Key::SentBefore(_) | Key::SentOn(_) | Key::SentSince(_) => true,
        Key::Not(a) => needs_content(a),
        Key::Or(a, b) => needs_content(a) || needs_content(b),
        Key::And(v) => v.iter().any(needs_content),
        _ => false,
    }
}

/// What one message offers to the matcher.
pub struct Candidate<'a> {
    pub seq: u32,
    pub max_seq: u32,
    pub max_uid: u32,
    pub meta: &'a MessageMeta,
    pub raw: Option<&'a [u8]>,
}

fn has_flag(meta: &MessageMeta, f: &str) -> bool {
    meta.flags.iter().any(|x| x.eq_ignore_ascii_case(f))
}

fn contains_ci(hay: &str, needle: &str) -> bool {
    needle.is_empty() || hay.to_lowercase().contains(&needle.to_lowercase())
}

fn day(ts: i64) -> i64 {
    ts.div_euclid(86_400) * 86_400
}

pub fn matches(k: &Key, c: &Candidate<'_>) -> bool {
    match k {
        Key::All => true,
        Key::Flag(f, on) => has_flag(c.meta, f) == *on,
        // Nothing is ever "recent": rexmail does not track sessions that way.
        Key::New | Key::Recent => false,
        Key::Old => true,
        Key::Larger(n) => c.meta.size > *n,
        Key::Smaller(n) => c.meta.size < *n,
        Key::Uid(s) => s.contains(c.meta.uid, c.max_uid),
        Key::Seq(s) => s.contains(c.seq, c.max_seq),
        Key::Not(a) => !matches(a, c),
        Key::Or(a, b) => matches(a, c) || matches(b, c),
        Key::And(v) => v.iter().all(|x| matches(x, c)),
        Key::Before(d) => day(c.meta.internal_date) < *d,
        Key::On(d) => day(c.meta.internal_date) == *d,
        Key::Since(d) => day(c.meta.internal_date) >= *d,
        Key::SentBefore(d) => sent(c).is_some_and(|t| day(t) < *d),
        Key::SentOn(d) => sent(c).is_some_and(|t| day(t) == *d),
        Key::SentSince(d) => sent(c).is_some_and(|t| day(t) >= *d),
        Key::Header(name, needle) => header_matches(c, name, needle),
        Key::Body(needle) => body_matches(c, needle),
        Key::Text(needle) => {
            body_matches(c, needle)
                || c.raw.is_some_and(|r| {
                    contains_ci(&String::from_utf8_lossy(Entity::parse(r).header), needle)
                })
        }
    }
}

fn sent(c: &Candidate<'_>) -> Option<i64> {
    let raw = c.raw?;
    let e = Entity::parse(raw);
    MessageParser::default()
        .parse_headers(e.header)?
        .date()
        .map(|d| d.to_timestamp())
}

fn header_matches(c: &Candidate<'_>, name: &str, needle: &str) -> bool {
    let Some(raw) = c.raw else { return false };
    let e = Entity::parse(raw);
    let Some(value) = header_field(e.header, name) else {
        return false;
    };
    if contains_ci(&value, needle) {
        return true;
    }
    // Also look at the decoded form, for encoded words.
    let Some(m) = MessageParser::default().parse_headers(e.header) else {
        return false;
    };
    let list = match name {
        "subject" => return m.subject().is_some_and(|s| contains_ci(s, needle)),
        "from" => m.from(),
        "to" => m.to(),
        "cc" => m.cc(),
        "bcc" => m.bcc(),
        "reply-to" => m.reply_to(),
        "sender" => m.sender(),
        _ => None,
    };
    list.is_some_and(|l| {
        l.mailboxes().any(|mb| {
            mb.name().is_some_and(|n| contains_ci(n, needle))
                || mb.address().is_some_and(|a| contains_ci(a, needle))
        })
    })
}

fn body_matches(c: &Candidate<'_>, needle: &str) -> bool {
    let Some(raw) = c.raw else { return false };
    if let Some(m) = MessageParser::default().parse(raw)
        && m.text_bodies().any(|t| contains_ci(&t, needle))
    {
        return true;
    }
    contains_ci(&String::from_utf8_lossy(Entity::parse(raw).body), needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(s: &str) -> Key {
        let c = crate::parse::parse_command(format!("a SEARCH {s}").as_bytes()).unwrap();
        parse_keys(&c.args).unwrap()
    }

    #[test]
    fn parses_and_matches() {
        let raw = b"Subject: =?utf-8?q?Factur=C4=83?=\r\nFrom: Ana <ana@ex.ro>\r\nDate: Sat, 12 Dec 2026 10:00:00 +0000\r\n\r\nPlata de 100 lei";
        let meta = MessageMeta {
            id: 1,
            mailbox_id: 1,
            uid: 5,
            blob: "x".into(),
            size: raw.len() as u32,
            internal_date: 1_797_076_800,
            flags: vec!["\\Seen".into()],
        };
        let c = Candidate {
            seq: 2,
            max_seq: 3,
            max_uid: 9,
            meta: &meta,
            raw: Some(raw),
        };
        for (q, want) in [
            ("ALL", true),
            ("UNSEEN", false),
            ("SEEN UID 5", true),
            ("UID 6:*", false),
            ("2", true),
            ("NOT 2", false),
            ("OR UNSEEN FROM ana", true),
            ("SUBJECT factură", true),
            ("FROM \"ana@ex.ro\"", true),
            ("BODY lei", true),
            ("TEXT factur", true),
            ("SENTON 12-Dec-2026", true),
            ("SENTBEFORE 12-Dec-2026", false),
            ("(LARGER 10 SMALLER 9999) HEADER Date 2026", true),
        ] {
            assert_eq!(matches(&keys(q), &c), want, "{q}");
        }
        assert!(!needs_content(&keys("UNSEEN UID 1:*")));
        assert!(needs_content(&keys("NOT BODY x")));
        let bad = crate::parse::parse_command(b"a SEARCH FOO").unwrap();
        assert!(parse_keys(&bad.args).is_err());
    }
}

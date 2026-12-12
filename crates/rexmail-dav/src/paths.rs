//! The URL space, and the checks that keep requests inside it:
//!
//! ```text
//! /dav/                                    root
//! /dav/principals/<address>/               principal
//! /dav/calendars/<address>/                calendar home
//! /dav/calendars/<address>/<calendar>/     calendar (also inbox, outbox)
//! /dav/calendars/<address>/<calendar>/<x>  calendar object
//! /dav/addressbooks/<address>/…            the same for contacts
//! ```

use crate::{BASE, db::Kind};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

/// Characters left as they are in hrefs we write.
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'@')
    .remove(b'+');

/// Longest resource or collection name.
pub const MAX_NAME: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Root,
    Principals,
    Principal(String),
    /// A calendar or contacts home of an account.
    Home(Kind, String),
    /// A collection in a home, by the name it has there.
    Collection(Kind, String, String),
    Object(Kind, String, String, String),
    /// The scheduling outbox, which only takes POST.
    Outbox(String),
}

pub fn encode(segment: &str) -> String {
    utf8_percent_encode(segment, SEGMENT).to_string()
}

/// Decodes one path segment and refuses what could step outside it.
fn segment(raw: &str) -> Option<String> {
    let s = percent_decode_str(raw).decode_utf8().ok()?.into_owned();
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.len() > MAX_NAME
        || s.chars().any(|c| c == '/' || c == '\\' || c.is_control())
    {
        return None;
    }
    Some(s)
}

/// Whether a collection name is one people may create: short and plain.
pub fn valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && !s.starts_with("shared-")
        && !matches!(s, "inbox" | "outbox")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '+'))
}

/// Parses a request path. `None` for anything outside the URL space.
pub fn parse(path: &str) -> Option<Target> {
    let rest = path.strip_prefix(BASE)?;
    if !(rest.is_empty() || rest.starts_with('/')) {
        return None;
    }
    let raw: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    if raw.len() > 4 {
        return None;
    }
    let segs: Vec<String> = raw.iter().map(|s| segment(s)).collect::<Option<_>>()?;
    let addr = |s: &String| s.to_lowercase();
    Some(match segs.as_slice() {
        [] => Target::Root,
        [p] if p == "principals" => Target::Principals,
        [p, a] if p == "principals" => Target::Principal(addr(a)),
        [h, a] => Target::Home(home_kind(h)?, addr(a)),
        [h, a, c] if h == "calendars" && c == "outbox" => Target::Outbox(addr(a)),
        [h, a, c] => Target::Collection(home_kind(h)?, addr(a), c.clone()),
        [h, a, c, o] => Target::Object(home_kind(h)?, addr(a), c.clone(), o.clone()),
        _ => return None,
    })
}

fn home_kind(s: &str) -> Option<Kind> {
    match s {
        "calendars" => Some(Kind::Calendar),
        "addressbooks" => Some(Kind::AddressBook),
        _ => None,
    }
}

/// Turns an href from a request body (a path or a full URL) into a path.
pub fn href_path(href: &str) -> String {
    let href = href.trim();
    let path = match href.find("://") {
        Some(i) => {
            let after = &href[i + 3..];
            match after.find('/') {
                Some(j) => &after[j..],
                None => "/",
            }
        }
        None => href,
    };
    path.split(['?', '#']).next().unwrap_or("").to_owned()
}

pub fn principal(addr: &str) -> String {
    format!("{BASE}/principals/{}/", encode(addr))
}

fn home_segment(kind: Kind) -> &'static str {
    match kind {
        Kind::AddressBook => "addressbooks",
        Kind::Calendar | Kind::Inbox => "calendars",
    }
}

pub fn home(kind: Kind, addr: &str) -> String {
    format!("{BASE}/{}/{}/", home_segment(kind), encode(addr))
}

pub fn collection(kind: Kind, addr: &str, slug: &str) -> String {
    format!("{}{}/", home(kind, addr), encode(slug))
}

pub fn outbox(addr: &str) -> String {
    format!("{}outbox/", home(Kind::Calendar, addr))
}

pub fn object(collection_href: &str, name: &str) -> String {
    format!("{collection_href}{}", encode(name))
}

/// The name a collection shared with someone has in their home.
pub fn shared_slug(id: i64) -> String {
    format!("shared-{id}")
}

pub fn parse_shared_slug(slug: &str) -> Option<i64> {
    slug.strip_prefix("shared-")?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_paths() {
        assert_eq!(parse("/dav"), Some(Target::Root));
        assert_eq!(parse("/dav/"), Some(Target::Root));
        assert_eq!(parse("/davx"), None);
        assert_eq!(parse("/other"), None);
        assert_eq!(
            parse("/dav/principals/Ana@Example.com/"),
            Some(Target::Principal("ana@example.com".into()))
        );
        assert_eq!(
            parse("/dav/calendars/ana@example.com"),
            Some(Target::Home(Kind::Calendar, "ana@example.com".into()))
        );
        assert_eq!(
            parse("/dav/addressbooks/ana%40example.com/default/x%20y.vcf"),
            Some(Target::Object(
                Kind::AddressBook,
                "ana@example.com".into(),
                "default".into(),
                "x y.vcf".into()
            ))
        );
        assert_eq!(
            parse("/dav/calendars/a@example.com/outbox/"),
            Some(Target::Outbox("a@example.com".into()))
        );
        assert_eq!(parse("/dav/files/a@example.com/"), None);
    }

    #[test]
    fn refuses_traversal() {
        for p in [
            "/dav/calendars/a@example.com/../b@example.com/",
            "/dav/calendars/a@example.com/%2e%2e/x",
            "/dav/calendars/a@example.com/default/a%2fb",
            "/dav/calendars/a@example.com/default/a%5cb",
            "/dav/calendars/a@example.com/default/%00",
            "/dav/calendars/a@example.com/default/%ff",
            "/dav/calendars/a@example.com/default/x/y",
        ] {
            assert_eq!(parse(p), None, "{p}");
        }
        let long = format!("/dav/calendars/a@example.com/default/{}", "x".repeat(300));
        assert_eq!(parse(&long), None);
    }

    #[test]
    fn hrefs() {
        assert_eq!(
            object(
                &collection(Kind::Calendar, "a@example.com", "work"),
                "a b.ics"
            ),
            "/dav/calendars/a@example.com/work/a%20b.ics"
        );
        assert_eq!(href_path("https://mail.example.com/dav/x?y"), "/dav/x");
        assert_eq!(href_path("/dav/x"), "/dav/x");
        assert!(valid_slug("work-2026"));
        assert!(!valid_slug("shared-1"));
        assert!(!valid_slug("inbox"));
        assert!(!valid_slug("a b"));
        assert_eq!(parse_shared_slug("shared-12"), Some(12));
    }
}

//! DNS records as the wizard sees them, and the small text rules for them.

use std::fmt;

/// A DNS record, either one we want or one that already exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The provider's id for an existing record.
    pub id: Option<String>,
    /// `A`, `AAAA`, `CNAME`, `MX`, `SRV` or `TXT`.
    pub kind: String,
    /// Full name without the trailing dot, in lower case.
    pub name: String,
    /// For TXT records: the text with quotes and splits removed. For SRV
    /// records: weight, port and target.
    pub content: String,
    pub priority: Option<u16>,
    /// Cloudflare only: whether traffic goes through its proxy. Mail
    /// records must never be proxied.
    pub proxied: Option<bool>,
}

impl Record {
    pub fn new(kind: &str, name: &str, content: &str) -> Self {
        Record {
            id: None,
            kind: kind.to_uppercase(),
            name: normalize_name(name),
            content: if kind.eq_ignore_ascii_case("TXT") {
                unquote_txt(content)
            } else {
                normalize_name(content)
            },
            priority: None,
            proxied: None,
        }
    }

    /// An SRV record: where a service of the domain runs. A target of `.`
    /// says the domain doesn't offer the service.
    pub fn srv(name: &str, priority: u16, weight: u16, port: u16, target: &str) -> Self {
        let target = match normalize_name(target) {
            t if t.is_empty() => ".".to_owned(),
            t => t,
        };
        let mut rec = Record::new("SRV", name, "").with_priority(priority);
        rec.content = format!("{weight} {port} {target}");
        rec
    }

    /// The port and target of an SRV record.
    pub fn srv_target(&self) -> Option<(u16, &str)> {
        let mut parts = self.content.split(' ').skip(1);
        let port = parts.next()?.parse().ok()?;
        (self.kind == "SRV").then_some((port, parts.next()?))
    }

    /// Records that only help mail apps find their settings. Mail works
    /// without them.
    pub fn is_discovery(&self) -> bool {
        matches!(self.kind.as_str(), "SRV" | "CNAME")
    }

    pub fn with_priority(mut self, priority: u16) -> Self {
        self.priority = Some(priority);
        self
    }

    /// Same kind, name and value. The provider id and proxy flag don't count.
    pub fn same_value(&self, other: &Record) -> bool {
        self.kind == other.kind
            && self.name == other.name
            && self.priority.unwrap_or(0) == other.priority.unwrap_or(0)
            && if self.kind == "TXT" {
                self.content == other.content
            } else {
                self.content.eq_ignore_ascii_case(&other.content)
            }
    }

    pub fn is_spf(&self) -> bool {
        self.kind == "TXT" && starts_with_tag(&self.content, "v=spf1")
    }

    pub fn is_dmarc(&self) -> bool {
        self.kind == "TXT" && starts_with_tag(&self.content, "v=DMARC1")
    }

    pub fn is_bimi(&self) -> bool {
        self.kind == "TXT" && starts_with_tag(&self.content, "v=BIMI1")
    }

    /// The value as it goes to the provider: TXT text is quoted and split
    /// into strings of at most 255 bytes, as DNS requires.
    pub fn wire_content(&self) -> String {
        if self.kind == "TXT" {
            quote_txt(&self.content)
        } else {
            self.content.clone()
        }
    }
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:<5} {}  ", self.kind, self.name)?;
        if let Some(p) = self.priority {
            write!(f, "{p} ")?;
        }
        if self.kind == "TXT" {
            // Keys are long and nobody reads them; everything else is shown.
            let max = if self.content.starts_with("v=DKIM1") {
                48
            } else {
                90
            };
            write!(f, "\"{}\"", shorten(&self.content, max))
        } else {
            f.write_str(&self.content)
        }
    }
}

fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let head: String = s.chars().take(max - 3).collect();
        format!("{head}...")
    }
}

fn starts_with_tag(content: &str, tag: &str) -> bool {
    let first = content.split([' ', ';']).next().unwrap_or("");
    first.eq_ignore_ascii_case(tag)
}

pub fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_lowercase()
}

/// Turns `"abc" "def"` (or plain `abc`) into `abcdef`.
pub fn unquote_txt(s: &str) -> String {
    let s = s.trim();
    if !s.starts_with('"') {
        return s.to_owned();
    }
    let mut out = String::new();
    let mut chars = s.chars();
    let mut inside = false;
    while let Some(c) = chars.next() {
        match (inside, c) {
            (false, '"') => inside = true,
            (true, '"') => inside = false,
            (true, '\\') => {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            }
            (true, c) => out.push(c),
            (false, _) => {}
        }
    }
    out
}

/// Turns text into one or more quoted strings of at most 255 bytes.
pub fn quote_txt(s: &str) -> String {
    let mut parts = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        let esc = matches!(c, '"' | '\\');
        if cur.len() + c.len_utf8() > 255 {
            parts.push(std::mem::take(&mut cur));
        }
        if esc {
            // The backslash is not part of the stored text, so it does not
            // count toward the 255.
            cur.push('\\');
        }
        cur.push(c);
    }
    parts.push(cur);
    parts
        .iter()
        .map(|p| format!("\"{p}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Adds the `mx` mechanism to an SPF record unless it is already there.
/// Everything else, including the `all` rule the owner chose, stays as it
/// was. Returns `None` when nothing needs to change.
pub fn merge_spf(existing: &str) -> Option<String> {
    let terms: Vec<&str> = existing.split_whitespace().collect();
    // `mx` and `mx/24` cover this domain's own MX hosts; `mx:other.org`
    // covers another domain's, so it doesn't count.
    let has_mx = terms.iter().skip(1).any(|t| {
        let t = t.strip_prefix('+').unwrap_or(t).to_ascii_lowercase();
        t == "mx" || t.starts_with("mx/")
    });
    if has_mx {
        return None;
    }
    let mut out = vec![terms.first().copied().unwrap_or("v=spf1"), "mx"];
    out.extend(terms.iter().skip(1));
    Some(out.join(" "))
}

/// The BIMI record of a domain: where its logo is and, if it has one, its
/// mark certificate. An empty `a=` says there is none.
pub fn bimi_record(domain: &str, logo: &str, certificate: &str) -> Record {
    Record::new(
        "TXT",
        &format!("default._bimi.{domain}"),
        &format!("v=BIMI1; l={logo}; a={certificate}"),
    )
}

/// The value of one tag of a `tag=value; ...` record, without case.
fn tag<'a>(content: &'a str, name: &str) -> Option<&'a str> {
    content.split(';').find_map(|t| {
        let (k, v) = t.split_once('=')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Why a DMARC record keeps a domain's BIMI logo from showing, if it
/// does: mail apps only show it when failing mail is quarantined or
/// rejected, all of it (`pct=100`), subdomains included.
pub fn bimi_dmarc_problem(dmarc: Option<&str>) -> Option<String> {
    let Some(dmarc) = dmarc else {
        return Some("the domain has no DMARC record; BIMI needs p=quarantine or p=reject".into());
    };
    let strict = |p: &str| p.eq_ignore_ascii_case("quarantine") || p.eq_ignore_ascii_case("reject");
    let p = tag(dmarc, "p").unwrap_or("none");
    if !strict(p) {
        return Some(format!(
            "the DMARC policy is p={p}; mail apps show the BIMI logo only with p=quarantine or p=reject"
        ));
    }
    if let Some(sp) = tag(dmarc, "sp")
        && !strict(sp)
    {
        return Some(format!(
            "the DMARC policy for subdomains is sp={sp}; BIMI needs quarantine or reject there too"
        ));
    }
    match tag(dmarc, "pct").map(str::parse::<u8>) {
        None | Some(Ok(100)) => None,
        Some(_) => Some(
            "the DMARC policy covers only part of the mail (pct below 100); BIMI needs pct=100"
                .into(),
        ),
    }
}

/// The address in a wanted DMARC record's `rua=mailto:` tag, if any.
pub fn dmarc_rua(content: &str) -> Option<&str> {
    content.split(';').find_map(|t| {
        let (k, v) = t.split_once('=')?;
        if !k.trim().eq_ignore_ascii_case("rua") {
            return None;
        }
        let v = v.trim();
        v.get(..7)
            .filter(|p| p.eq_ignore_ascii_case("mailto:"))
            .map(|_| &v[7..])
    })
}

/// Adds `mailto:<address>` to the report addresses (`rua`) of an existing
/// DMARC record. The policy and the other addresses stay as they are.
/// Returns `None` when the address is already there.
pub fn merge_dmarc_rua(existing: &str, address: &str) -> Option<String> {
    let want = format!("mailto:{address}");
    let mut tags: Vec<String> = existing
        .split(';')
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect();
    let rua = tags.iter_mut().find(|t| {
        t.split_once('=')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("rua"))
    });
    match rua {
        Some(tag) => {
            let (_, list) = tag.split_once('=').unwrap_or_default();
            let mut uris: Vec<&str> = list
                .split(',')
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .collect();
            // A size limit (`!10m`) may follow the address.
            if uris
                .iter()
                .any(|u| u.split('!').next().unwrap_or(u).eq_ignore_ascii_case(&want))
            {
                return None;
            }
            uris.push(&want);
            *tag = format!("rua={}", uris.join(","));
        }
        None => tags.push(format!("rua={want}")),
    }
    Some(tags.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bimi_records_and_their_dmarc_needs() {
        let r = bimi_record("x.org", "https://mail.x.org/.well-known/bimi/x.org.svg", "");
        assert!(r.is_bimi() && !r.is_dmarc());
        assert_eq!(r.name, "default._bimi.x.org");
        assert_eq!(
            r.content,
            "v=BIMI1; l=https://mail.x.org/.well-known/bimi/x.org.svg; a="
        );
        assert!(bimi_dmarc_problem(None).is_some());
        for bad in [
            "v=DMARC1; p=none",
            "v=DMARC1",
            "v=DMARC1; p=reject; pct=50",
            "v=DMARC1; p=quarantine; sp=none",
            "v=DMARC1; p=reject; pct=lots",
        ] {
            assert!(bimi_dmarc_problem(Some(bad)).is_some(), "{bad}");
        }
        for good in [
            "v=DMARC1; p=reject",
            "v=DMARC1;p=Quarantine;pct=100;rua=mailto:d@x.org",
            "v=DMARC1; p=reject; sp=quarantine",
        ] {
            assert_eq!(bimi_dmarc_problem(Some(good)), None, "{good}");
        }
    }

    #[test]
    fn dmarc_report_addresses_are_added() {
        assert_eq!(
            dmarc_rua("v=DMARC1; p=none; rua=mailto:d@x.org"),
            Some("d@x.org")
        );
        assert_eq!(dmarc_rua("v=DMARC1; p=none"), None);
        assert_eq!(
            merge_dmarc_rua("v=DMARC1; p=reject", "d@x.org").as_deref(),
            Some("v=DMARC1; p=reject; rua=mailto:d@x.org")
        );
        assert_eq!(
            merge_dmarc_rua(
                "v=DMARC1;p=reject;rua=mailto:a@vendor.com;pct=100",
                "d@x.org"
            )
            .as_deref(),
            Some("v=DMARC1; p=reject; rua=mailto:a@vendor.com,mailto:d@x.org; pct=100")
        );
        assert_eq!(
            merge_dmarc_rua("v=DMARC1; p=none; RUA=mailto:D@x.org!10m", "d@x.org"),
            None
        );
    }

    #[test]
    fn txt_quoting_round_trips() {
        let long = "p=".to_owned() + &"A".repeat(400);
        let q = quote_txt(&long);
        assert!(q.starts_with("\"p=AAA"));
        assert_eq!(q.matches('"').count(), 4);
        assert_eq!(unquote_txt(&q), long);
        assert_eq!(unquote_txt("v=spf1 mx -all"), "v=spf1 mx -all");
        assert_eq!(unquote_txt(r#""a\"b""#), "a\"b");
        assert_eq!(unquote_txt(&quote_txt("a\"b\\c")), "a\"b\\c");
        for part in q.split("\" \"") {
            assert!(part.trim_matches('"').len() <= 255);
        }
    }

    #[test]
    fn spf_merge_keeps_what_was_there() {
        assert_eq!(merge_spf("v=spf1 mx -all"), None);
        assert_eq!(merge_spf("v=spf1 +mx ~all"), None);
        assert_eq!(
            merge_spf("v=spf1 include:_spf.google.com ~all").as_deref(),
            Some("v=spf1 mx include:_spf.google.com ~all")
        );
        assert_eq!(merge_spf("v=spf1").as_deref(), Some("v=spf1 mx"));
    }

    #[test]
    fn recognizes_spf_and_dmarc() {
        assert!(Record::new("TXT", "x.org", "\"v=spf1 -all\"").is_spf());
        assert!(!Record::new("TXT", "x.org", "v=spf10").is_spf());
        assert!(Record::new("TXT", "_dmarc.x.org", "v=DMARC1;p=none").is_dmarc());
        assert!(Record::new("TXT", "_dmarc.x.org", "V=dmarc1; p=none").is_dmarc());
    }

    #[test]
    fn srv_records() {
        let r = Record::srv("_IMAPS._tcp.x.org.", 0, 1, 993, "Mail.x.org.");
        assert_eq!(r.name, "_imaps._tcp.x.org");
        assert_eq!(r.content, "1 993 mail.x.org");
        assert_eq!(r.srv_target(), Some((993, "mail.x.org")));
        assert_eq!(r.to_string(), "SRV   _imaps._tcp.x.org  0 1 993 mail.x.org");
        let none = Record::srv("_pop3._tcp.x.org", 0, 0, 0, ".");
        assert_eq!(none.srv_target(), Some((0, ".")));
        assert_eq!(Record::new("MX", "x.org", "a 1 b").srv_target(), None);
    }

    #[test]
    fn values_compare_without_case_or_dots() {
        let a = Record::new("MX", "Example.org.", "Mail.Example.org.").with_priority(10);
        let b = Record::new("MX", "example.org", "mail.example.org").with_priority(10);
        assert!(a.same_value(&b));
        assert!(!a.same_value(&b.clone().with_priority(20)));
    }
}

//! The spam score: points from the sender checks, from what the message
//! looks like, from blocklists and from Bayes, added up. Each rule that
//! fires is named in the `X-Spam-Status` header so people can see why.

use crate::{AuthFacts, Check, Dmarc, DmarcPolicy, Spf, content::Content};
use mail_auth::MessageAuthenticator;
use std::net::IpAddr;

/// A message's score and the rules behind it.
#[derive(Debug, Clone, PartialEq)]
pub struct Score {
    pub total: f64,
    pub rules: Vec<(String, f64)>,
}

impl Score {
    pub fn from_rules(rules: Vec<(String, f64)>) -> Self {
        let total = (rules.iter().map(|(_, p)| p).sum::<f64>() * 10.0).round() / 10.0;
        Self { total, rules }
    }

    /// `X-Spam-Score` and `X-Spam-Status` lines, with CRLFs. "Yes" means
    /// the score reaches the default Junk threshold; each account's own
    /// threshold decides where the message goes.
    pub fn headers(&self) -> String {
        let tests = if self.rules.is_empty() {
            "none".to_owned()
        } else {
            self.rules
                .iter()
                .map(|(n, p)| format!("{n}({p:.1})"))
                .collect::<Vec<_>>()
                .join(",\r\n\t")
        };
        let yes = if self.total >= rexmail_store::DEFAULT_JUNK_SCORE {
            "Yes"
        } else {
            "No"
        };
        format!(
            "X-Spam-Score: {:.1}\r\nX-Spam-Status: {yes}, score={:.1}\r\n\ttests={tests}\r\n",
            self.total, self.total
        )
    }
}

const DANGEROUS: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta",
    "jar", "msi", "ps1", "lnk", "iso", "img", "cpl", "reg", "dll",
];
const MACRO_DOCS: &[&str] = &["docm", "xlsm", "pptm", "xlam", "dotm"];

fn domain_of(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, d)| d)
}

/// `a` is `b` or one of its subdomains, or the other way round.
fn related(a: &str, b: &str) -> bool {
    let sub = |x: &str, y: &str| x == y || x.strip_suffix(y).is_some_and(|r| r.ends_with('.'));
    sub(a, b) || sub(b, a)
}

/// The rules that fire for the sender checks and the content.
pub fn rules(auth: &AuthFacts, c: &Content) -> Vec<(String, f64)> {
    let mut out: Vec<(&str, f64)> = Vec::new();
    match auth.spf {
        Spf::Fail => out.push(("SPF_FAIL", 3.0)),
        Spf::SoftFail => out.push(("SPF_SOFTFAIL", 1.5)),
        Spf::None => out.push(("SPF_NONE", 0.5)),
        _ => {}
    }
    let from_domain = auth.from_domain.as_str();
    if auth.dkim_pass.iter().any(|d| related(d, from_domain)) {
        out.push(("DKIM_ALIGNED", -1.0));
    } else if auth.dkim_fail > 0 {
        out.push(("DKIM_FAIL", 1.5));
    }
    match (auth.dmarc, auth.dmarc_policy) {
        (Dmarc::Pass, _) => out.push(("DMARC_PASS", -1.0)),
        (Dmarc::Fail, DmarcPolicy::Reject) => out.push(("DMARC_FAIL_REJECT", 6.0)),
        (Dmarc::Fail, DmarcPolicy::Quarantine) => out.push(("DMARC_FAIL_QUARANTINE", 4.0)),
        (Dmarc::Fail, DmarcPolicy::None) => out.push(("DMARC_FAIL", 1.5)),
        _ => {}
    }
    if auth.arc_pass && auth.dmarc == Dmarc::Fail {
        out.push(("ARC_FORWARDED", -1.0));
    }
    if auth.iprev == Check::Fail {
        out.push(("NO_REVERSE_DNS", 1.0));
    }
    if !c.has_date {
        out.push(("MISSING_DATE", 1.0));
    }
    if let Some(skew) = c.date_skew
        && !(-365 * 86_400..=86_400).contains(&skew)
    {
        out.push(("DATE_FAR_OFF", 1.5));
    }
    if !c.has_message_id {
        out.push(("MISSING_MESSAGE_ID", 1.0));
    }
    if c.subject.trim().is_empty() {
        out.push(("EMPTY_SUBJECT", 0.5));
    } else {
        let letters: Vec<char> = c.subject.chars().filter(|ch| ch.is_alphabetic()).collect();
        if letters.len() >= 8 && letters.iter().all(|ch| ch.is_uppercase()) {
            out.push(("SUBJECT_ALL_CAPS", 1.5));
        }
    }
    // "PayPal <service@paypal.example>" <someone@else.example>
    if let Some(at) = c.from_name.find('@') {
        let named = c.from_name[at + 1..]
            .trim_end_matches(|ch: char| !ch.is_alphanumeric())
            .to_ascii_lowercase();
        if !named.is_empty() && !related(&named, domain_of(&c.from_address)) {
            out.push(("FROM_NAME_OTHER_ADDRESS", 2.5));
        }
    }
    let reply_domain = domain_of(&c.reply_to_address);
    if !reply_domain.is_empty() && !related(reply_domain, domain_of(&c.from_address)) {
        out.push(("REPLY_TO_OTHER_DOMAIN", 1.0));
    }
    if c.html_only {
        out.push(("HTML_ONLY", 0.7));
    }
    if c.link_hosts.iter().any(|h| h.parse::<IpAddr>().is_ok()) {
        out.push(("LINK_TO_IP_ADDRESS", 2.5));
    }
    if c.link_hosts.len() > 10 {
        out.push(("MANY_LINK_HOSTS", 1.0));
    }
    let ext = |n: &String| {
        n.rsplit_once('.')
            .map(|(_, e)| e.to_owned())
            .unwrap_or_default()
    };
    if c.attachment_names
        .iter()
        .any(|n| DANGEROUS.contains(&ext(n).as_str()))
    {
        out.push(("DANGEROUS_ATTACHMENT", 10.0));
    } else if c
        .attachment_names
        .iter()
        .any(|n| MACRO_DOCS.contains(&ext(n).as_str()))
    {
        out.push(("MACRO_DOCUMENT", 3.0));
    }
    out.into_iter().map(|(n, p)| (n.to_owned(), p)).collect()
}

/// The blocklists (`zones`) that list `ip`.
pub async fn blocklisted(
    resolver: &MessageAuthenticator,
    ip: IpAddr,
    zones: &[String],
) -> Vec<String> {
    let rev = crate::testdns::reverse_name(ip);
    let rev = rev
        .strip_suffix(".in-addr.arpa")
        .or_else(|| rev.strip_suffix(".ip6.arpa"))
        .unwrap_or(&rev)
        .to_owned();
    let mut hits = Vec::new();
    for zone in zones {
        let name = format!("{rev}.{zone}.");
        if let Ok(e) = resolver.ipv4_lookup_raw(&name).await
            && e.entry.iter().any(|a| {
                let o = a.octets();
                // 127.255.255.x is how lists say "you may not ask".
                o[0] == 127 && !(o[1] == 255 && o[2] == 255)
            })
        {
            hits.push(zone.clone());
        }
    }
    hits
}

/// A rule name for a blocklist zone: `BLOCKLIST_` and the zone in
/// capitals, dots as underscores.
pub fn blocklist_rule(zone: &str) -> String {
    let z: String = zone
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("BLOCKLIST_{z}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> AuthFacts {
        AuthFacts {
            header: String::new(),
            spf: Spf::Pass,
            dkim_pass: vec!["example.com".into()],
            dkim_fail: 0,
            dmarc: Dmarc::Pass,
            dmarc_policy: DmarcPolicy::Reject,
            from_domain: "example.com".into(),
            arc_pass: false,
            iprev: Check::Pass,
        }
    }

    fn names(r: &[(String, f64)]) -> Vec<&str> {
        r.iter().map(|(n, _)| n.as_str()).collect()
    }

    #[test]
    fn clean_mail_scores_low() {
        let c = Content {
            subject: "Ședința de luni".into(),
            from_address: "ana@example.com".into(),
            has_date: true,
            date_skew: Some(10),
            has_message_id: true,
            ..Default::default()
        };
        let s = Score::from_rules(rules(&auth(), &c));
        assert_eq!(names(&s.rules), vec!["DKIM_ALIGNED", "DMARC_PASS"]);
        assert_eq!(s.total, -2.0);
        assert!(
            s.headers()
                .starts_with("X-Spam-Score: -2.0\r\nX-Spam-Status: No, score=-2.0")
        );
    }

    #[test]
    fn phishing_scores_high() {
        let a = AuthFacts {
            spf: Spf::Fail,
            dkim_pass: vec![],
            dmarc: Dmarc::Fail,
            dmarc_policy: DmarcPolicy::Quarantine,
            iprev: Check::Fail,
            ..auth()
        };
        let c = Content {
            subject: "CONTUL TAU A FOST BLOCAT".into(),
            from_address: "x@example.org".into(),
            from_name: "Banca <alerte@example.com>".into(),
            reply_to_address: "win@example.net".into(),
            html_only: true,
            link_hosts: vec!["192.0.2.4".into()],
            attachment_names: vec!["factura.pdf.exe".into()],
            ..Default::default()
        };
        let s = Score::from_rules(rules(&a, &c));
        for rule in [
            "SPF_FAIL",
            "DMARC_FAIL_QUARANTINE",
            "NO_REVERSE_DNS",
            "MISSING_DATE",
            "MISSING_MESSAGE_ID",
            "SUBJECT_ALL_CAPS",
            "FROM_NAME_OTHER_ADDRESS",
            "REPLY_TO_OTHER_DOMAIN",
            "HTML_ONLY",
            "LINK_TO_IP_ADDRESS",
            "DANGEROUS_ATTACHMENT",
        ] {
            assert!(names(&s.rules).contains(&rule), "{rule} in {:?}", s.rules);
        }
        assert!(s.total > 20.0, "{}", s.total);
        assert!(s.headers().contains("X-Spam-Status: Yes"));
    }

    #[test]
    fn subdomains_count_as_the_same_sender() {
        assert!(related("mail.example.com", "example.com"));
        assert!(related("example.com", "news.example.com"));
        assert!(!related("badexample.com", "example.com"));
        assert_eq!(blocklist_rule("bl.example.net"), "BLOCKLIST_BL_EXAMPLE_NET");
    }
}

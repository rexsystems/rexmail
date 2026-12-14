//! Working out which DNS changes a domain needs, by comparing the records
//! rexmail wants with the ones that already exist.
//!
//! The rule is simple: never silently remove or change something somebody
//! else set up. Adding a record, fixing our own record, or adding `mx` to an
//! SPF record goes ahead; anything that would replace a record pointing
//! elsewhere is marked so the owner confirms it first.

use crate::records::{Record, bimi_record, dmarc_rua, merge_dmarc_rua, merge_spf};
use rexmail_autoconfig::Services;
use rexmail_store::{Bimi, DkimKeyRecord};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// Already right.
    Keep,
    /// Add a new record.
    Create,
    /// Change an existing record (or several) into the new one.
    Update,
}

#[derive(Debug, Clone)]
pub struct Change {
    pub kind: ChangeKind,
    /// The record as it should be.
    pub new: Record,
    /// Existing records this change rewrites or removes. The first one is
    /// rewritten in place when it has the same type; the rest are removed.
    pub old: Vec<Record>,
    /// One line on why, for the owner.
    pub why: String,
    /// True when the change replaces something set up by somebody else,
    /// so the owner has to say yes to it on its own.
    pub needs_confirmation: bool,
}

impl Change {
    fn keep(new: Record, why: impl Into<String>) -> Self {
        Change {
            kind: ChangeKind::Keep,
            new,
            old: Vec::new(),
            why: why.into(),
            needs_confirmation: false,
        }
    }

    fn create(new: Record, why: impl Into<String>) -> Self {
        Change {
            kind: ChangeKind::Create,
            new,
            old: Vec::new(),
            why: why.into(),
            needs_confirmation: false,
        }
    }

    fn update(new: Record, old: Vec<Record>, why: impl Into<String>, confirm: bool) -> Self {
        Change {
            kind: ChangeKind::Update,
            new,
            old,
            why: why.into(),
            needs_confirmation: confirm,
        }
    }
}

/// What the wizard wants to publish.
pub struct Wanted<'a> {
    pub domain: &'a str,
    pub hostname: &'a str,
    pub keys: &'a [DkimKeyRecord],
    /// Where DMARC reports go, usually the admin address.
    pub dmarc_reports: Option<&'a str>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// What mail apps can connect to.
    pub services: &'a Services,
    /// The BIMI logo's and certificate's addresses, when the domain has
    /// a logo.
    pub bimi: Option<(&'a str, &'a str)>,
}

/// Where a domain's BIMI logo is: its address elsewhere, or for an
/// uploaded one the panel's `/.well-known/bimi/<domain>.svg`. `None` when
/// the panel isn't on HTTPS, as BIMI logos must be.
pub fn bimi_logo_url(b: &Bimi, public_url: &str, domain: &str) -> Option<String> {
    if b.svg.is_none() {
        return (!b.logo_url.is_empty()).then(|| b.logo_url.clone());
    }
    let base = public_url.trim_end_matches('/');
    base.to_ascii_lowercase()
        .starts_with("https://")
        .then(|| format!("{base}/.well-known/bimi/{domain}.svg"))
}

/// The records the domain needs, in the order they are shown.
pub fn wanted_records(w: &Wanted<'_>) -> Vec<Record> {
    let mut out = Vec::new();
    if let Some(ip) = w.ipv4 {
        out.push(Record::new("A", w.hostname, &ip.to_string()));
    }
    if let Some(ip) = w.ipv6 {
        out.push(Record::new("AAAA", w.hostname, &ip.to_string()));
    }
    for r in rexmail_mailauth::recommended_records(w.domain, w.hostname, w.keys) {
        let mut rec = Record::new(r.kind, &r.name, &r.value);
        if let Some(p) = r.priority {
            rec = rec.with_priority(p);
        }
        if rec.is_dmarc()
            && let Some(addr) = w.dmarc_reports
        {
            rec.content = format!("{}; rua=mailto:{addr}", rec.content);
        }
        out.push(rec);
    }
    if let Some((logo, certificate)) = w.bimi {
        out.push(bimi_record(w.domain, logo, certificate));
    }
    out.extend(discovery_records(w.domain, w.services));
    out
}

/// The records mail apps find their settings with, from the address alone:
/// SRV records for mail (RFC 6186, RFC 8314), filter scripts (RFC 5804),
/// JMAP (RFC 8620), calendars and contacts (RFC 6764) and Outlook, and the
/// `autoconfig` name Thunderbird asks.
///
/// There is deliberately no `autodiscover` name: Outlook would try it over
/// HTTPS before the SRV record and warn that the certificate is for another
/// name.
pub fn discovery_records(domain: &str, s: &Services) -> Vec<Record> {
    let mut out = Vec::new();
    let mut srv = |service: &str, port: u16, target: &str| {
        let name = format!("_{service}._tcp.{domain}");
        out.push(Record::srv(&name, 0, 1, port, target));
    };
    for (service, port) in [
        ("imaps", s.imaps),
        ("imap", s.imap),
        ("submissions", s.submissions),
        ("submission", s.submission),
        ("sieve", s.managesieve),
    ] {
        if let Some(port) = port {
            srv(service, port, &s.hostname);
        }
    }
    if let Some(web) = &s.web {
        for service in ["jmap", "caldavs", "carddavs", "autodiscover"] {
            srv(service, web.port, &web.host);
        }
        out.push(Record::new(
            "CNAME",
            &format!("autoconfig.{domain}"),
            &web.host,
        ));
    }
    out
}

/// Compares what we want with what exists and returns one change per
/// wanted record.
pub fn plan(wanted: &[Record], existing: &[Record]) -> Vec<Change> {
    wanted.iter().map(|w| plan_one(w, existing)).collect()
}

fn plan_one(want: &Record, existing: &[Record]) -> Change {
    let here: Vec<&Record> = existing.iter().filter(|r| r.name == want.name).collect();
    let of_kind = |k: &str| -> Vec<Record> {
        here.iter()
            .filter(|r| r.kind == k)
            .map(|r| (*r).clone())
            .collect()
    };
    match want.kind.as_str() {
        "MX" => {
            let mx = of_kind("MX");
            if mx.iter().any(|r| r.same_value(want)) {
                let others: Vec<_> = mx.iter().filter(|r| !r.same_value(want)).collect();
                if others.is_empty() {
                    Change::keep(want.clone(), "already points here")
                } else {
                    let names: Vec<_> = others.iter().map(|r| r.content.as_str()).collect();
                    Change::keep(
                        want.clone(),
                        format!(
                            "already points here; {} also receive mail",
                            names.join(", ")
                        ),
                    )
                }
            } else if mx.is_empty() {
                Change::create(want.clone(), "sends the domain's mail to this server")
            } else {
                let names: Vec<_> = mx.iter().map(|r| r.content.as_str()).collect();
                Change::update(
                    want.clone(),
                    mx.clone(),
                    format!(
                        "mail for the domain now goes to {}; this moves it here",
                        names.join(", ")
                    ),
                    true,
                )
            }
        }
        "A" | "AAAA" => {
            let cname = of_kind("CNAME");
            let same = of_kind(&want.kind);
            if !cname.is_empty() {
                let mut old = cname;
                old.extend(same);
                return Change::update(
                    want.clone(),
                    old,
                    format!("{} is an alias for another name now", want.name),
                    true,
                );
            }
            let matching = same.iter().find(|r| r.same_value(want));
            let others: Vec<Record> = same
                .iter()
                .filter(|r| !r.same_value(want))
                .cloned()
                .collect();
            match matching {
                Some(m) if others.is_empty() => {
                    if m.proxied == Some(true) {
                        Change::update(
                            want.clone(),
                            vec![m.clone()],
                            "turn off the Cloudflare proxy: mail can't pass through it",
                            false,
                        )
                    } else {
                        Change::keep(want.clone(), "already points at this server")
                    }
                }
                _ if same.is_empty() => {
                    Change::create(want.clone(), "points the mail server name at this machine")
                }
                _ => {
                    let ips: Vec<_> = others.iter().map(|r| r.content.as_str()).collect();
                    let mut old = Vec::new();
                    old.extend(matching.cloned());
                    old.extend(others.iter().cloned());
                    Change::update(
                        want.clone(),
                        old,
                        format!("{} points at {} now", want.name, ips.join(", ")),
                        true,
                    )
                }
            }
        }
        "TXT" if want.is_spf() => {
            let spf: Vec<Record> = of_kind("TXT").into_iter().filter(Record::is_spf).collect();
            match spf.len() {
                0 => Change::create(want.clone(), "lets only this server send for the domain"),
                1 => match merge_spf(&spf[0].content) {
                    None => {
                        Change::keep(spf[0].clone(), "your SPF record already covers this server")
                    }
                    Some(merged) => {
                        let mut new = want.clone();
                        new.content = merged;
                        Change::update(
                            new,
                            spf,
                            "adds this server to your SPF record and keeps the rest",
                            false,
                        )
                    }
                },
                _ => {
                    let mut new = want.clone();
                    new.content =
                        merge_spf(&spf[0].content).unwrap_or_else(|| spf[0].content.clone());
                    Change::update(
                        new,
                        spf,
                        "the domain has several SPF records, so SPF fails everywhere; this keeps one",
                        true,
                    )
                }
            }
        }
        "TXT" if want.is_dmarc() => {
            let dmarc: Vec<Record> = of_kind("TXT")
                .into_iter()
                .filter(Record::is_dmarc)
                .collect();
            match dmarc.first() {
                None => Change::create(
                    want.clone(),
                    "tells other servers what to do with mail that fails the checks",
                ),
                Some(d) => match dmarc_rua(&want.content)
                    .and_then(|a| merge_dmarc_rua(&d.content, a).map(|merged| (a, merged)))
                {
                    // The policy is the owner's; only the report address
                    // this server collects at is added.
                    Some((address, merged)) => {
                        let mut new = d.clone();
                        new.id = None;
                        new.content = merged;
                        Change::update(
                            new,
                            dmarc,
                            format!(
                                "sends DMARC reports to {address} too and keeps your policy as it is"
                            ),
                            false,
                        )
                    }
                    None => Change::keep(d.clone(), "keeps your DMARC policy as it is"),
                },
            }
        }
        "TXT" if want.is_bimi() => {
            let bimi: Vec<Record> = of_kind("TXT").into_iter().filter(Record::is_bimi).collect();
            if bimi.len() == 1 && bimi[0].same_value(want) {
                Change::keep(want.clone(), "the logo is already published")
            } else if bimi.is_empty() {
                Change::create(
                    want.clone(),
                    "shows the domain's logo in mail apps that support BIMI",
                )
            } else {
                Change::update(
                    want.clone(),
                    bimi,
                    "a different BIMI logo is published under this name",
                    true,
                )
            }
        }
        "TXT" => {
            let txt = of_kind("TXT");
            if txt.iter().any(|r| r.same_value(want)) {
                Change::keep(want.clone(), "DKIM key already published")
            } else {
                let dkim: Vec<Record> = txt
                    .into_iter()
                    .filter(|r| r.content.to_ascii_lowercase().starts_with("v=dkim1"))
                    .collect();
                if dkim.is_empty() {
                    Change::create(
                        want.clone(),
                        "publishes the key other servers check signatures with",
                    )
                } else {
                    Change::update(
                        want.clone(),
                        dkim,
                        "a different DKIM key is published under this name",
                        true,
                    )
                }
            }
        }
        "SRV" => {
            let srv = of_kind("SRV");
            if srv.iter().any(|r| r.srv_target() == want.srv_target()) {
                // The priority and weight are the owner's to choose.
                Change::keep(want.clone(), "already points here")
            } else if srv.is_empty() {
                Change::create(want.clone(), srv_purpose(&want.name))
            } else {
                let now: Vec<_> = srv.iter().map(|r| r.content.as_str()).collect();
                let why = format!("{} names another server now: {}", want.name, now.join(", "));
                Change::update(want.clone(), srv, why, true)
            }
        }
        "CNAME" => {
            // An alias can't sit next to any other record of its name.
            let here: Vec<Record> = here.into_iter().cloned().collect();
            if here.iter().any(|r| r.same_value(want)) {
                Change::keep(want.clone(), "already points here")
            } else if here.is_empty() {
                Change::create(want.clone(), "lets Thunderbird find the server's settings")
            } else {
                let why = format!("{} is used for something else now", want.name);
                Change::update(want.clone(), here, why, true)
            }
        }
        _ => Change::create(want.clone(), ""),
    }
}

/// What a missing SRV record is for, in a few words.
fn srv_purpose(name: &str) -> &'static str {
    match name.split('.').next().unwrap_or("") {
        "_imaps" | "_imap" => "lets mail apps find where to read mail",
        "_submissions" | "_submission" => "lets mail apps find where to send mail",
        "_sieve" => "lets mail apps find where to edit filter scripts",
        "_jmap" => "lets JMAP apps find the server",
        "_caldavs" => "lets calendar apps find the server",
        "_carddavs" => "lets contacts apps find the server",
        "_autodiscover" => "lets Outlook find the server's settings",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn services() -> Services {
        Services::standard("mail.x.org", "https://mail.x.org")
    }

    fn mx(name: &str, host: &str, p: u16) -> Record {
        Record::new("MX", name, host).with_priority(p)
    }

    fn with_id(mut r: Record, id: &str) -> Record {
        r.id = Some(id.into());
        r
    }

    #[test]
    fn empty_zone_creates_everything() {
        let wanted = vec![
            Record::new("A", "mail.x.org", "203.0.113.5"),
            mx("x.org", "mail.x.org", 10),
            Record::new("TXT", "x.org", "v=spf1 mx -all"),
            Record::new("TXT", "_dmarc.x.org", "v=DMARC1; p=none"),
            Record::new("TXT", "rsa202612._domainkey.x.org", "v=DKIM1; k=rsa; p=AAA"),
        ];
        let p = plan(&wanted, &[]);
        assert!(
            p.iter()
                .all(|c| c.kind == ChangeKind::Create && !c.needs_confirmation)
        );
    }

    #[test]
    fn existing_mx_elsewhere_needs_a_yes() {
        let existing = vec![with_id(mx("x.org", "mx.other-host.net", 10), "r1")];
        let c = plan_one(&mx("x.org", "mail.x.org", 10), &existing);
        assert_eq!(c.kind, ChangeKind::Update);
        assert!(c.needs_confirmation);
        assert_eq!(c.old.len(), 1);
        assert!(c.why.contains("mx.other-host.net"));
    }

    #[test]
    fn matching_records_are_kept() {
        let existing = vec![
            mx("x.org", "MAIL.x.org.", 10),
            Record::new("A", "mail.x.org", "203.0.113.5"),
            Record::new(
                "TXT",
                "k._domainkey.x.org",
                "\"v=DKIM1; k=rsa; \" \"p=AAA\"",
            ),
        ];
        for want in [
            mx("x.org", "mail.x.org", 10),
            Record::new("A", "mail.x.org", "203.0.113.5"),
            Record::new("TXT", "k._domainkey.x.org", "v=DKIM1; k=rsa; p=AAA"),
        ] {
            assert_eq!(plan_one(&want, &existing).kind, ChangeKind::Keep, "{want}");
        }
    }

    #[test]
    fn proxied_address_is_fixed_without_asking() {
        let mut a = with_id(Record::new("A", "mail.x.org", "203.0.113.5"), "r1");
        a.proxied = Some(true);
        let c = plan_one(&Record::new("A", "mail.x.org", "203.0.113.5"), &[a]);
        assert_eq!(c.kind, ChangeKind::Update);
        assert!(!c.needs_confirmation);
    }

    #[test]
    fn address_elsewhere_or_alias_needs_a_yes() {
        let want = Record::new("A", "mail.x.org", "203.0.113.5");
        let c = plan_one(&want, &[Record::new("A", "mail.x.org", "198.51.100.1")]);
        assert!(c.needs_confirmation && c.kind == ChangeKind::Update);
        let c = plan_one(
            &want,
            &[Record::new("CNAME", "mail.x.org", "ghs.example.net")],
        );
        assert!(c.needs_confirmation && c.old[0].kind == "CNAME");
    }

    #[test]
    fn spf_is_merged_never_doubled() {
        let want = Record::new("TXT", "x.org", "v=spf1 mx -all");
        let google = Record::new("TXT", "x.org", "v=spf1 include:_spf.google.com ~all");
        let other = Record::new("TXT", "x.org", "google-site-verification=abc");
        let c = plan_one(&want, &[google.clone(), other]);
        assert_eq!(c.kind, ChangeKind::Update);
        assert!(!c.needs_confirmation);
        assert_eq!(c.new.content, "v=spf1 mx include:_spf.google.com ~all");
        assert_eq!(c.old, vec![google.clone()]);

        let two = vec![google, Record::new("TXT", "x.org", "v=spf1 a -all")];
        let c = plan_one(&want, &two);
        assert!(c.needs_confirmation);
        assert_eq!(c.old.len(), 2);
    }

    #[test]
    fn bimi_logos_are_found() {
        let up = Bimi {
            svg: Some("<svg/>".into()),
            ..Default::default()
        };
        assert_eq!(
            bimi_logo_url(&up, "https://mail.x.org/", "x.org").as_deref(),
            Some("https://mail.x.org/.well-known/bimi/x.org.svg")
        );
        assert_eq!(bimi_logo_url(&up, "http://mail.x.org", "x.org"), None);
        let away = Bimi {
            logo_url: "https://cdn.x.org/l.svg".into(),
            ..Default::default()
        };
        assert_eq!(
            bimi_logo_url(&away, "http://mail.x.org", "x.org").as_deref(),
            Some("https://cdn.x.org/l.svg")
        );
    }

    #[test]
    fn bimi_records_are_planned() {
        let want = bimi_record("x.org", "https://a.x.org/l.svg", "");
        assert_eq!(plan_one(&want, &[]).kind, ChangeKind::Create);
        let same = Record::new(
            "TXT",
            "default._bimi.x.org",
            "v=BIMI1; l=https://a.x.org/l.svg; a=",
        );
        assert_eq!(plan_one(&want, &[same]).kind, ChangeKind::Keep);
        let other = Record::new(
            "TXT",
            "default._bimi.x.org",
            "v=BIMI1; l=https://cdn.example/l.svg",
        );
        let c = plan_one(&want, std::slice::from_ref(&other));
        assert_eq!((c.kind, c.needs_confirmation), (ChangeKind::Update, true));
        assert_eq!(c.old, vec![other]);
    }

    #[test]
    fn existing_dmarc_is_respected() {
        let want = Record::new("TXT", "_dmarc.x.org", "v=DMARC1; p=none");
        let mine = Record::new("TXT", "_dmarc.x.org", "v=DMARC1; p=reject");
        let c = plan_one(&want, std::slice::from_ref(&mine));
        assert_eq!(c.kind, ChangeKind::Keep);
        assert_eq!(c.new, mine);

        // A report address is added to the owner's record, policy kept.
        let want = Record::new(
            "TXT",
            "_dmarc.x.org",
            "v=DMARC1; p=none; rua=mailto:d@x.org",
        );
        let c = plan_one(&want, std::slice::from_ref(&mine));
        assert_eq!((c.kind, c.needs_confirmation), (ChangeKind::Update, false));
        assert_eq!(c.new.content, "v=DMARC1; p=reject; rua=mailto:d@x.org");
        assert_eq!(c.old, vec![mine]);
        assert!(c.why.contains("d@x.org"), "{}", c.why);
        let there = Record::new(
            "TXT",
            "_dmarc.x.org",
            "v=DMARC1; p=reject; rua=mailto:d@x.org",
        );
        assert_eq!(plan_one(&want, &[there]).kind, ChangeKind::Keep);
    }

    #[test]
    fn wanted_records_include_addresses_and_reports() {
        let keys = vec![
            rexmail_mailauth::generate_key(
                "x.org",
                rexmail_mailauth::Algorithm::Ed25519,
                1_797_000_000,
            )
            .unwrap(),
        ];
        let recs = wanted_records(&Wanted {
            domain: "x.org",
            hostname: "mail.x.org",
            keys: &keys,
            dmarc_reports: Some("admin@x.org"),
            ipv4: Some(Ipv4Addr::new(203, 0, 113, 5)),
            ipv6: Some("2001:db8::5".parse().unwrap()),
            services: &services(),
            bimi: Some(("https://mail.x.org/.well-known/bimi/x.org.svg", "")),
        });
        let kinds: Vec<_> = recs
            .iter()
            .filter(|r| !r.is_discovery())
            .map(|r| r.kind.as_str())
            .collect();
        assert_eq!(kinds, ["A", "AAAA", "MX", "TXT", "TXT", "TXT", "TXT"]);
        assert!(
            recs.iter()
                .any(|r| r.is_bimi() && r.name == "default._bimi.x.org")
        );
        let dmarc = recs.iter().find(|r| r.is_dmarc()).unwrap();
        assert!(dmarc.content.ends_with("rua=mailto:admin@x.org"));
    }

    #[test]
    fn discovery_records_follow_the_services() {
        let lines = |s: &Services| -> Vec<String> {
            discovery_records("x.org", s)
                .iter()
                .map(|r| format!("{} {} {}", r.kind, r.name, r.content))
                .collect()
        };
        assert_eq!(
            lines(&services()),
            [
                "SRV _imaps._tcp.x.org 1 993 mail.x.org",
                "SRV _imap._tcp.x.org 1 143 mail.x.org",
                "SRV _submissions._tcp.x.org 1 465 mail.x.org",
                "SRV _submission._tcp.x.org 1 587 mail.x.org",
                "SRV _sieve._tcp.x.org 1 4190 mail.x.org",
                "SRV _jmap._tcp.x.org 1 443 mail.x.org",
                "SRV _caldavs._tcp.x.org 1 443 mail.x.org",
                "SRV _carddavs._tcp.x.org 1 443 mail.x.org",
                "SRV _autodiscover._tcp.x.org 1 443 mail.x.org",
                "CNAME autoconfig.x.org mail.x.org",
            ]
        );
        let mut few = Services::standard("mail.x.org", "https://panel.x.org:8443");
        (few.imap, few.submission, few.managesieve) = (None, None, None);
        assert!(lines(&few).contains(&"SRV _jmap._tcp.x.org 1 8443 panel.x.org".to_owned()));
        few.web = None;
        assert_eq!(lines(&few).len(), 2);
    }

    #[test]
    fn srv_elsewhere_needs_a_yes_and_tuning_is_kept() {
        let want = Record::srv("_autodiscover._tcp.x.org", 0, 1, 443, "mail.x.org");
        let c = plan_one(&want, &[]);
        assert_eq!((c.kind, c.needs_confirmation), (ChangeKind::Create, false));
        assert!(c.why.contains("Outlook"));

        let tuned = Record::srv("_autodiscover._tcp.x.org", 10, 50, 443, "MAIL.x.org.");
        assert_eq!(plan_one(&want, &[tuned]).kind, ChangeKind::Keep);

        let other = Record::srv("_autodiscover._tcp.x.org", 0, 1, 443, "mail.other.net");
        let c = plan_one(&want, &[other]);
        assert_eq!((c.kind, c.needs_confirmation), (ChangeKind::Update, true));
        assert!(c.why.contains("mail.other.net"));
    }

    #[test]
    fn alias_never_silently_replaces_a_used_name() {
        let want = Record::new("CNAME", "autoconfig.x.org", "mail.x.org");
        let same = Record::new("CNAME", "autoconfig.x.org", "Mail.x.org.");
        assert_eq!(plan_one(&want, &[same]).kind, ChangeKind::Keep);
        let used = [
            Record::new("A", "autoconfig.x.org", "198.51.100.1"),
            Record::new("AAAA", "autoconfig.x.org", "2001:db8::9"),
        ];
        let c = plan_one(&want, &used);
        assert_eq!((c.kind, c.needs_confirmation), (ChangeKind::Update, true));
        assert_eq!(c.old.len(), 2);
    }
}

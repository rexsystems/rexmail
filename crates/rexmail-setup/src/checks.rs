//! Checks on the machine before setup: can it send and receive mail, does
//! the outside world see it as a well-behaved mail server, and who hosts
//! the domain's DNS.
//!
//! Every check that fails says exactly what to do about it.

use hickory_resolver::{
    TokioResolver,
    proto::rr::{RData, RecordType},
};
use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
    /// Couldn't tell.
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
    /// What to do about it, when it isn't ok.
    pub fix: Option<String>,
}

impl Check {
    fn new(name: &str, status: Status, detail: impl Into<String>) -> Self {
        Check {
            name: name.into(),
            status,
            detail: detail.into(),
            fix: None,
        }
    }

    fn fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }
}

pub fn resolver() -> anyhow::Result<TokioResolver> {
    Ok(TokioResolver::builder_tokio()?.build()?)
}

/// What the machine looks like from outside.
#[derive(Debug, Default, Clone)]
pub struct Outside {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// Our clock minus a trusted clock, in seconds.
    pub clock_skew: Option<f64>,
}

/// Asks Cloudflare's public trace page, over IPv4 and IPv6, which address
/// we come from and what time it is.
pub async fn look_from_outside() -> Outside {
    let mut out = Outside::default();
    let Ok(http) = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
    else {
        return out;
    };
    for url in [
        "https://1.1.1.1/cdn-cgi/trace",
        "https://[2606:4700:4700::1111]/cdn-cgi/trace",
    ] {
        let Ok(resp) = http.get(url).send().await else {
            continue;
        };
        let Ok(text) = resp.text().await else {
            continue;
        };
        let (ip, ts) = parse_trace(&text);
        match ip {
            Some(IpAddr::V4(v4)) => out.ipv4 = out.ipv4.or(Some(v4)),
            Some(IpAddr::V6(v6)) => out.ipv6 = out.ipv6.or(Some(v6)),
            None => {}
        }
        if let (Some(ts), None) = (ts, out.clock_skew) {
            out.clock_skew = Some(rexmail_store::now() as f64 - ts);
        }
    }
    out
}

/// Reads the `ip=` and `ts=` lines of a Cloudflare trace page.
pub fn parse_trace(text: &str) -> (Option<IpAddr>, Option<f64>) {
    let mut ip = None;
    let mut ts = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("ts=") {
            ts = v.trim().parse().ok();
        }
    }
    (ip, ts)
}

/// Runs every check, in the order they are shown.
pub async fn run(resolver: &TokioResolver, hostname: &str, outside: &Outside) -> Vec<Check> {
    let mut out = vec![check_local_ports().await];
    out.push(check_outbound_25(resolver).await);
    out.push(check_clock(outside.clock_skew));
    match outside.ipv4 {
        Some(ip) => {
            out.push(check_ptr(resolver, IpAddr::V4(ip), hostname).await);
            out.push(check_blocklists(resolver, ip).await);
        }
        None => out.push(
            Check::new("Public IPv4 address", Status::Warn, "couldn't find it")
                .fix("pass it with --ipv4 so the wizard can set the A record"),
        ),
    }
    if let Some(ip) = outside.ipv6 {
        out.push(check_ptr(resolver, IpAddr::V6(ip), hostname).await);
    }
    out
}

pub const MAIL_PORTS: [(u16, &str); 6] = [
    (25, "SMTP"),
    (465, "submission"),
    (587, "submission"),
    (143, "IMAP"),
    (993, "IMAPS"),
    (4190, "ManageSieve"),
];

async fn check_local_ports() -> Check {
    let mut busy = Vec::new();
    let mut denied = Vec::new();
    for (port, _) in MAIL_PORTS {
        match tokio::net::TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port))).await {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::AddrInUse => busy.push(port),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => denied.push(port),
            Err(_) => busy.push(port),
        }
    }
    let list = |v: &[u16]| v.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    if !busy.is_empty() {
        Check::new(
            "Mail ports free",
            Status::Fail,
            format!("another program listens on port {}", list(&busy)),
        )
        .fix(
            "stop the other mail server first, for example: \
             systemctl disable --now postfix (or exim4, dovecot)",
        )
    } else if !denied.is_empty() {
        Check::new(
            "Mail ports free",
            Status::Warn,
            format!("this user may not open port {}", list(&denied)),
        )
        .fix(
            "let rexmail use ports below 1024: run it as root, or set \
             sysctl net.ipv4.ip_unprivileged_port_start=25",
        )
    } else {
        Check::new(
            "Mail ports free",
            Status::Ok,
            "25, 465, 587, 143, 993 and 4190",
        )
    }
}

async fn check_outbound_25(resolver: &TokioResolver) -> Check {
    let name = "Outgoing port 25";
    let blocked = Check::new(name, Status::Fail, "can't reach other mail servers").fix(
        "your hosting provider blocks outgoing mail; many do for new servers. \
         Ask them to unblock port 25, often through a support form",
    );
    let Ok(lookup) = resolver.lookup("gmail.com.", RecordType::MX).await else {
        return Check::new(name, Status::Unknown, "no DNS answer for gmail.com");
    };
    let mut hosts: Vec<(u16, String)> = lookup
        .answers()
        .iter()
        .filter_map(|r| match &r.data {
            RData::MX(m) => Some((m.preference, m.exchange.to_utf8())),
            _ => None,
        })
        .collect();
    hosts.sort();
    let Some((_, host)) = hosts.first() else {
        return Check::new(name, Status::Unknown, "no mail servers for gmail.com");
    };
    let attempt = async {
        let mut stream = TcpStream::connect((host.trim_end_matches('.'), 25)).await?;
        let mut line = String::new();
        BufReader::new(&mut stream).read_line(&mut line).await?;
        let _ = stream.write_all(b"QUIT\r\n").await;
        std::io::Result::Ok(line)
    };
    match timeout(Duration::from_secs(8), attempt).await {
        Ok(Ok(line)) if line.starts_with("220") => {
            Check::new(name, Status::Ok, "other mail servers answer")
        }
        _ => blocked,
    }
}

fn check_clock(skew: Option<f64>) -> Check {
    let name = "Clock";
    match skew {
        None => Check::new(
            name,
            Status::Unknown,
            "couldn't compare it with a time server",
        ),
        Some(s) if s.abs() <= 60.0 => Check::new(name, Status::Ok, "on time"),
        Some(s) => Check::new(
            name,
            Status::Warn,
            format!("off by {} seconds", s.round().abs()),
        )
        .fix("turn on time sync: timedatectl set-ntp true"),
    }
}

/// The name a PTR lookup for `ip` goes to.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::new();
            for b in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s + "ip6.arpa."
        }
    }
}

async fn check_ptr(resolver: &TokioResolver, ip: IpAddr, hostname: &str) -> Check {
    let name = format!("Reverse DNS of {ip}");
    let fix = format!(
        "in your hosting provider's control panel, set the reverse DNS (PTR) of \
         {ip} to {hostname}. Gmail and Outlook refuse mail from servers without it"
    );
    let names: Vec<String> = match resolver
        .lookup(reverse_name(ip).as_str(), RecordType::PTR)
        .await
    {
        Ok(l) => l
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::PTR(p) => Some(p.0.to_utf8().trim_end_matches('.').to_lowercase()),
                _ => None,
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    if names.iter().any(|n| n.eq_ignore_ascii_case(hostname)) {
        Check::new(&name, Status::Ok, hostname)
    } else if names.is_empty() {
        Check::new(&name, Status::Warn, "not set").fix(fix)
    } else {
        Check::new(
            &name,
            Status::Warn,
            format!("points to {}", names.join(", ")),
        )
        .fix(fix)
    }
}

/// Lists that big receivers use to refuse mail from known spam sources.
const BLOCKLISTS: [&str; 3] = [
    "zen.spamhaus.org",
    "b.barracudacentral.org",
    "bl.spamcop.net",
];

/// What a blocklist answer means: `Some(true)` listed, `Some(false)` not
/// listed, `None` the list refused to answer (Spamhaus does that to public
/// resolvers with 127.255.255.x).
pub fn blocklist_verdict(answers: &[Ipv4Addr]) -> Option<bool> {
    if answers.is_empty() {
        return Some(false);
    }
    if answers.iter().any(|a| a.octets()[..3] == [127, 255, 255]) {
        return None;
    }
    Some(answers.iter().any(|a| a.octets()[0] == 127))
}

async fn lookup_blocklist(resolver: &TokioResolver, ip: Ipv4Addr, list: &str) -> Option<bool> {
    let o = ip.octets();
    let q = format!("{}.{}.{}.{}.{list}.", o[3], o[2], o[1], o[0]);
    match resolver.lookup(q.as_str(), RecordType::A).await {
        Ok(l) => blocklist_verdict(
            &l.answers()
                .iter()
                .filter_map(|r| match &r.data {
                    RData::A(a) => Some(a.0),
                    _ => None,
                })
                .collect::<Vec<_>>(),
        ),
        Err(e) if e.is_no_records_found() => Some(false),
        Err(_) => None,
    }
}

async fn check_blocklists(resolver: &TokioResolver, ip: Ipv4Addr) -> Check {
    let name = "Spam blocklists";
    let mut listed = Vec::new();
    let mut unknown = Vec::new();
    for list in BLOCKLISTS {
        // RFC 5782: every list answers "listed" for 127.0.0.2. If it
        // doesn't, the list isn't answering us and its silence means nothing.
        if lookup_blocklist(resolver, Ipv4Addr::new(127, 0, 0, 2), list).await != Some(true) {
            unknown.push(list);
            continue;
        }
        let verdict = lookup_blocklist(resolver, ip, list).await;
        match verdict {
            Some(true) => listed.push(list),
            Some(false) => {}
            None => unknown.push(list),
        }
    }
    if !listed.is_empty() {
        Check::new(
            name,
            Status::Fail,
            format!("{ip} is listed on {}", listed.join(", ")),
        )
        .fix(
            "ask your hosting provider for a clean IP address, or request removal \
             on each list's website",
        )
    } else if unknown.len() == BLOCKLISTS.len() {
        Check::new(
            name,
            Status::Unknown,
            "the lists didn't answer this server's DNS",
        )
    } else {
        Check::new(name, Status::Ok, format!("{ip} is not listed"))
    }
}

/// Who runs a domain's DNS, judged by its name servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provider {
    Cloudflare,
    /// Known, but rexmail can't change its records yet.
    Other(&'static str),
    Unknown,
}

pub fn provider_from_ns(ns: &[String]) -> Provider {
    const KNOWN: [(&str, &str); 9] = [
        ("awsdns", "Amazon Route 53"),
        ("domaincontrol.com", "GoDaddy"),
        ("registrar-servers.com", "Namecheap"),
        ("digitalocean.com", "DigitalOcean"),
        ("hetzner.com", "Hetzner"),
        ("hetzner.de", "Hetzner"),
        ("googledomains.com", "Google Cloud DNS"),
        ("ovh.net", "OVH"),
        ("azure-dns", "Azure DNS"),
    ];
    let ns: Vec<String> = ns
        .iter()
        .map(|n| n.trim_end_matches('.').to_lowercase())
        .collect();
    if !ns.is_empty() && ns.iter().all(|n| n.ends_with(".ns.cloudflare.com")) {
        return Provider::Cloudflare;
    }
    for (needle, name) in KNOWN {
        if ns.iter().any(|n| n.contains(needle)) {
            return Provider::Other(name);
        }
    }
    Provider::Unknown
}

/// The name servers of the zone that holds `domain`.
pub async fn name_servers(resolver: &TokioResolver, domain: &str) -> Vec<String> {
    let labels: Vec<&str> = domain.trim_end_matches('.').split('.').collect();
    for i in 0..labels.len().saturating_sub(1) {
        let name = format!("{}.", labels[i..].join("."));
        if let Ok(l) = resolver.lookup(name.as_str(), RecordType::NS).await {
            let ns: Vec<String> = l
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    RData::NS(n) => Some(n.0.to_utf8()),
                    _ => None,
                })
                .collect();
            if !ns.is_empty() {
                return ns;
            }
        }
    }
    Vec::new()
}

/// What DNS says right now about the names and types in `wanted`, as
/// records [`crate::plan::plan`] can compare. `None` when a lookup failed,
/// so the caller can tell "not there" from "couldn't ask".
pub async fn live_records(
    resolver: &TokioResolver,
    wanted: &[crate::records::Record],
) -> Option<Vec<crate::records::Record>> {
    use crate::records::Record;
    use hickory_resolver::net::{DnsError, NetError};
    let mut asked: Vec<(String, String)> = Vec::new();
    let mut out = Vec::new();
    for w in wanted {
        let key = (w.kind.clone(), w.name.clone());
        if asked.contains(&key) {
            continue;
        }
        asked.push(key);
        let Ok(rtype) = w.kind.parse::<RecordType>() else {
            continue;
        };
        let fqdn = format!("{}.", w.name);
        let mut found = resolver.lookup(fqdn.as_str(), rtype).await;
        if rtype == RecordType::CNAME
            && matches!(found, Err(NetError::Dns(DnsError::NoRecordsFound(_))))
        {
            // An address in the place of the alias has to show up too.
            found = resolver.lookup(fqdn.as_str(), RecordType::A).await;
        }
        let lookup = match found {
            Ok(l) => l,
            Err(NetError::Dns(DnsError::NoRecordsFound(_))) => continue,
            Err(_) => return None,
        };
        for r in lookup.answers() {
            let rec = match &r.data {
                RData::MX(m) => {
                    Record::new("MX", &w.name, &m.exchange.to_utf8()).with_priority(m.preference)
                }
                RData::TXT(t) => {
                    let text: Vec<u8> = t.txt_data.iter().flat_map(|s| s.iter().copied()).collect();
                    let mut rec = Record::new("TXT", &w.name, "");
                    rec.content = String::from_utf8_lossy(&text).into_owned();
                    rec
                }
                RData::A(a) => Record::new("A", &w.name, &a.0.to_string()),
                RData::AAAA(a) => Record::new("AAAA", &w.name, &a.0.to_string()),
                RData::CNAME(c) => Record::new("CNAME", &w.name, &c.0.to_utf8()),
                RData::SRV(s) => {
                    Record::srv(&w.name, s.priority, s.weight, s.port, &s.target.to_utf8())
                }
                _ => continue,
            };
            out.push(rec);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_trace() {
        let t = "fl=1\nh=1.1.1.1\nip=203.0.113.7\nts=1797000000.123\nvisit_scheme=https\n";
        let (ip, ts) = parse_trace(t);
        assert_eq!(ip, Some("203.0.113.7".parse().unwrap()));
        assert_eq!(ts, Some(1_797_000_000.123));
    }

    #[test]
    fn reverse_names() {
        assert_eq!(
            reverse_name("203.0.113.7".parse().unwrap()),
            "7.113.0.203.in-addr.arpa."
        );
        let v6 = reverse_name("2001:db8::1".parse().unwrap());
        assert!(v6.starts_with("1.0.0.0."));
        assert!(v6.ends_with("8.b.d.0.1.0.0.2.ip6.arpa."));
    }

    #[test]
    fn blocklist_answers() {
        assert_eq!(blocklist_verdict(&[]), Some(false));
        assert_eq!(
            blocklist_verdict(&[Ipv4Addr::new(127, 0, 0, 2)]),
            Some(true)
        );
        assert_eq!(
            blocklist_verdict(&[Ipv4Addr::new(127, 255, 255, 254)]),
            None
        );
    }

    #[test]
    fn providers() {
        let cf = vec![
            "ada.ns.cloudflare.com.".into(),
            "bob.ns.cloudflare.com".into(),
        ];
        assert_eq!(provider_from_ns(&cf), Provider::Cloudflare);
        let r53 = vec!["ns-1.awsdns-01.org".into()];
        assert_eq!(provider_from_ns(&r53), Provider::Other("Amazon Route 53"));
        assert_eq!(provider_from_ns(&[]), Provider::Unknown);
        assert_eq!(
            provider_from_ns(&["ns1.example.net".into()]),
            Provider::Unknown
        );
    }

    #[test]
    fn clock() {
        assert_eq!(check_clock(Some(3.0)).status, Status::Ok);
        assert_eq!(check_clock(Some(-400.0)).status, Status::Warn);
        assert_eq!(check_clock(None).status, Status::Unknown);
    }
}

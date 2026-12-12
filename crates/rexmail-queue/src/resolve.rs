//! Finding the mail servers for a domain.

use crate::Outcome;
use hickory_resolver::{
    TokioResolver,
    net::{DnsError, NetError, NoRecords},
    proto::{op::ResponseCode, rr::RData},
};
use std::net::SocketAddr;

/// A server to try: its host name (for TLS) and address.
#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub addr: SocketAddr,
}

pub enum Resolver {
    /// Real DNS: MX records, then the domain itself if it has none.
    Dns(Box<TokioResolver>),
    /// Fixed servers for every domain (tests, or a smarthost).
    Static(Vec<Target>),
}

const MAX_TARGETS: usize = 10;

impl Resolver {
    pub fn system() -> std::io::Result<Self> {
        let r = TokioResolver::builder_tokio()
            .map_err(std::io::Error::other)?
            .build()
            .map_err(std::io::Error::other)?;
        Ok(Resolver::Dns(Box::new(r)))
    }

    /// The DNS resolver, when this is real DNS.
    pub(crate) fn dns(&self) -> Option<&TokioResolver> {
        match self {
            Resolver::Dns(r) => Some(r),
            Resolver::Static(_) => None,
        }
    }

    pub async fn resolve(&self, domain: &str) -> Result<Vec<Target>, Outcome> {
        match self {
            Resolver::Static(t) => Ok(t.clone()),
            Resolver::Dns(r) => resolve_dns(r, domain).await,
        }
    }
}

pub(crate) fn is_no_records(e: &NetError) -> (bool, bool) {
    // (no records at all, domain does not exist)
    match e {
        NetError::Dns(DnsError::NoRecordsFound(NoRecords { response_code, .. })) => {
            (true, *response_code == ResponseCode::NXDomain)
        }
        _ => (false, false),
    }
}

async fn resolve_dns(r: &TokioResolver, domain: &str) -> Result<Vec<Target>, Outcome> {
    let domain = domain.trim_end_matches('.');
    if domain.starts_with('[') {
        return Err(Outcome::Permanent(
            "address literals are not supported".into(),
        ));
    }
    let fqdn = format!("{domain}.");
    let mut hosts: Vec<(u16, String)> = match r.mx_lookup(fqdn.as_str()).await {
        Ok(lookup) => lookup
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::MX(m) => Some((m.preference, m.exchange.to_utf8())),
                _ => None,
            })
            .collect(),
        Err(e) => match is_no_records(&e) {
            (true, true) => {
                return Err(Outcome::Permanent(format!(
                    "domain {domain} does not exist"
                )));
            }
            // RFC 5321 5.1: no MX means the domain itself is the server.
            (true, false) => vec![(0, fqdn.clone())],
            _ => {
                return Err(Outcome::Temporary(format!(
                    "DNS lookup for {domain} failed: {e}"
                )));
            }
        },
    };
    if hosts.is_empty() {
        hosts.push((0, fqdn.clone()));
    }
    hosts.sort_by_key(|(p, _)| *p);
    // RFC 7505 null MX: the domain accepts no mail.
    if hosts.len() == 1 && (hosts[0].1 == "." || hosts[0].1.is_empty()) {
        return Err(Outcome::Permanent(format!(
            "{domain} does not accept mail (null MX)"
        )));
    }
    let mut targets = Vec::new();
    for (_, host) in hosts {
        if host == "." {
            continue;
        }
        match r.lookup_ip(host.as_str()).await {
            Ok(ips) => {
                for ip in ips.iter() {
                    if is_public(&ip) {
                        targets.push(Target {
                            host: host.trim_end_matches('.').to_owned(),
                            addr: SocketAddr::new(ip, 25),
                        });
                    }
                }
            }
            Err(e) => tracing::debug!("cannot resolve {host}: {e}"),
        }
        if targets.len() >= MAX_TARGETS {
            break;
        }
    }
    if targets.is_empty() {
        return Err(Outcome::Temporary(format!(
            "no reachable mail server address for {domain}"
        )));
    }
    targets.truncate(MAX_TARGETS);
    Ok(targets)
}

/// Refuses to deliver to loopback, private or link-local addresses, so a
/// hostile DNS record cannot point our server at internal services.
pub(crate) fn is_public(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_public;

    #[test]
    fn private_addresses_are_refused() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(!is_public(&ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "2a00:1450::1"] {
            assert!(is_public(&ip.parse().unwrap()), "{ip}");
        }
    }
}

//! MTA-STS (RFC 8461): domains that publish a policy promise that their
//! mail servers take mail over TLS with a valid certificate, and ask
//! senders to refuse anything less.
//!
//! We look at a domain's `_mta-sts` TXT record at most once an hour, fetch
//! the policy over HTTPS when its id changes, and keep it in the store for
//! its `max_age`. A policy we hold stays in force while it is fresh, even
//! when DNS or the policy host fails, as the RFC asks; that is what stops
//! an attacker from removing it on the way.

use crate::QueueContext;
use hickory_resolver::{TokioResolver, proto::rr::RData};
use rexmail_store::{StoredSts, now};
use std::{net::SocketAddr, time::Duration};
use tracing::{debug, info, warn};

/// How often the TXT record is looked at again while a policy is cached.
const RECHECK: i64 = 3600;
/// Largest policy file we read.
const MAX_POLICY_BYTES: usize = 64 * 1024;
/// RFC 8461 3.2: max_age is at most a year.
const MAX_AGE_LIMIT: i64 = 31_557_600;

/// A parsed policy file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    pub mx: Vec<String>,
    pub max_age: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Enforce,
    Testing,
    None,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Enforce => "enforce",
            Mode::Testing => "testing",
            Mode::None => "none",
        }
    }
}

/// Reads a policy file.
pub fn parse_policy(text: &str) -> Result<Policy, String> {
    let mut version = None;
    let mut mode = None;
    let mut mx = Vec::new();
    let mut max_age = None;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(format!("the line {line:?} is not key: value"));
        };
        let v = v.trim();
        match k.trim() {
            "version" => version = Some(v.to_owned()),
            "mode" => {
                mode = Some(match v {
                    "enforce" => Mode::Enforce,
                    "testing" => Mode::Testing,
                    "none" => Mode::None,
                    _ => return Err(format!("unknown mode {v:?}")),
                })
            }
            "mx" => {
                if mx.len() < 100 {
                    mx.push(v.trim_end_matches('.').to_ascii_lowercase());
                }
            }
            "max_age" => {
                let n: i64 = v
                    .parse()
                    .ok()
                    .filter(|n| *n >= 0 && v.len() <= 10)
                    .ok_or_else(|| format!("max_age {v:?} is not a number of seconds"))?;
                max_age = Some(n.min(MAX_AGE_LIMIT));
            }
            _ => {}
        }
    }
    if version.as_deref() != Some("STSv1") {
        return Err("the policy is not version STSv1".into());
    }
    let mode = mode.ok_or("the policy has no mode")?;
    let max_age = max_age.ok_or("the policy has no max_age")?;
    if mode != Mode::None && mx.is_empty() {
        return Err("the policy lists no mx".into());
    }
    Ok(Policy { mode, mx, max_age })
}

/// Reads a `_mta-sts` TXT record and returns its id.
pub fn parse_txt(record: &str) -> Option<String> {
    let mut parts = record.split(';').map(str::trim).filter(|p| !p.is_empty());
    if parts.next()? != "v=STSv1" {
        return None;
    }
    let mut id = None;
    for p in parts {
        let (k, v) = p.split_once('=')?;
        if k.trim() == "id" {
            let v = v.trim();
            if v.is_empty() || v.len() > 32 || !v.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            id = Some(v.to_owned());
        }
    }
    id
}

/// Whether the MX host `host` is one the policy allows.
pub fn mx_matches(patterns: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    patterns.iter().any(|p| {
        if let Some(rest) = p.strip_prefix("*.") {
            // A wildcard stands for exactly one label.
            host.split_once('.')
                .is_some_and(|(first, tail)| !first.is_empty() && tail == rest)
        } else {
            *p == host
        }
    })
}

/// The policy to apply to mail for `domain`, if it has one in force.
pub async fn policy_for(ctx: &QueueContext, domain: &str) -> Option<StoredSts> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let key = domain.clone();
    let cached = ctx.store.run(move |s| s.mta_sts(&key)).await.ok().flatten();
    let at = now();
    let looked_recently = cached.as_ref().is_some_and(|c| at - c.checked_at < RECHECK);
    let current = match (ctx.resolver.dns(), looked_recently) {
        (Some(r), false) => refresh(ctx, r, &domain, cached, at).await,
        _ => cached,
    };
    current.filter(|p| p.is_fresh(at) && p.mode != "none")
}

async fn refresh(
    ctx: &QueueContext,
    r: &TokioResolver,
    domain: &str,
    cached: Option<StoredSts>,
    at: i64,
) -> Option<StoredSts> {
    let id = match txt_id(r, domain).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            // No record: keep a fresh policy we already hold (RFC 8461 5.1).
            if cached.is_some() {
                touch(ctx, domain, at).await;
            }
            return cached;
        }
        Err(e) => {
            debug!("MTA-STS lookup for {domain} failed: {e}");
            return cached;
        }
    };
    if let Some(c) = &cached
        && c.policy_id == id
        && c.is_fresh(at)
    {
        touch(ctx, domain, at).await;
        return cached;
    }
    match fetch(r, domain).await {
        Ok(p) => {
            let stored = StoredSts {
                policy_id: id,
                mode: p.mode.as_str().into(),
                mx: p.mx,
                max_age: p.max_age,
                fetched_at: at,
                checked_at: at,
            };
            info!(domain, mode = %stored.mode, "MTA-STS policy fetched");
            let (d, s) = (domain.to_owned(), stored.clone());
            if let Err(e) = ctx.store.run(move |st| st.put_mta_sts(&d, &s)).await {
                warn!("cannot keep the MTA-STS policy of {domain}: {e}");
            }
            Some(stored)
        }
        Err(e) => {
            warn!("cannot fetch the MTA-STS policy of {domain}: {e}");
            cached
        }
    }
}

async fn touch(ctx: &QueueContext, domain: &str, at: i64) {
    let d = domain.to_owned();
    let _ = ctx.store.run(move |s| s.touch_mta_sts(&d, at)).await;
}

/// The id of the domain's one valid `_mta-sts` record.
async fn txt_id(r: &TokioResolver, domain: &str) -> Result<Option<String>, String> {
    let name = format!("_mta-sts.{domain}.");
    let lookup = match r.txt_lookup(name.as_str()).await {
        Ok(l) => l,
        Err(e) if crate::resolve::is_no_records(&e).0 => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let records: Vec<String> = lookup
        .answers()
        .iter()
        .filter_map(|rec| match &rec.data {
            RData::TXT(t) => Some(
                t.txt_data
                    .iter()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect::<String>(),
            ),
            _ => None,
        })
        .filter(|t| t.starts_with("v=STSv1"))
        .collect();
    // RFC 8461 3.1: anything but exactly one record means no policy.
    if records.len() != 1 {
        return Ok(None);
    }
    Ok(parse_txt(&records[0]))
}

/// Fetches `https://mta-sts.<domain>/.well-known/mta-sts.txt`, only from
/// public addresses, with a checked certificate and no redirects.
async fn fetch(r: &TokioResolver, domain: &str) -> Result<Policy, String> {
    let host = format!("mta-sts.{domain}");
    let ips = r
        .lookup_ip(format!("{host}.").as_str())
        .await
        .map_err(|e| format!("cannot resolve {host}: {e}"))?;
    let addrs: Vec<SocketAddr> = ips
        .iter()
        .filter(crate::resolve::is_public)
        .map(|ip| SocketAddr::new(ip, 443))
        .take(4)
        .collect();
    if addrs.is_empty() {
        return Err(format!("{host} has no public address"));
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("rexmail/", env!("CARGO_PKG_VERSION")))
        .resolve_to_addrs(&host, &addrs)
        .build()
        .map_err(|e| e.to_string())?;
    let mut resp = client
        .get(format!("https://{host}/.well-known/mta-sts.txt"))
        .send()
        .await
        .map_err(|e| format!("{host}: {e}"))?;
    if resp.status() != reqwest::StatusCode::OK {
        return Err(format!("{host} answered {}", resp.status()));
    }
    let plain = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().to_ascii_lowercase().starts_with("text/plain"));
    if !plain {
        return Err(format!("{host} did not send text/plain"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_POLICY_BYTES {
            return Err(format!("the policy at {host} is too large"));
        }
    }
    parse_policy(&String::from_utf8_lossy(&body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policies() {
        let p = parse_policy(
            "version: STSv1\r\nmode: enforce\r\nmx: mx1.example.net\r\nmx: *.Example.NET.\r\nmax_age: 604800\r\nextra: x\r\n",
        )
        .unwrap();
        assert_eq!(p.mode, Mode::Enforce);
        assert_eq!(p.mx, ["mx1.example.net", "*.example.net"]);
        assert_eq!(p.max_age, 604800);
        assert_eq!(
            parse_policy("version: STSv1\nmode: testing\nmx: a.example\nmax_age: 99999999999")
                .err(),
            Some("max_age \"99999999999\" is not a number of seconds".into())
        );
        assert_eq!(
            parse_policy("version: STSv1\nmode: none\nmax_age: 86400")
                .unwrap()
                .mode,
            Mode::None
        );
        for bad in [
            "mode: enforce\nmx: a.example\nmax_age: 1",
            "version: STSv1\nmode: enforce\nmax_age: 1",
            "version: STSv1\nmode: strict\nmx: a.example\nmax_age: 1",
            "version: STSv1\nmode: enforce\nmx: a.example",
            "<html>",
        ] {
            assert!(parse_policy(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_policy("version: STSv1\nmode: enforce\nmx: a.example\nmax_age: 63115200")
                .unwrap()
                .max_age,
            MAX_AGE_LIMIT
        );
    }

    #[test]
    fn txt_records() {
        assert_eq!(
            parse_txt("v=STSv1; id=20261212T1;"),
            Some("20261212T1".into())
        );
        assert_eq!(parse_txt("v=STSv1;id=abc"), Some("abc".into()));
        assert_eq!(parse_txt("v=STSv2; id=abc"), None);
        assert_eq!(parse_txt("v=STSv1; id=a-b"), None);
        assert_eq!(parse_txt("v=STSv1;"), None);
    }

    #[test]
    fn mx_patterns() {
        let p = vec![
            "mx1.example.net".to_owned(),
            "*.mail.example.org".to_owned(),
        ];
        assert!(mx_matches(&p, "MX1.example.net."));
        assert!(mx_matches(&p, "a.mail.example.org"));
        assert!(!mx_matches(&p, "mail.example.org"));
        assert!(!mx_matches(&p, "a.b.mail.example.org"));
        assert!(!mx_matches(&p, "mx2.example.net"));
        assert!(!mx_matches(&p, "evilmail.example.org"));
    }
}

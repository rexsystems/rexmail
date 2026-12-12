//! Who really sent a message: SPF, DKIM, DMARC, ARC and reverse DNS, as
//! one `Authentication-Results` header and the facts the spam score uses.

use mail_auth::{
    AuthenticatedMessage, AuthenticationResults, DkimResult, DmarcResult, IprevResult,
    MessageAuthenticator, SpfResult, dmarc::Policy, dmarc::verify::DmarcParameters,
    headers::HeaderWriter, spf::verify::SpfParameters,
};
use std::net::IpAddr;

/// What the checks found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFacts {
    /// The `Authentication-Results` header, with its CRLF.
    pub header: String,
    pub spf: Spf,
    /// Domains with a valid DKIM signature.
    pub dkim_pass: Vec<String>,
    /// DKIM signatures that were checked and failed.
    pub dkim_fail: usize,
    pub dmarc: Dmarc,
    /// The policy the From domain asks for when DMARC fails.
    pub dmarc_policy: DmarcPolicy,
    /// The domain of the From header.
    pub from_domain: String,
    /// An ARC chain from a forwarder checked out.
    pub arc_pass: bool,
    /// The client's reverse DNS points back at it.
    pub iprev: Check,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spf {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    None,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dmarc {
    Pass,
    Fail,
    None,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcPolicy {
    None,
    Quarantine,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Pass,
    Fail,
    Error,
}

/// Runs the checks for one message.
pub async fn authenticate(
    resolver: &MessageAuthenticator,
    hostname: &str,
    ip: IpAddr,
    helo: &str,
    mail_from: &str,
    raw: &[u8],
) -> AuthFacts {
    let Some(message) = AuthenticatedMessage::parse(raw) else {
        // Not even headers: nothing can pass.
        return AuthFacts {
            header: format!("Authentication-Results: {hostname}; none\r\n"),
            spf: Spf::None,
            dkim_pass: Vec::new(),
            dkim_fail: 0,
            dmarc: Dmarc::None,
            dmarc_policy: DmarcPolicy::None,
            from_domain: String::new(),
            arc_pass: false,
            iprev: Check::Error,
        };
    };
    let from_domain = message
        .first_from_address()
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .unwrap_or_default();

    let dkim = resolver.verify_dkim(&message).await;
    let arc = resolver.verify_arc(&message).await;
    let spf_params = SpfParameters::helo_and_mail_from(ip, helo, hostname, mail_from);
    let spf = resolver.verify_spf(spf_params).await;
    let iprev = resolver.verify_iprev(ip).await;
    // DMARC's SPF domain: the envelope sender's, or HELO's for bounces.
    let spf_domain = mail_from
        .rsplit_once('@')
        .map_or(helo, |(_, d)| d)
        .to_ascii_lowercase();
    let dmarc = resolver
        .verify_dmarc(DmarcParameters::new(&message, &dkim, &spf_domain, &spf))
        .await;

    let header = AuthenticationResults::new(hostname)
        .with_dkim_results(&dkim, &from_domain)
        .with_spf_result(&spf, &spf_params)
        .with_dmarc_result(&dmarc)
        .with_arc_result(&arc, ip)
        .with_iprev_result(&iprev, ip)
        .to_header();

    let mut dkim_pass = Vec::new();
    let mut dkim_fail = 0;
    for d in &dkim {
        match d.result() {
            DkimResult::Pass => {
                if let Some(s) = d.signature() {
                    dkim_pass.push(s.d.to_ascii_lowercase());
                }
            }
            DkimResult::Fail(_) | DkimResult::Neutral(_) => dkim_fail += 1,
            _ => {}
        }
    }
    let spf = match spf.result() {
        SpfResult::Pass => Spf::Pass,
        SpfResult::Fail => Spf::Fail,
        SpfResult::SoftFail => Spf::SoftFail,
        SpfResult::Neutral => Spf::Neutral,
        SpfResult::None => Spf::None,
        SpfResult::TempError | SpfResult::PermError => Spf::Error,
    };
    let dmarc_result = match dmarc.result() {
        DmarcResult::Pass => Dmarc::Pass,
        DmarcResult::Fail(_) => Dmarc::Fail,
        DmarcResult::None => Dmarc::None,
        DmarcResult::TempError(_) | DmarcResult::PermError(_) => Dmarc::Error,
    };
    let dmarc_policy = match dmarc.policy() {
        Policy::Reject => DmarcPolicy::Reject,
        Policy::Quarantine => DmarcPolicy::Quarantine,
        Policy::None | Policy::Unspecified => DmarcPolicy::None,
    };
    AuthFacts {
        header,
        spf,
        dkim_pass,
        dkim_fail,
        dmarc: dmarc_result,
        dmarc_policy,
        from_domain,
        arc_pass: matches!(arc.result(), DkimResult::Pass),
        iprev: match iprev.result() {
            IprevResult::Pass => Check::Pass,
            IprevResult::Fail(_) | IprevResult::PermError(_) => Check::Fail,
            _ => Check::Error,
        },
    }
}

/// Spam verdict headers; ours replace whatever a sender put there.
const SPAM_HEADERS: &[&str] = &[
    "x-spam-score",
    "x-spam-status",
    "x-spam-flag",
    "x-spam-level",
];

/// Removes `Authentication-Results` headers that claim to come from this
/// server, and any spam verdict headers, so a sender can't forge our
/// verdict (RFC 8601 section 5).
pub fn strip_forged(raw: &[u8], hostname: &str) -> Vec<u8> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(raw.len(), |p| p + 2);
    let (head, body) = raw.split_at(end);
    let mut out = Vec::with_capacity(raw.len());
    let mut skipping = false;
    let ours = hostname.to_ascii_lowercase();
    for line in head.split_inclusive(|&b| b == b'\n') {
        let folded = matches!(line.first(), Some(b' ' | b'\t'));
        if !folded {
            skipping = SPAM_HEADERS.iter().any(|h| header_value(line, h).is_some());
            if let Some(v) = header_value(line, "authentication-results") {
                let id = v
                    .trim_start()
                    .split([';', ' ', '\t', '\r', '\n'])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                skipping = id == ours;
            }
        }
        if !skipping {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(body);
    out
}

fn header_value(line: &[u8], name: &str) -> Option<String> {
    let colon = line.iter().position(|&b| b == b':')?;
    let (k, v) = line.split_at(colon);
    if k.eq_ignore_ascii_case(name.as_bytes()) {
        Some(String::from_utf8_lossy(&v[1..]).into_owned())
    } else {
        None
    }
}

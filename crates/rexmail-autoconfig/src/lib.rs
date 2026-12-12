//! Account settings for mail apps, so people only type their address and
//! password: Thunderbird's autoconfig file, Outlook's autodiscover answer
//! and an Apple configuration profile.
//!
//! Choices, in one place:
//! - Everything is made from [`Services`], the ports the server really
//!   listens on. The setup wizard publishes its SRV records from the same
//!   place, so DNS and these files can't disagree.
//! - Connections with TLS from the start come first, STARTTLS second.
//!   Plain connections are never offered.
//! - The files hold nothing secret and nothing about which accounts
//!   exist. Passwords are never part of them.

pub mod apple;
pub mod autodiscover;
pub mod thunderbird;

use rexmail_config::Config;
use std::net::SocketAddr;

/// How a connection is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// TLS from the first byte.
    Tls,
    /// A plain start, then STARTTLS.
    StartTls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    pub port: u16,
    pub security: Security,
}

/// The panel's public address, which also serves JMAP, CalDAV and CardDAV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAddress {
    pub host: String,
    pub port: u16,
}

impl WebAddress {
    /// Reads `https://host` or `https://host:port`.
    pub fn parse(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("https://")?.trim_end_matches('/');
        let (host, port) = match rest.rsplit_once(':') {
            // A colon inside an IPv6 address doesn't start a port.
            Some((h, p)) if !h.contains(':') || h.ends_with(']') => (h, p.parse().ok()?),
            _ => (rest, 443),
        };
        (!host.is_empty()).then(|| WebAddress {
            host: host.to_owned(),
            port,
        })
    }

    pub fn url(&self) -> String {
        match self.port {
            443 => format!("https://{}", self.host),
            p => format!("https://{}:{p}", self.host),
        }
    }
}

/// What mail apps can connect to on this server, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Services {
    pub hostname: String,
    /// IMAP with STARTTLS.
    pub imap: Option<u16>,
    /// IMAP over TLS.
    pub imaps: Option<u16>,
    /// Sending with STARTTLS.
    pub submission: Option<u16>,
    /// Sending over TLS.
    pub submissions: Option<u16>,
    pub managesieve: Option<u16>,
    pub web: Option<WebAddress>,
}

impl Services {
    /// The services a config turns on. Listeners only this machine can
    /// reach are left out, because no mail app could use them.
    pub fn from_config(config: &Config) -> Self {
        let l = &config.listen;
        let port = |a: Option<SocketAddr>| a.filter(|a| !a.ip().is_loopback()).map(|a| a.port());
        Services {
            hostname: config.server.hostname.clone(),
            imap: port(l.imap),
            imaps: port(l.imaps),
            submission: port(l.submission),
            submissions: port(l.submissions),
            managesieve: port(l.managesieve),
            // A panel behind a proxy listens on loopback and is still
            // reached at its public address.
            web: l
                .https
                .and_then(|_| WebAddress::parse(&config.web.url(&config.server.hostname))),
        }
    }

    /// Every service on its usual port.
    pub fn standard(hostname: &str, public_url: &str) -> Self {
        Services {
            hostname: hostname.to_owned(),
            imap: Some(143),
            imaps: Some(993),
            submission: Some(587),
            submissions: Some(465),
            managesieve: Some(4190),
            web: WebAddress::parse(public_url),
        }
    }

    /// Ways to read mail, best first.
    pub fn incoming(&self) -> Vec<Endpoint> {
        endpoints(self.imaps, self.imap)
    }

    /// Ways to send mail, best first.
    pub fn outgoing(&self) -> Vec<Endpoint> {
        endpoints(self.submissions, self.submission)
    }
}

fn endpoints(tls: Option<u16>, starttls: Option<u16>) -> Vec<Endpoint> {
    [(tls, Security::Tls), (starttls, Security::StartTls)]
        .into_iter()
        .filter_map(|(port, security)| {
            Some(Endpoint {
                port: port?,
                security,
            })
        })
        .collect()
}

/// Text made safe for XML. Control characters aren't allowed there even
/// when escaped, so they are dropped.
pub(crate) fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\u{FFFE}' | '\u{FFFF}' => {}
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(extra: &str) -> Config {
        Config::from_toml(&format!(
            "[server]\nhostname = \"mail.example.com\"\n{extra}"
        ))
        .unwrap()
    }

    #[test]
    fn services_follow_the_config() {
        let s = Services::from_config(&config(""));
        assert_eq!(
            s,
            Services::standard("mail.example.com", "https://mail.example.com")
        );

        let s = Services::from_config(&config(
            "[listen]\nimap = \"127.0.0.1:143\"\nimaps = \"0.0.0.0:1993\"\n\
             submissions = \"[::]:465\"\nhttps = \"127.0.0.1:8443\"\n\
             [web]\npublic_url = \"https://panel.example.com\"\n",
        ));
        assert_eq!(s.imap, None, "loopback can't be reached from outside");
        assert_eq!(
            s.incoming(),
            [Endpoint {
                port: 1993,
                security: Security::Tls
            }]
        );
        assert_eq!(s.submission, None);
        assert_eq!(s.web.unwrap().url(), "https://panel.example.com");

        let off = Services::from_config(&config("[listen]\nsmtp = \"0.0.0.0:25\"\n"));
        assert!(off.incoming().is_empty() && off.outgoing().is_empty());
        assert_eq!(off.web, None);
    }

    #[test]
    fn web_addresses() {
        let w = WebAddress::parse("https://panel.example.com:8443/").unwrap();
        assert_eq!((w.host.as_str(), w.port), ("panel.example.com", 8443));
        assert_eq!(w.url(), "https://panel.example.com:8443");
        let w = WebAddress::parse("https://[2001:db8::1]").unwrap();
        assert_eq!((w.host.as_str(), w.port), ("[2001:db8::1]", 443));
        for bad in ["http://x.org", "https://", "https://x.org:port"] {
            assert_eq!(WebAddress::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn tls_comes_before_starttls() {
        let s = Services::standard("mail.example.com", "https://mail.example.com");
        let ports: Vec<_> = s.outgoing().iter().map(|e| e.port).collect();
        assert_eq!(ports, [465, 587]);
    }

    #[test]
    fn escapes_markup_and_drops_control_characters() {
        assert_eq!(escape("a<b>&\"'\u{0}\n"), "a&lt;b&gt;&amp;&quot;&apos;");
    }
}

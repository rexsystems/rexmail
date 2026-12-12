//! Forwarding hosts: other servers that pass mail on to this one, such as
//! a backup MX or a mailing list host the admin runs. Forwarded mail
//! fails SPF and often DMARC through no fault of its sender, so mail from
//! these hosts skips the checks that judge the sending server, and the
//! spam score too when the admin says so.

use crate::{Result, Store, StoreError, apikeys::ip_in, now};
use rusqlite::{OptionalExtension, params};
use std::net::IpAddr;

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE forwarding_hosts (
        id INTEGER PRIMARY KEY,
        host TEXT NOT NULL UNIQUE,
        filter_spam INTEGER NOT NULL DEFAULT 1,
        note TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
    );
"#;

/// Most entries a server keeps; each hostname costs a DNS lookup.
const MAX_HOSTS: usize = 200;

/// What an entry names: one address, a network, or a hostname whose
/// addresses are looked up when mail arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPattern {
    Network(String),
    Name(String),
}

impl HostPattern {
    /// Reads what an admin typed. Networks wider than a /16 for IPv4 or a
    /// /32 for IPv6 are refused, since a typo there would let half the
    /// internet skip the checks.
    pub fn parse(input: &str) -> Result<Self> {
        let s = input.trim().trim_end_matches('.').to_ascii_lowercase();
        if s.is_empty() {
            return Err(StoreError::Invalid(
                "give an address, network or hostname".into(),
            ));
        }
        let (addr, bits) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s.as_str(), None),
        };
        if let Ok(ip) = addr.parse::<IpAddr>() {
            let (max, min) = if ip.is_ipv4() { (32, 16) } else { (128, 32) };
            let bits = match bits {
                None => max,
                Some(b) => b
                    .parse::<u32>()
                    .ok()
                    .filter(|b| *b <= max)
                    .ok_or_else(|| StoreError::Invalid(format!("{s} is not a network")))?,
            };
            if bits < min {
                return Err(StoreError::Invalid(format!(
                    "{s} is too wide; use a /{min} or narrower"
                )));
            }
            return Ok(Self::Network(if bits == max {
                ip.to_string()
            } else {
                format!("{ip}/{bits}")
            }));
        }
        if bits.is_some() || !valid_hostname(&s) {
            return Err(StoreError::Invalid(format!(
                "{s} is not an address, network or hostname"
            )));
        }
        Ok(Self::Name(s))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Network(s) | Self::Name(s) => s,
        }
    }

    /// Whether `ip` is in this network. A hostname never matches here;
    /// look its addresses up and use [`ip_in`] on each.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match self {
            Self::Network(n) => ip_in(ip, n),
            Self::Name(_) => false,
        }
    }
}

fn valid_hostname(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        && !s
            .rsplit('.')
            .next()
            .unwrap_or("")
            .chars()
            .all(|c| c.is_ascii_digit())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingHost {
    pub id: i64,
    pub host: HostPattern,
    /// Still score the mail for spam; only the checks of the sending
    /// server are skipped.
    pub filter_spam: bool,
    pub note: String,
    pub created_at: i64,
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<ForwardingHost> {
    let host: String = r.get(1)?;
    Ok(ForwardingHost {
        id: r.get(0)?,
        // Entries were checked when added; one that no longer reads as an
        // address is kept as a name, which never matches by itself.
        host: HostPattern::parse(&host).unwrap_or(HostPattern::Name(host)),
        filter_spam: r.get(2)?,
        note: r.get(3)?,
        created_at: r.get(4)?,
    })
}

impl Store {
    pub fn forwarding_hosts(&self) -> Result<Vec<ForwardingHost>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, host, filter_spam, note, created_at FROM forwarding_hosts ORDER BY host",
        )?;
        let rows = stmt.query_map([], row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn add_forwarding_host(
        &self,
        host: &HostPattern,
        filter_spam: bool,
        note: &str,
    ) -> Result<ForwardingHost> {
        let note: String = note.trim().chars().take(200).collect();
        let conn = self.conn();
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM forwarding_hosts", [], |r| r.get(0))?;
        if count as usize >= MAX_HOSTS {
            return Err(StoreError::Invalid(format!(
                "at most {MAX_HOSTS} forwarding hosts"
            )));
        }
        let exists: Option<i64> = conn
            .query_row(
                "SELECT id FROM forwarding_hosts WHERE host = ?1",
                params![host.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Err(StoreError::Invalid(format!(
                "{} is already a forwarding host",
                host.as_str()
            )));
        }
        let at = now();
        conn.execute(
            "INSERT INTO forwarding_hosts (host, filter_spam, note, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![host.as_str(), filter_spam, note, at],
        )?;
        Ok(ForwardingHost {
            id: conn.last_insert_rowid(),
            host: host.clone(),
            filter_spam,
            note,
            created_at: at,
        })
    }

    pub fn set_forwarding_host(&self, id: i64, filter_spam: bool, note: &str) -> Result<()> {
        let note: String = note.trim().chars().take(200).collect();
        let n = self.conn().execute(
            "UPDATE forwarding_hosts SET filter_spam = ?2, note = ?3 WHERE id = ?1",
            params![id, filter_spam, note],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound("forwarding host".into()));
        }
        Ok(())
    }

    /// Removes an entry and returns what it named.
    pub fn delete_forwarding_host(&self, id: i64) -> Result<String> {
        let conn = self.conn();
        let host: String = conn
            .query_row(
                "SELECT host FROM forwarding_hosts WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound("forwarding host".into()))?;
        conn.execute("DELETE FROM forwarding_hosts WHERE id = ?1", params![id])?;
        Ok(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_addresses_networks_and_names() {
        assert_eq!(
            HostPattern::parse(" 192.0.2.7 ").unwrap(),
            HostPattern::Network("192.0.2.7".into())
        );
        assert_eq!(
            HostPattern::parse("198.51.100.0/24").unwrap(),
            HostPattern::Network("198.51.100.0/24".into())
        );
        assert_eq!(
            HostPattern::parse("2001:db8::1/128").unwrap(),
            HostPattern::Network("2001:db8::1".into())
        );
        assert_eq!(
            HostPattern::parse("MX2.Example.NET.").unwrap(),
            HostPattern::Name("mx2.example.net".into())
        );
        for bad in [
            "",
            "10.0.0.0/8",
            "::/0",
            "192.0.2.1/33",
            "localhost",
            "a..b",
            "-x.example",
            "1.2.3",
        ] {
            assert!(HostPattern::parse(bad).is_err(), "{bad} should be refused");
        }
        let net = HostPattern::parse("198.51.100.0/24").unwrap();
        assert!(net.contains("198.51.100.9".parse().unwrap()));
        assert!(!net.contains("198.51.101.9".parse().unwrap()));
    }

    #[test]
    fn keeps_a_list() {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        let h = HostPattern::parse("mx2.example.net").unwrap();
        let added = st.add_forwarding_host(&h, false, " backup MX ").unwrap();
        assert_eq!(added.note, "backup MX");
        assert!(st.add_forwarding_host(&h, true, "").is_err());
        st.set_forwarding_host(added.id, true, "").unwrap();
        let list = st.forwarding_hosts().unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].filter_spam);
        assert_eq!(
            st.delete_forwarding_host(added.id).unwrap(),
            "mx2.example.net"
        );
        assert!(st.forwarding_hosts().unwrap().is_empty());
        assert!(matches!(
            st.delete_forwarding_host(added.id),
            Err(StoreError::NotFound(_))
        ));
    }
}

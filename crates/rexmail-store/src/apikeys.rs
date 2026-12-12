//! API keys for scripts and other programs, and relay hosts for sending
//! through another provider.
//!
//! An API key is a long random token, so like app passwords it's stored
//! as a plain SHA-256. It belongs to the account that made it and can do
//! no more than that account: an admin key stops working the moment its
//! owner stops being an admin.
//!
//! A relay host's password must be sent to the relay, so it is stored as
//! given; the data directory has to stay private, as it already must for
//! DKIM keys.

use crate::{Result, Store, StoreError, now};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE api_keys (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        hash BLOB NOT NULL UNIQUE,
        prefix TEXT NOT NULL,
        scopes TEXT NOT NULL,
        allowed_ips TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL DEFAULT 0,
        last_used INTEGER NOT NULL DEFAULT 0,
        last_ip TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX api_keys_account ON api_keys(account_id);
    CREATE TABLE relay_hosts (
        id INTEGER PRIMARY KEY,
        host TEXT NOT NULL,
        port INTEGER NOT NULL,
        username TEXT NOT NULL DEFAULT '',
        password TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
    );
    ALTER TABLE domains ADD COLUMN relay_host_id INTEGER REFERENCES relay_hosts(id) ON DELETE SET NULL;
    CREATE TABLE settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
"#;

/// What an API key may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Send mail as the owner, through the HTTP send API.
    Send,
    /// Read the server's settings: domains, accounts, aliases, queue.
    Read,
    /// Change them. Implies `Read`.
    Write,
}

impl Scope {
    pub const ALL: [Scope; 3] = [Scope::Send, Scope::Read, Scope::Write];

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Send => "send",
            Scope::Read => "read",
            Scope::Write => "write",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }

    /// Whether only admins may hold it.
    pub fn is_admin(self) -> bool {
        matches!(self, Scope::Read | Scope::Write)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKey {
    pub id: i64,
    pub account_id: i64,
    pub name: String,
    /// The start of the key, to tell keys apart.
    pub prefix: String,
    pub scopes: Vec<Scope>,
    /// Addresses or networks it may be used from; empty means anywhere.
    pub allowed_ips: Vec<String>,
    pub created_at: i64,
    /// 0 when it never expires.
    pub expires_at: i64,
    pub last_used: i64,
    pub last_ip: String,
}

impl ApiKey {
    pub fn allows(&self, s: Scope) -> bool {
        self.scopes.contains(&s) || (s == Scope::Read && self.scopes.contains(&Scope::Write))
    }

    pub fn expired(&self, at: i64) -> bool {
        self.expires_at != 0 && at >= self.expires_at
    }

    /// Whether `ip` is one of the allowed addresses or networks.
    pub fn allows_ip(&self, ip: std::net::IpAddr) -> bool {
        self.allowed_ips.is_empty() || self.allowed_ips.iter().any(|n| ip_in(ip, n))
    }
}

/// Whether an address is in `net`: an address or `address/bits`.
pub fn ip_in(ip: std::net::IpAddr, net: &str) -> bool {
    use std::net::IpAddr;
    let (addr, bits) = match net.split_once('/') {
        Some((a, b)) => (a, b.parse::<u32>().ok()),
        None => (net, None),
    };
    let Ok(base) = addr.trim().parse::<IpAddr>() else {
        return false;
    };
    let ip = match (ip, base) {
        (IpAddr::V6(v6), IpAddr::V4(_)) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => return false,
        },
        _ => ip,
    };
    match (ip, base) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let bits = bits.unwrap_or(32).min(32);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let bits = bits.unwrap_or(128).min(128);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

/// Checks a list of addresses and networks as typed, one per entry.
pub fn check_networks(list: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for n in list.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let (addr, bits) = match n.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (n, None),
        };
        let ip: std::net::IpAddr = addr
            .parse()
            .map_err(|_| StoreError::Invalid(format!("{n} is not an address or network")))?;
        if let Some(b) = bits {
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if !b.parse::<u32>().is_ok_and(|b| b <= max) {
                return Err(StoreError::Invalid(format!("{n} is not a network")));
            }
        }
        out.push(n.to_owned());
    }
    if out.len() > 50 {
        return Err(StoreError::Invalid("at most 50 addresses".into()));
    }
    Ok(out)
}

pub fn api_key_hash(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.trim().as_bytes()).to_vec()
}

fn join<T>(v: &[T], f: impl Fn(&T) -> &str) -> String {
    v.iter().map(f).collect::<Vec<_>>().join(",")
}

fn row_to_key(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApiKey> {
    let scopes: String = r.get(4)?;
    let ips: String = r.get(5)?;
    Ok(ApiKey {
        id: r.get(0)?,
        account_id: r.get(1)?,
        name: r.get(2)?,
        prefix: r.get(3)?,
        scopes: scopes.split(',').filter_map(Scope::parse).collect(),
        allowed_ips: ips
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        created_at: r.get(6)?,
        expires_at: r.get(7)?,
        last_used: r.get(8)?,
        last_ip: r.get(9)?,
    })
}

const KEY_COLUMNS: &str = "id, account_id, name, prefix, scopes, allowed_ips, created_at, \
    expires_at, last_used, last_ip";

/// A relay host: another provider's SMTP server that sends a domain's mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayHost {
    pub id: i64,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub created_at: i64,
}

fn check_host(host: &str) -> Result<String> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        });
    if ok {
        Ok(h)
    } else {
        Err(StoreError::Invalid(format!("{host} is not a host name")))
    }
}

impl Store {
    #[allow(clippy::too_many_arguments)]
    pub fn add_api_key(
        &self,
        account_id: i64,
        name: &str,
        secret: &str,
        scopes: &[Scope],
        allowed_ips: &[String],
        expires_at: i64,
    ) -> Result<ApiKey> {
        if scopes.is_empty() {
            return Err(StoreError::Invalid("pick at least one permission".into()));
        }
        let ips = check_networks(allowed_ips)?;
        let prefix: String = secret.chars().take(10).collect();
        let created_at = now();
        let conn = self.conn();
        conn.execute(
            "INSERT INTO api_keys(account_id, name, hash, prefix, scopes, allowed_ips, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                account_id,
                name,
                api_key_hash(secret),
                prefix,
                join(scopes, |s| s.as_str()),
                ips.join(","),
                created_at,
                expires_at
            ],
        )?;
        Ok(ApiKey {
            id: conn.last_insert_rowid(),
            account_id,
            name: name.to_owned(),
            prefix,
            scopes: scopes.to_vec(),
            allowed_ips: ips,
            created_at,
            expires_at,
            last_used: 0,
            last_ip: String::new(),
        })
    }

    pub fn api_keys(&self, account_id: i64) -> Result<Vec<ApiKey>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {KEY_COLUMNS} FROM api_keys WHERE account_id = ?1
             ORDER BY created_at DESC, id DESC"
        ))?;
        let rows = st.query_map([account_id], row_to_key)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The key a secret belongs to; notes when and where it was used.
    /// The key with this secret, if any.
    pub fn find_api_key(&self, secret: &str) -> Result<Option<ApiKey>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {KEY_COLUMNS} FROM api_keys WHERE hash = ?1"),
                [api_key_hash(secret)],
                row_to_key,
            )
            .optional()?)
    }

    /// Notes when and from where a key was last used.
    pub fn mark_api_key_used(&self, id: i64, ip: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE api_keys SET last_used = ?2, last_ip = ?3 WHERE id = ?1",
            params![id, now(), ip],
        )?;
        Ok(())
    }

    pub fn delete_api_key(&self, account_id: i64, id: i64) -> Result<()> {
        let n = self.conn().execute(
            "DELETE FROM api_keys WHERE id = ?1 AND account_id = ?2",
            params![id, account_id],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound("API key".into()));
        }
        Ok(())
    }

    /// Removes an account's admin keys, when it stops being an admin.
    pub fn delete_admin_api_keys_of(&self, account_id: i64) -> Result<usize> {
        let keys = self.api_keys(account_id)?;
        let conn = self.conn();
        let mut n = 0;
        for k in keys
            .iter()
            .filter(|k| k.scopes.iter().any(|s| s.is_admin()))
        {
            n += conn.execute("DELETE FROM api_keys WHERE id = ?1", [k.id])?;
        }
        Ok(n)
    }

    // ----- relay hosts -----

    pub fn add_relay_host(
        &self,
        host: &str,
        port: u16,
        username: &str,
        password: &str,
    ) -> Result<RelayHost> {
        let host = check_host(host)?;
        if port == 0 {
            return Err(StoreError::Invalid("pick a port".into()));
        }
        if username.contains(['\r', '\n', '\0']) || password.contains(['\r', '\n', '\0']) {
            return Err(StoreError::Invalid(
                "the login has characters it can't have".into(),
            ));
        }
        if username.is_empty() != password.is_empty() {
            return Err(StoreError::Invalid(
                "give both a user name and a password, or neither".into(),
            ));
        }
        let created_at = now();
        let conn = self.conn();
        conn.execute(
            "INSERT INTO relay_hosts(host, port, username, password, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![host, port, username, password, created_at],
        )?;
        Ok(RelayHost {
            id: conn.last_insert_rowid(),
            host,
            port,
            username: username.to_owned(),
            password: password.to_owned(),
            created_at,
        })
    }

    pub fn relay_hosts(&self) -> Result<Vec<RelayHost>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, host, port, username, password, created_at FROM relay_hosts ORDER BY id",
        )?;
        let rows = st.query_map([], |r| {
            Ok(RelayHost {
                id: r.get(0)?,
                host: r.get(1)?,
                port: r.get(2)?,
                username: r.get(3)?,
                password: r.get(4)?,
                created_at: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn delete_relay_host(&self, id: i64) -> Result<()> {
        let n = self
            .conn()
            .execute("DELETE FROM relay_hosts WHERE id = ?1", [id])?;
        if n == 0 {
            return Err(StoreError::NotFound("relay host".into()));
        }
        Ok(())
    }

    /// Sends a domain's mail through a relay host, or directly with None.
    pub fn set_domain_relay(&self, domain: &str, relay: Option<i64>) -> Result<()> {
        let n = self.conn().execute(
            "UPDATE domains SET relay_host_id = ?2 WHERE name = ?1",
            params![domain.to_ascii_lowercase(), relay],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("domain {domain}")));
        }
        Ok(())
    }

    /// The relay hosts domains use, by domain name.
    pub fn domain_relays(&self) -> Result<Vec<(String, i64)>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT name, relay_host_id FROM domains WHERE relay_host_id IS NOT NULL ORDER BY name",
        )?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The relay to send a sender's mail through: its domain's, else the
    /// server-wide default, else none.
    pub fn relay_for(&self, sender: &str) -> Result<Option<RelayHost>> {
        let domain = crate::domain_of(sender).to_ascii_lowercase();
        let id: Option<i64> = self
            .conn()
            .query_row(
                "SELECT relay_host_id FROM domains WHERE name = ?1",
                [&domain],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let id = match id {
            Some(id) => Some(id),
            None => self
                .setting("default_relay_host")?
                .and_then(|v| v.parse::<i64>().ok()),
        };
        let Some(id) = id else { return Ok(None) };
        Ok(self
            .conn()
            .query_row(
                "SELECT id, host, port, username, password, created_at FROM relay_hosts WHERE id = ?1",
                [id],
                |r| {
                    Ok(RelayHost {
                        id: r.get(0)?,
                        host: r.get(1)?,
                        port: r.get(2)?,
                        username: r.get(3)?,
                        password: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    // ----- settings -----

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: Option<&str>) -> Result<()> {
        let conn = self.conn();
        match value {
            Some(v) => conn.execute(
                "INSERT INTO settings(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, v],
            )?,
            None => conn.execute("DELETE FROM settings WHERE key = ?1", [key])?,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store, i64) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        s.add_domain("example.com").unwrap();
        let a = s.create_account("ana@example.com", "x").unwrap();
        (d, s, a.id)
    }

    #[test]
    fn keys_are_found_by_secret_only() {
        let (_d, s, a) = store();
        let k = s
            .add_api_key(
                a,
                "ci",
                "rxk_secret1",
                &[Scope::Send],
                &["10.0.0.0/8".into()],
                0,
            )
            .unwrap();
        assert_eq!(k.prefix, "rxk_secret");
        s.mark_api_key_used(k.id, "10.1.2.3").unwrap();
        let got = s.find_api_key(" rxk_secret1 ").unwrap().unwrap();
        assert_eq!(got.id, k.id);
        assert_eq!(got.last_ip, "10.1.2.3");
        assert!(got.allows(Scope::Send) && !got.allows(Scope::Read));
        assert!(got.allows_ip("10.9.9.9".parse().unwrap()));
        assert!(!got.allows_ip("192.168.1.1".parse().unwrap()));
        assert!(s.find_api_key("rxk_other").unwrap().is_none());
        s.delete_api_key(a, k.id).unwrap();
        assert!(s.find_api_key("rxk_secret1").unwrap().is_none());
        assert!(
            s.add_api_key(a, "x", "y", &[Scope::Send], &["not an ip".into()], 0)
                .is_err()
        );
    }

    #[test]
    fn networks_match() {
        let ip = |s: &str| s.parse().unwrap();
        assert!(ip_in(ip("192.0.2.7"), "192.0.2.0/24"));
        assert!(!ip_in(ip("192.0.3.7"), "192.0.2.0/24"));
        assert!(ip_in(ip("::ffff:192.0.2.7"), "192.0.2.7"));
        assert!(ip_in(ip("2001:db8::1"), "2001:db8::/32"));
        assert!(ip_in(ip("8.8.8.8"), "0.0.0.0/0"));
    }

    #[test]
    fn relays_follow_the_sender_domain() {
        let (_d, s, _) = store();
        s.add_domain("example.org").unwrap();
        let r = s
            .add_relay_host("smtp.relay.example.net", 587, "u", "p")
            .unwrap();
        assert!(s.relay_for("ana@example.com").unwrap().is_none());
        s.set_domain_relay("example.com", Some(r.id)).unwrap();
        assert_eq!(s.relay_for("ana@example.com").unwrap().unwrap().id, r.id);
        assert!(s.relay_for("x@example.org").unwrap().is_none());
        s.set_setting("default_relay_host", Some(&r.id.to_string()))
            .unwrap();
        assert_eq!(s.relay_for("x@example.org").unwrap().unwrap().id, r.id);
        s.delete_relay_host(r.id).unwrap();
        assert!(s.relay_for("ana@example.com").unwrap().is_none());
        assert!(s.add_relay_host("bad host", 25, "", "").is_err());
    }
}

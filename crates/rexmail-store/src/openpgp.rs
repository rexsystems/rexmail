//! OpenPGP public keys people publish: one per account, served by the
//! Web Key Directory and added to mail they send as an Autocrypt header.
//!
//! The key is checked and cut down to the account's own user IDs before it
//! gets here (in rexmail-web); this keeps it and finds it again by the
//! WKD hash of an address.

use crate::{Result, Store, normalize_address, now};
use rusqlite::{OptionalExtension, Row, params};
use sha1::{Digest, Sha1};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE openpgp_keys (
        account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        fingerprint TEXT NOT NULL,
        key BLOB NOT NULL,
        user_ids TEXT NOT NULL,
        algorithm TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER,
        uploaded_at INTEGER NOT NULL,
        stripped INTEGER NOT NULL DEFAULT 0,
        autocrypt INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE openpgp_addresses (
        address TEXT PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES openpgp_keys(account_id) ON DELETE CASCADE,
        domain TEXT NOT NULL,
        wkd_hash TEXT NOT NULL
    );
    CREATE INDEX openpgp_addresses_wkd ON openpgp_addresses(domain, wkd_hash);
    CREATE INDEX openpgp_addresses_account ON openpgp_addresses(account_id);
"#;

/// Largest key taken, as uploaded.
pub const MAX_OPENPGP_KEY: usize = 64 * 1024;

/// A published key and what the panel shows about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPgpKey {
    pub account_id: i64,
    /// Upper-case hex.
    pub fingerprint: String,
    /// The key as published: binary OpenPGP packets.
    pub key: Vec<u8>,
    /// The user IDs left in the published key.
    pub user_ids: Vec<String>,
    /// Like `EdDSA` or `RSA 4096`.
    pub algorithm: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub uploaded_at: i64,
    /// Whether user IDs were taken out before publishing.
    pub stripped: bool,
    /// Add the key to mail the account sends, as an Autocrypt header.
    pub autocrypt: bool,
    /// The account's addresses the key is published for, lower case.
    pub addresses: Vec<String>,
}

/// The z-base-32 encoding (as WKD uses it) of `data`.
pub fn zbase32(data: &[u8]) -> String {
    const ABC: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ABC[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ABC[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The WKD name of a local part: z-base-32 of the SHA-1 of it in lower
/// case (draft-koch-openpgp-webkey-service, section 3.1).
pub fn wkd_hash(local_part: &str) -> String {
    zbase32(&Sha1::digest(local_part.to_lowercase().as_bytes()))
}

/// Splits an address into its lower-case local part and domain.
fn parts(address: &str) -> Option<(String, String)> {
    let a = normalize_address(address).ok()?;
    let (l, d) = a.rsplit_once('@')?;
    Some((l.to_lowercase(), d.to_lowercase()))
}

const COLUMNS: &str = "account_id, fingerprint, key, user_ids, algorithm, created_at,
     expires_at, uploaded_at, stripped, autocrypt";

fn key_row(r: &Row<'_>) -> rusqlite::Result<OpenPgpKey> {
    let uids: String = r.get(3)?;
    Ok(OpenPgpKey {
        account_id: r.get(0)?,
        fingerprint: r.get(1)?,
        key: r.get(2)?,
        user_ids: uids.lines().map(str::to_owned).collect(),
        algorithm: r.get(4)?,
        created_at: r.get(5)?,
        expires_at: r.get(6)?,
        uploaded_at: r.get(7)?,
        stripped: r.get(8)?,
        autocrypt: r.get(9)?,
        addresses: Vec::new(),
    })
}

impl Store {
    /// The account's published key, if it has one.
    pub fn openpgp_key(&self, account_id: i64) -> Result<Option<OpenPgpKey>> {
        let conn = self.conn();
        let Some(mut k) = conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM openpgp_keys WHERE account_id = ?1"),
                [account_id],
                key_row,
            )
            .optional()?
        else {
            return Ok(None);
        };
        let mut st = conn.prepare_cached(
            "SELECT address FROM openpgp_addresses WHERE account_id = ?1 ORDER BY address",
        )?;
        k.addresses = st
            .query_map([account_id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Some(k))
    }

    /// Puts in place the account's key, replacing the one it had. The
    /// caller checked it and that `addresses` are the account's.
    pub fn set_openpgp_key(&self, k: &OpenPgpKey) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        // A new key starts without Autocrypt unless it is the same key.
        let keep_autocrypt: bool = tx
            .query_row(
                "SELECT autocrypt FROM openpgp_keys WHERE account_id = ?1 AND fingerprint = ?2",
                params![k.account_id, k.fingerprint],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false);
        tx.execute(
            "DELETE FROM openpgp_keys WHERE account_id = ?1",
            [k.account_id],
        )?;
        tx.execute(
            "INSERT INTO openpgp_keys(account_id, fingerprint, key, user_ids, algorithm,
                 created_at, expires_at, uploaded_at, stripped, autocrypt)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                k.account_id,
                k.fingerprint,
                k.key,
                k.user_ids.join("\n"),
                k.algorithm,
                k.created_at,
                k.expires_at,
                now(),
                k.stripped,
                keep_autocrypt || k.autocrypt,
            ],
        )?;
        for a in &k.addresses {
            let Some((local, domain)) = parts(a) else {
                continue;
            };
            // An address belongs to one account, but an old row may be
            // left from before an alias moved: the newest key wins.
            tx.execute(
                "INSERT OR REPLACE INTO openpgp_addresses(address, account_id, domain, wkd_hash)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    format!("{local}@{domain}"),
                    k.account_id,
                    domain,
                    wkd_hash(&local)
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Takes the account's key down. Returns whether it had one.
    pub fn delete_openpgp_key(&self, account_id: i64) -> Result<bool> {
        let n = self.conn().execute(
            "DELETE FROM openpgp_keys WHERE account_id = ?1",
            [account_id],
        )?;
        Ok(n > 0)
    }

    /// Turns the Autocrypt header on or off. Returns whether there is a key.
    pub fn set_openpgp_autocrypt(&self, account_id: i64, on: bool) -> Result<bool> {
        let n = self.conn().execute(
            "UPDATE openpgp_keys SET autocrypt = ?2 WHERE account_id = ?1",
            params![account_id, on],
        )?;
        Ok(n > 0)
    }

    /// The key published for a WKD hash in a domain, if the address is
    /// still the key owner's. Returns the binary key.
    pub fn wkd_key(&self, domain: &str, hash: &str) -> Result<Option<Vec<u8>>> {
        let found: Option<(String, i64, Vec<u8>)> = self
            .conn()
            .query_row(
                "SELECT a.address, a.account_id, k.key FROM openpgp_addresses a
                 JOIN openpgp_keys k ON k.account_id = a.account_id
                 WHERE a.domain = ?1 AND a.wkd_hash = ?2",
                params![domain.to_lowercase(), hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((address, account, key)) = found else {
            return Ok(None);
        };
        // Aliases move and expire: serve only what is still the owner's.
        Ok((self.owner_of(&address)? == Some(account)).then_some(key))
    }

    /// The key to add to mail an account sends from `from`: only when the
    /// account asked for it and the key is published for that address.
    pub fn autocrypt_key(&self, account_id: i64, from: &str) -> Result<Option<Vec<u8>>> {
        let Some((local, domain)) = parts(from) else {
            return Ok(None);
        };
        Ok(self
            .conn()
            .query_row(
                "SELECT k.key FROM openpgp_keys k
                 JOIN openpgp_addresses a ON a.account_id = k.account_id
                 WHERE k.account_id = ?1 AND k.autocrypt = 1 AND a.address = ?2",
                params![account_id, format!("{local}@{domain}")],
                |r| r.get(0),
            )
            .optional()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zbase32_matches_the_wkd_draft() {
        // draft-koch-openpgp-webkey-service, section 3.1.
        assert_eq!(wkd_hash("Joe.Doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
        assert_eq!(zbase32(&[]), "");
        // RFC 6189 test vector style: one byte is two characters.
        assert_eq!(zbase32(&[0]), "yy");
        assert_eq!(zbase32(&[0xff]), "9h");
    }

    fn key(account_id: i64, addresses: &[&str]) -> OpenPgpKey {
        OpenPgpKey {
            account_id,
            fingerprint: "AB".repeat(20),
            key: vec![1, 2, 3],
            user_ids: vec!["Ann <ann@x.org>".into()],
            algorithm: "EdDSA".into(),
            created_at: 1,
            expires_at: None,
            uploaded_at: 0,
            stripped: false,
            autocrypt: false,
            addresses: addresses.iter().map(|a| a.to_string()).collect(),
        }
    }

    #[test]
    fn keys_are_found_by_wkd_hash_while_the_address_is_theirs() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.add_domain("x.org").unwrap();
        let ann = s.create_account("ann@x.org", "x").unwrap().id;
        let bob = s.create_account("bob@x.org", "x").unwrap().id;
        s.add_alias("info@x.org", "ann@x.org").unwrap();
        s.set_openpgp_key(&key(ann, &["Ann@X.org", "info@x.org"]))
            .unwrap();
        let got = s.openpgp_key(ann).unwrap().unwrap();
        assert_eq!(got.addresses, vec!["ann@x.org", "info@x.org"]);
        assert!(!got.autocrypt);
        assert!(got.uploaded_at > 0);
        assert_eq!(
            s.wkd_key("X.org", &wkd_hash("ANN")).unwrap(),
            Some(vec![1, 2, 3])
        );
        assert_eq!(s.wkd_key("x.org", &wkd_hash("bob")).unwrap(), None);
        assert_eq!(s.wkd_key("y.org", &wkd_hash("ann")).unwrap(), None);
        // The alias goes to Bob: Ann's key isn't served for it any more.
        s.delete_alias("info@x.org").unwrap();
        s.add_alias("info@x.org", "bob@x.org").unwrap();
        assert_eq!(s.wkd_key("x.org", &wkd_hash("info")).unwrap(), None);

        // Autocrypt only when asked, and only for the key's addresses.
        assert_eq!(s.autocrypt_key(ann, "ann@x.org").unwrap(), None);
        assert!(s.set_openpgp_autocrypt(ann, true).unwrap());
        assert!(s.autocrypt_key(ann, "ANN@x.org").unwrap().is_some());
        assert_eq!(s.autocrypt_key(ann, "other@x.org").unwrap(), None);
        assert_eq!(s.autocrypt_key(bob, "ann@x.org").unwrap(), None);
        // The same key again keeps the setting; another key starts without.
        s.set_openpgp_key(&key(ann, &["ann@x.org"])).unwrap();
        assert!(s.openpgp_key(ann).unwrap().unwrap().autocrypt);
        let mut other = key(ann, &["ann@x.org"]);
        other.fingerprint = "CD".repeat(20);
        s.set_openpgp_key(&other).unwrap();
        assert!(!s.openpgp_key(ann).unwrap().unwrap().autocrypt);
        assert!(!s.set_openpgp_autocrypt(bob, true).unwrap());

        assert!(s.delete_openpgp_key(ann).unwrap());
        assert_eq!(s.openpgp_key(ann).unwrap(), None);
        assert_eq!(s.wkd_key("x.org", &wkd_hash("ann")).unwrap(), None);
        assert!(!s.delete_openpgp_key(ann).unwrap());
    }
}

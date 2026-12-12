//! Message authentication for rexmail.
//!
//! Today: DKIM keys and DKIM signing of the mail your users send, plus the
//! header checks that go with it. Next: SPF, DKIM and DMARC checks on mail
//! that comes in.
//!
//! The cryptography and DKIM canonicalization come from the `mail-auth`
//! crate, kept behind this small interface so it can be swapped for our
//! own code later without touching the rest of the server.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use mail_auth::{
    crypto::{Ed25519Key, RsaKey, Sha256},
    dkim::DkimSigner,
    headers::HeaderWriter,
    signer::Ready,
};
use mail_parser::MessageParser;
use rexmail_store::{DkimKeyRecord, Store, StoreError, normalize_address};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Store(#[from] StoreError),
    #[error("key error: {0}")]
    Key(String),
    #[error("signing failed: {0}")]
    Sign(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// DKIM signing algorithms rexmail uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// RSA-SHA256 with a 2048-bit key: what every receiver checks.
    Rsa,
    /// Ed25519-SHA256 (RFC 8463): small and fast; checked by some receivers.
    Ed25519,
}

impl Algorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Algorithm::Rsa => "rsa",
            Algorithm::Ed25519 => "ed25519",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "rsa" => Some(Algorithm::Rsa),
            "ed25519" => Some(Algorithm::Ed25519),
            _ => None,
        }
    }

    fn selector_prefix(self) -> &'static str {
        match self {
            Algorithm::Rsa => "rsa",
            Algorithm::Ed25519 => "ed",
        }
    }
}

/// Makes a new key for `domain`. The selector holds the algorithm and the
/// year and month, so a later rotation gets a new name.
pub fn generate_key(domain: &str, algorithm: Algorithm, now: i64) -> Result<DkimKeyRecord> {
    let (private_key, public_key) = match algorithm {
        Algorithm::Rsa => {
            use aws_lc_rs::{
                encoding::AsDer,
                rsa::{KeyPair, KeySize},
                signature::KeyPair as _,
            };
            let kp = KeyPair::generate(KeySize::Rsa2048)
                .map_err(|_| Error::Key("RSA key generation failed".into()))?;
            let private = kp
                .as_der()
                .map_err(|_| Error::Key("RSA key encoding failed".into()))?;
            let public = kp
                .public_key()
                .as_der()
                .map_err(|_| Error::Key("RSA public key encoding failed".into()))?;
            (private.as_ref().to_vec(), public.as_ref().to_vec())
        }
        Algorithm::Ed25519 => {
            let der = Ed25519Key::generate_pkcs8().map_err(|e| Error::Key(e.to_string()))?;
            let key = Ed25519Key::from_pkcs8_der(&der).map_err(|e| Error::Key(e.to_string()))?;
            let public = key.public_key();
            (der, public)
        }
    };
    let (y, m, _) = rexmail_store::time::civil_from_days(now.div_euclid(86_400));
    Ok(DkimKeyRecord {
        domain: domain.to_lowercase(),
        selector: format!("{}{y:04}{m:02}", algorithm.selector_prefix()),
        algorithm: algorithm.as_str().to_owned(),
        private_key,
        public_key,
        created_at: now,
    })
}

/// Makes and stores an RSA and an Ed25519 key for `domain`, unless it
/// already has keys. Returns the domain's keys.
pub fn ensure_keys(st: &Store, domain: &str, now: i64) -> Result<Vec<DkimKeyRecord>> {
    let existing = st.dkim_keys(domain)?;
    if !existing.is_empty() {
        return Ok(existing);
    }
    for alg in [Algorithm::Rsa, Algorithm::Ed25519] {
        add_key(st, generate_key(domain, alg, now)?)?;
    }
    Ok(st.dkim_keys(domain)?)
}

/// Stores `key`, adding a letter to its selector if the name is taken.
pub fn add_key(st: &Store, mut key: DkimKeyRecord) -> Result<DkimKeyRecord> {
    let base = key.selector.clone();
    for suffix in ["", "b", "c", "d", "e", "f", "g", "h"] {
        key.selector = format!("{base}{suffix}");
        match st.add_dkim_key(&key) {
            Ok(()) => return Ok(key),
            Err(StoreError::Exists(_)) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::Key(format!(
        "too many DKIM keys named {base} for {}",
        key.domain
    )))
}

/// The DNS TXT record that publishes a key: its name and its value.
pub fn dns_record(key: &DkimKeyRecord) -> (String, String) {
    let k = match Algorithm::parse(&key.algorithm) {
        Some(Algorithm::Ed25519) => "ed25519",
        _ => "rsa",
    };
    (
        format!("{}._domainkey.{}", key.selector, key.domain),
        format!("v=DKIM1; k={k}; p={}", B64.encode(&key.public_key)),
    )
}

/// One DNS record a domain needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// `MX` or `TXT`.
    pub kind: &'static str,
    pub name: String,
    pub value: String,
    /// MX preference.
    pub priority: Option<u16>,
}

/// The records `domain` needs so its mail reaches this server and other
/// servers trust what it sends: MX, SPF, one DKIM record per key, DMARC.
pub fn recommended_records(domain: &str, hostname: &str, keys: &[DkimKeyRecord]) -> Vec<DnsRecord> {
    let domain = domain.to_lowercase();
    let mut out = vec![
        DnsRecord {
            kind: "MX",
            name: domain.clone(),
            value: hostname.trim_end_matches('.').to_owned(),
            priority: Some(10),
        },
        DnsRecord {
            kind: "TXT",
            name: domain.clone(),
            // Only the servers in MX may send for the domain.
            value: "v=spf1 mx -all".into(),
            priority: None,
        },
    ];
    for key in keys {
        let (name, value) = dns_record(key);
        out.push(DnsRecord {
            kind: "TXT",
            name,
            value,
            priority: None,
        });
    }
    out.push(DnsRecord {
        kind: "TXT",
        name: format!("_dmarc.{domain}"),
        // Strict alignment: rexmail always signs with the From domain.
        // A new domain starts at p=none so nothing is lost while the owner
        // checks the reports; raise it to p=quarantine once they are clean.
        value: "v=DMARC1; p=none; adkim=s; aspf=s".into(),
        priority: None,
    });
    out
}

/// Headers we sign. Names that are missing from a message are still listed,
/// so nobody can add them later without breaking the signature.
const SIGNED_HEADERS: &[&str] = &[
    "From",
    "Sender",
    "Reply-To",
    "Subject",
    "Date",
    "Message-ID",
    "To",
    "Cc",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
    "Content-ID",
    "Content-Description",
    "In-Reply-To",
    "References",
    "List-Id",
    "List-Help",
    "List-Unsubscribe",
    "List-Unsubscribe-Post",
    "List-Subscribe",
    "List-Post",
    "List-Owner",
    "List-Archive",
];

/// A key ready to sign for its domain.
enum LoadedKey {
    Rsa(DkimSigner<RsaKey<Sha256>, Ready>),
    Ed25519(DkimSigner<Ed25519Key, Ready>),
}

fn load(rec: &DkimKeyRecord) -> Result<LoadedKey> {
    match Algorithm::parse(&rec.algorithm) {
        Some(Algorithm::Rsa) => {
            let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(rec.private_key.clone()));
            let key = RsaKey::<Sha256>::from_key_der(der).map_err(|e| Error::Key(e.to_string()))?;
            Ok(LoadedKey::Rsa(
                DkimSigner::from_key(key)
                    .domain(rec.domain.as_str())
                    .selector(rec.selector.as_str())
                    .headers(SIGNED_HEADERS.iter().copied()),
            ))
        }
        Some(Algorithm::Ed25519) => {
            let key = Ed25519Key::from_pkcs8_der(&rec.private_key)
                .map_err(|e| Error::Key(e.to_string()))?;
            Ok(LoadedKey::Ed25519(
                DkimSigner::from_key(key)
                    .domain(rec.domain.as_str())
                    .selector(rec.selector.as_str())
                    .headers(SIGNED_HEADERS.iter().copied()),
            ))
        }
        None => Err(Error::Key(format!("unknown algorithm {}", rec.algorithm))),
    }
}

/// How long parsed keys are kept before the store is read again, so keys
/// added with the command line are picked up without a restart.
const CACHE_FOR: Duration = Duration::from_secs(60);

type CacheEntry = (Instant, Arc<Vec<LoadedKey>>);

/// Signs outgoing mail with the keys of the sender's domain.
#[derive(Default)]
pub struct Signer {
    cache: Mutex<HashMap<String, CacheEntry>>,
}

impl Signer {
    pub fn new() -> Self {
        Self::default()
    }

    fn keys(&self, st: &Store, domain: &str) -> Result<Arc<Vec<LoadedKey>>> {
        let domain = domain.to_lowercase();
        {
            let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((at, keys)) = cache.get(&domain)
                && at.elapsed() < CACHE_FOR
            {
                return Ok(keys.clone());
            }
        }
        let mut loaded = Vec::new();
        for rec in st.dkim_keys(&domain)? {
            match load(&rec) {
                Ok(k) => loaded.push(k),
                Err(e) => tracing::warn!(domain, selector = rec.selector, "bad DKIM key: {e}"),
            }
        }
        let keys = Arc::new(loaded);
        self.cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(domain, (Instant::now(), keys.clone()));
        Ok(keys)
    }

    /// Returns the `DKIM-Signature` header lines to put in front of
    /// `message`: one per key of `domain`, or nothing when it has no keys.
    pub fn sign(&self, st: &Store, domain: &str, message: &[u8]) -> Result<Vec<u8>> {
        let keys = self.keys(st, domain)?;
        let mut out = Vec::new();
        for key in keys.iter() {
            let signature = match key {
                LoadedKey::Rsa(s) => s.sign(message),
                LoadedKey::Ed25519(s) => s.sign(message),
            }
            .map_err(|e| Error::Sign(e.to_string()))?;
            out.extend_from_slice(signature.to_header().as_bytes());
        }
        Ok(out)
    }
}

/// What submission needs to know about a message's own headers.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HeaderFacts {
    /// Addresses in the From header(s), normalized.
    pub from: Vec<String>,
    pub has_date: bool,
    pub has_message_id: bool,
}

/// Reads the From, Date and Message-ID headers of a message.
pub fn header_facts(message: &[u8]) -> HeaderFacts {
    let Some(msg) = MessageParser::default().parse_headers(message) else {
        return HeaderFacts::default();
    };
    let mut from = Vec::new();
    for list in msg.all_from() {
        for mailbox in list.mailboxes() {
            match mailbox.address().map(normalize_address) {
                Some(Ok(a)) => from.push(a),
                // Something we cannot read as an address must not slip
                // past the sender check, so keep it as written.
                Some(Err(_)) => from.push(mailbox.address().unwrap_or_default().to_owned()),
                None => {}
            }
        }
    }
    HeaderFacts {
        from,
        has_date: msg.date().is_some(),
        has_message_id: msg.message_id().is_some(),
    }
}

#[cfg(test)]
mod tests;

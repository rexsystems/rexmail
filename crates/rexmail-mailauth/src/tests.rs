use super::*;
use mail_auth::{
    AuthenticatedMessage, DkimResult, MessageAuthenticator, NoCache, Parameters, ResolverCache,
    TxtRecord, dkim::DomainKey, dns::TxtRecordParser,
};
use std::{borrow::Borrow, hash::Hash, time::Instant};

const NOW: i64 = 1_797_086_400; // 12 Dec 2026

fn store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let st = Store::open(dir.path()).unwrap();
    st.add_domain("example.com").unwrap();
    (dir, st)
}

/// TXT answers served from memory, so tests need no network.
#[derive(Default)]
struct Txt(Mutex<HashMap<Box<str>, TxtRecord>>);

impl ResolverCache<Box<str>, TxtRecord> for Txt {
    fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.lock().unwrap().get(name).cloned()
    }
    fn remove<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.lock().unwrap().remove(name)
    }
    fn insert(&self, key: Box<str>, value: TxtRecord, _: Instant) {
        self.0.lock().unwrap().insert(key, value);
    }
}

#[derive(Default)]
struct Dns {
    txt: Txt,
}

impl mail_auth::DnsCache for Dns {
    type Txt = Txt;
    type Mx = NoCache;
    type Ipv4 = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;
    fn txt(&self) -> Option<&Txt> {
        Some(&self.txt)
    }
    fn mx(&self) -> Option<&NoCache> {
        None
    }
    fn ipv4(&self) -> Option<&NoCache> {
        None
    }
    fn ipv6(&self) -> Option<&NoCache> {
        None
    }
    fn ptr(&self) -> Option<&NoCache> {
        None
    }
}

const MESSAGE: &[u8] = b"From: Alex <alex@example.com>\r\n\
To: friend@example.org\r\n\
Subject: Salut\r\n\
Date: Sat, 12 Dec 2026 14:40:00 +0000\r\n\
Message-ID: <1@example.com>\r\n\
\r\n\
Blana bomba!\r\n";

#[test]
fn keys_and_dns_records() {
    let (_d, st) = store();
    let keys = ensure_keys(&st, "Example.com", NOW).unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].selector, "rsa202612");
    assert_eq!(keys[1].selector, "ed202612");
    // A second call keeps the same keys.
    let again = ensure_keys(&st, "example.com", NOW).unwrap();
    assert_eq!(again, keys);
    let (name, value) = dns_record(&keys[1]);
    assert_eq!(name, "ed202612._domainkey.example.com");
    assert!(value.starts_with("v=DKIM1; k=ed25519; p="));
    // A key made in the same month gets the next free selector.
    let extra = add_key(
        &st,
        generate_key("example.com", Algorithm::Rsa, NOW).unwrap(),
    )
    .unwrap();
    assert_eq!(extra.selector, "rsa202612b");
    // The private key never shows in debug output.
    assert!(!format!("{:?}", keys[0]).contains("private_key"));
    // Keys only for our own domains.
    let other = generate_key("other.org", Algorithm::Ed25519, NOW).unwrap();
    assert!(st.add_dkim_key(&other).is_err());
}

#[tokio::test]
async fn signatures_verify() {
    let (_d, st) = store();
    let keys = ensure_keys(&st, "example.com", NOW).unwrap();
    let signer = Signer::new();
    let headers = signer.sign(&st, "example.com", MESSAGE).unwrap();
    let text = String::from_utf8(headers.clone()).unwrap();
    assert_eq!(text.matches("DKIM-Signature:").count(), 2);
    assert!(text.contains("a=rsa-sha256") && text.contains("a=ed25519-sha256"));

    let dns = Dns::default();
    for key in &keys {
        let (name, value) = dns_record(key);
        let parsed = DomainKey::parse(value.as_bytes()).unwrap();
        dns.txt.insert(
            format!("{name}.").into_boxed_str(),
            parsed.into(),
            Instant::now(),
        );
    }
    let resolver = MessageAuthenticator::new_cloudflare().unwrap();

    let mut signed = headers.clone();
    signed.extend_from_slice(MESSAGE);
    let msg = AuthenticatedMessage::parse(&signed).unwrap();
    let out = resolver
        .verify_dkim(Parameters::new(&msg).with_cache(&dns))
        .await;
    assert_eq!(out.len(), 2);
    for o in &out {
        assert_eq!(o.result(), &DkimResult::Pass, "{o:?}");
    }

    // Changing the subject breaks both signatures.
    let tampered = String::from_utf8(signed)
        .unwrap()
        .replace("Subject: Salut", "Subject: Plata urgenta");
    let msg = AuthenticatedMessage::parse(tampered.as_bytes()).unwrap();
    let out = resolver
        .verify_dkim(Parameters::new(&msg).with_cache(&dns))
        .await;
    assert!(
        out.iter()
            .all(|o| matches!(o.result(), DkimResult::Fail(_)))
    );
}

#[test]
fn no_keys_no_signature() {
    let (_d, st) = store();
    assert!(
        Signer::new()
            .sign(&st, "example.com", MESSAGE)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn reads_header_facts() {
    let f = header_facts(MESSAGE);
    assert_eq!(f.from, vec!["alex@example.com".to_string()]);
    assert!(f.has_date && f.has_message_id);
    let f = header_facts(b"From: a@X.ORG, \"B\" <b@y.org>\r\nSubject: x\r\n\r\nhi\r\n");
    assert_eq!(f.from, vec!["a@x.org".to_string(), "b@y.org".to_string()]);
    assert!(!f.has_date && !f.has_message_id);
    assert!(header_facts(b"Subject: none\r\n\r\nhi\r\n").from.is_empty());
}

#[test]
fn recommended_dns() {
    let (_d, st) = store();
    let keys = ensure_keys(&st, "example.com", NOW).unwrap();
    let r = recommended_records("example.com", "mail.example.com.", &keys);
    let kinds: Vec<_> = r.iter().map(|r| (r.kind, r.name.as_str())).collect();
    assert_eq!(
        kinds,
        [
            ("MX", "example.com"),
            ("TXT", "example.com"),
            ("TXT", "rsa202612._domainkey.example.com"),
            ("TXT", "ed202612._domainkey.example.com"),
            ("TXT", "_dmarc.example.com"),
        ]
    );
    assert_eq!(r[0].value, "mail.example.com");
    assert_eq!(r[0].priority, Some(10));
}

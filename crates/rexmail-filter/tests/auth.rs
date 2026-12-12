//! SPF, DKIM, DMARC and reverse DNS against a fake DNS server, with test
//! domains only.

use rexmail_filter::{
    Action, Check, Dmarc, Filter, FilterConfig, Spf,
    testdns::{FakeDns, Records},
};
use rexmail_store::Store;
use std::net::IpAddr;

const GOOD_IP: &str = "192.0.2.10";
const BAD_IP: &str = "198.51.100.7";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn config() -> FilterConfig {
    FilterConfig {
        hostname: "mx.example.net".into(),
        honor_dmarc_reject: true,
    }
}

fn message(from: &str) -> Vec<u8> {
    format!(
        "From: Ana <{from}>\r\nTo: mihai@example.net\r\nSubject: Salut\r\n\
         Date: Sat, 12 Dec 2026 10:00:00 +0000\r\nMessage-ID: <1@example.com>\r\n\r\n\
         Ne vedem la cafea.\r\n"
    )
    .into_bytes()
}

/// example.com publishes SPF, DMARC p=reject and its DKIM keys, and its
/// server's address has matching reverse DNS. Returns the store that holds
/// the signing keys.
fn publish_example_com(records: &Records) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let st = Store::open(dir.path()).unwrap();
    st.add_domain("example.com").unwrap();
    let keys = rexmail_mailauth::ensure_keys(&st, "example.com", 1_797_086_400).unwrap();
    for key in &keys {
        let (name, value) = rexmail_mailauth::dns_record(key);
        records.txt(&name, &value);
    }
    records
        .txt("example.com", &format!("v=spf1 ip4:{GOOD_IP} -all"))
        .txt("_dmarc.example.com", "v=DMARC1; p=reject")
        .ptr(ip(GOOD_IP), "mail.example.com")
        .ip("mail.example.com", ip(GOOD_IP));
    (dir, st)
}

fn signed(st: &Store, raw: &[u8]) -> Vec<u8> {
    let mut out = rexmail_mailauth::Signer::new()
        .sign(st, "example.com", raw)
        .unwrap();
    out.extend_from_slice(raw);
    out
}

#[tokio::test]
async fn genuine_mail_passes_everything() {
    let dns = FakeDns::start().await.unwrap();
    let (_dir, st) = publish_example_com(&dns.records);
    let filter = Filter::new(dns.authenticator(), config());
    let raw = signed(&st, &message("ana@example.com"));

    let v = filter
        .check(ip(GOOD_IP), "mail.example.com", "ana@example.com", &raw)
        .await;
    assert_eq!(v.auth.spf, Spf::Pass);
    assert_eq!(v.auth.dkim_pass, vec!["example.com", "example.com"]);
    assert_eq!(v.auth.dkim_fail, 0);
    assert_eq!(v.auth.dmarc, Dmarc::Pass);
    assert_eq!(v.auth.iprev, Check::Pass);
    let Action::Accept { headers } = v.action else {
        panic!("refused: {:?}", v.action)
    };
    assert!(headers.starts_with("Authentication-Results: mx.example.net;"));
    for part in ["spf=pass", "dkim=pass", "dmarc=pass", "iprev=pass"] {
        assert!(headers.contains(part), "{part} missing in {headers}");
    }
}

#[tokio::test]
async fn forged_sender_is_refused_when_the_domain_asks() {
    let dns = FakeDns::start().await.unwrap();
    let (_dir, _st) = publish_example_com(&dns.records);
    let filter = Filter::new(dns.authenticator(), config());
    let raw = message("ana@example.com");

    let v = filter
        .check(ip(BAD_IP), "spam.example.org", "ana@example.com", &raw)
        .await;
    assert_eq!(v.auth.spf, Spf::Fail);
    assert!(v.auth.dkim_pass.is_empty());
    assert_eq!(v.auth.dmarc, Dmarc::Fail);
    assert_eq!(v.auth.from_domain, "example.com");
    match v.action {
        Action::Reject { code, enhanced, .. } => {
            assert_eq!((code, enhanced), (550, "5.7.1"));
        }
        other => panic!("accepted: {other:?}"),
    }

    // With the policy switched off the message gets in, marked as failing.
    let lenient = Filter::new(
        dns.authenticator(),
        FilterConfig {
            honor_dmarc_reject: false,
            ..config()
        },
    );
    let v = lenient
        .check(ip(BAD_IP), "spam.example.org", "ana@example.com", &raw)
        .await;
    let Action::Accept { headers } = v.action else {
        panic!("refused")
    };
    assert!(headers.contains("dmarc=fail"), "{headers}");
    assert!(headers.contains("spf=fail"), "{headers}");
}

#[tokio::test]
async fn a_relaxed_policy_only_marks_the_failure() {
    let dns = FakeDns::start().await.unwrap();
    dns.records
        .txt("example.org", "v=spf1 ip4:192.0.2.99 ~all")
        .txt("_dmarc.example.org", "v=DMARC1; p=none");
    let filter = Filter::new(dns.authenticator(), config());
    let raw = message("ion@example.org");

    let v = filter
        .check(ip(BAD_IP), "relay.example.org", "ion@example.org", &raw)
        .await;
    assert_eq!(v.auth.spf, Spf::SoftFail);
    assert_eq!(v.auth.dmarc, Dmarc::Fail);
    assert_eq!(v.auth.iprev, Check::Fail);
    assert!(matches!(v.action, Action::Accept { .. }));
}

#[tokio::test]
async fn domains_without_records_are_neither_good_nor_bad() {
    let dns = FakeDns::start().await.unwrap();
    let filter = Filter::new(dns.authenticator(), config());
    let raw = message("cineva@example.net");

    let v = filter
        .check(ip(BAD_IP), "x.example.net", "cineva@example.net", &raw)
        .await;
    assert_eq!(v.auth.spf, Spf::None);
    assert_eq!(v.auth.dmarc, Dmarc::None);
    assert!(matches!(v.action, Action::Accept { .. }));
}

#[test]
fn forged_results_with_our_name_are_removed() {
    let raw = b"Authentication-Results: mx.example.net; spf=pass\r\n\
                \tsmtp.mailfrom=ana@example.com\r\n\
                Authentication-Results: other.example.org; spf=fail\r\n\
                authentication-results:MX.EXAMPLE.NET;dkim=pass\r\n\
                Subject: hi\r\n\r\n\
                Authentication-Results: mx.example.net; in the body stays\r\n";
    let out = String::from_utf8(rexmail_filter::auth::strip_forged(raw, "mx.example.net")).unwrap();
    assert_eq!(
        out,
        "Authentication-Results: other.example.org; spf=fail\r\n\
         Subject: hi\r\n\r\n\
         Authentication-Results: mx.example.net; in the body stays\r\n"
    );
}

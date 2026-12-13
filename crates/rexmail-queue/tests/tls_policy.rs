//! TLS rules for outgoing mail: an admin's rules per destination, MTA-STS
//! policies and senders who ask for TLS.

use rexmail_auth::{Authenticator, hash_password};
use rexmail_queue::{Outcome, QueueContext, Resolver, Target, process};
use rexmail_smtp::{Mode, SmtpContext};
use rexmail_store::{AccountTls, Store, StoredSts, TlsPolicy, now};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpListener;

const MX: &str = "mx.remote.example";

fn store_with(domain: &str, user: &str) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path()).unwrap();
    s.add_domain(domain).unwrap();
    s.create_account(user, &hash_password("correct horse battery").unwrap())
        .unwrap();
    (dir, s)
}

/// The recipient's server, with or without STARTTLS. Returns a connector
/// that trusts its certificate.
async fn remote(store: Store, tls: bool) -> (SocketAddr, tokio_rustls::TlsConnector) {
    let (acceptor, cert) = rexmail_tls::self_signed(MX).unwrap();
    let ctx = Arc::new(SmtpContext {
        auth: Arc::new(Authenticator::new(
            store.clone(),
            5,
            Duration::from_secs(60),
        )),
        store: store.clone(),
        hostname: MX.into(),
        tls: tls.then_some(acceptor),
        max_message_size: 1_000_000,
        max_recipients: 10,
        timeout: Duration::from_secs(10),
        max_connections: 10,
        delivery: Arc::new(rexmail_delivery::Delivery::new(store.clone(), MX)),
        filter: None,
        greylist: None,
        antivirus: None,
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(rexmail_smtp::serve(l, Mode::Inbound, ctx));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    (addr, tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

fn ctx(store: Store, addr: SocketAddr, trust: Option<tokio_rustls::TlsConnector>) -> QueueContext {
    QueueContext {
        store,
        hostname: "mail.local.example".into(),
        resolver: Resolver::Static(vec![Target {
            host: MX.into(),
            addr,
        }]),
        timeout: Duration::from_secs(5),
        concurrency: 1,
        wake: Default::default(),
        relay_tls: trust,
        dane: None,
    }
}

const MSG: &[u8] = b"From: a@local.example\r\nSubject: hi\r\n\r\nhello\r\n";

async fn send(ctx: &QueueContext) -> Outcome {
    let s = &ctx.store;
    let blob = s.put_blob(MSG).unwrap();
    let id = s
        .enqueue("a@local.example", "b@remote.example", &blob)
        .unwrap();
    let item = s.due(10).unwrap().remove(0);
    let o = process(ctx, item).await;
    // Leave nothing queued for the next call.
    let _ = s.dequeue(id);
    o
}

fn temporary(o: Outcome, needle: &str) {
    match o {
        Outcome::Temporary(m) => assert!(m.contains(needle), "{m}"),
        o => panic!("expected a temporary failure with {needle:?}, got {o:?}"),
    }
}

#[tokio::test]
async fn destination_rules() {
    let (_d1, local) = store_with("local.example", "a@local.example");
    let (_d2, r1) = store_with("remote.example", "b@remote.example");
    let (_d3, r2) = store_with("remote.example", "b@remote.example");
    let (plain, _) = remote(r1, false).await;
    let (secure, trust) = remote(r2, true).await;

    // No rule: a server without TLS still gets the mail.
    assert!(matches!(
        send(&ctx(local.clone(), plain, None)).await,
        Outcome::Delivered(_)
    ));

    local
        .set_tls_policy("remote.example", TlsPolicy::Encrypt, "")
        .unwrap();
    temporary(
        send(&ctx(local.clone(), plain, None)).await,
        "doesn't offer STARTTLS",
    );
    // Any certificate does for "encrypt".
    assert!(matches!(
        send(&ctx(local.clone(), secure, None)).await,
        Outcome::Delivered(_)
    ));

    // "verify" needs a certificate the roots trust.
    local
        .set_tls_policy("remote.example", TlsPolicy::Verify, "")
        .unwrap();
    temporary(
        send(&ctx(local.clone(), secure, None)).await,
        "valid certificate",
    );
    assert!(matches!(
        send(&ctx(local.clone(), secure, Some(trust))).await,
        Outcome::Delivered(_)
    ));

    // "none" goes in the clear even to a server that offers TLS.
    local
        .set_tls_policy("remote.example", TlsPolicy::None, "")
        .unwrap();
    assert!(matches!(
        send(&ctx(local.clone(), secure, None)).await,
        Outcome::Delivered(_)
    ));
}

#[tokio::test]
async fn senders_who_ask_for_tls() {
    let (_d1, local) = store_with("local.example", "a@local.example");
    let (_d2, r1) = store_with("remote.example", "b@remote.example");
    let (plain, _) = remote(r1, false).await;
    let a = local
        .account_by_address("a@local.example")
        .unwrap()
        .unwrap();
    local
        .set_account_tls(
            a.id,
            AccountTls {
                require_in: false,
                require_out: true,
            },
        )
        .unwrap();
    temporary(
        send(&ctx(local.clone(), plain, None)).await,
        "a@local.example sends mail only over TLS",
    );
    // An admin's "none" for the destination doesn't override the sender.
    local
        .set_tls_policy("remote.example", TlsPolicy::None, "")
        .unwrap();
    temporary(
        send(&ctx(local.clone(), plain, None)).await,
        "only over TLS",
    );
}

#[tokio::test]
async fn mta_sts_policies() {
    let (_d1, local) = store_with("local.example", "a@local.example");
    let (_d2, r2) = store_with("remote.example", "b@remote.example");
    let (secure, trust) = remote(r2, true).await;
    let policy = |mode: &str, mx: &str| StoredSts {
        policy_id: "1".into(),
        mode: mode.into(),
        mx: vec![mx.into()],
        max_age: 86400,
        fetched_at: now(),
        checked_at: now(),
    };

    // An enforced policy that doesn't list our MX stops the mail.
    local
        .put_mta_sts("remote.example", &policy("enforce", "*.elsewhere.example"))
        .unwrap();
    temporary(
        send(&ctx(local.clone(), secure, Some(trust.clone()))).await,
        "MTA-STS policy lists",
    );

    // One that lists it wants a valid certificate.
    local
        .put_mta_sts("remote.example", &policy("enforce", "*.remote.example"))
        .unwrap();
    temporary(
        send(&ctx(local.clone(), secure, None)).await,
        "MTA-STS policy asks",
    );
    assert!(matches!(
        send(&ctx(local.clone(), secure, Some(trust.clone()))).await,
        Outcome::Delivered(_)
    ));

    // Testing mode and expired policies change nothing.
    local
        .put_mta_sts("remote.example", &policy("testing", "*.elsewhere.example"))
        .unwrap();
    assert!(matches!(
        send(&ctx(local.clone(), secure, None)).await,
        Outcome::Delivered(_)
    ));
    local
        .put_mta_sts(
            "remote.example",
            &StoredSts {
                fetched_at: now() - 90_000,
                ..policy("enforce", "*.elsewhere.example")
            },
        )
        .unwrap();
    assert!(matches!(
        send(&ctx(local.clone(), secure, None)).await,
        Outcome::Delivered(_)
    ));

    // An admin's rule for the destination wins over the policy.
    local
        .put_mta_sts("remote.example", &policy("enforce", "*.elsewhere.example"))
        .unwrap();
    local
        .set_tls_policy("remote.example", TlsPolicy::Encrypt, "")
        .unwrap();
    assert!(matches!(
        send(&ctx(local.clone(), secure, None)).await,
        Outcome::Delivered(_)
    ));
}

use rexmail_auth::{Authenticator, hash_password};
use rexmail_queue::{Outcome, QueueContext, Resolver, Target, run_once};
use rexmail_smtp::{Mode, SmtpContext};
use rexmail_store::Store;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpListener;

fn store_with(domain: &str, user: &str) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path()).unwrap();
    s.add_domain(domain).unwrap();
    s.create_account(user, &hash_password("correct horse battery").unwrap())
        .unwrap();
    (dir, s)
}

async fn remote_server(store: Store) -> SocketAddr {
    let (tls, _) = rexmail_tls::self_signed("mx.remote.example").unwrap();
    let ctx = Arc::new(SmtpContext {
        auth: Arc::new(Authenticator::new(
            store.clone(),
            5,
            Duration::from_secs(60),
        )),
        store: store.clone(),
        hostname: "mx.remote.example".into(),
        tls: Some(tls),
        max_message_size: 1_000_000,
        max_recipients: 10,
        timeout: Duration::from_secs(10),
        max_connections: 10,
        delivery: Arc::new(rexmail_delivery::Delivery::new(
            store.clone(),
            "mx.remote.example",
        )),
        filter: None,
        greylist: None,
        antivirus: None,
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(rexmail_smtp::serve(l, Mode::Inbound, ctx));
    addr
}

fn queue_ctx(store: Store, addr: SocketAddr) -> Arc<QueueContext> {
    Arc::new(QueueContext {
        store: store.clone(),
        hostname: "mail.local.example".into(),
        resolver: Resolver::Static(vec![Target {
            host: "mx.remote.example".into(),
            addr,
        }]),
        timeout: Duration::from_secs(5),
        concurrency: 4,
        wake: Default::default(),
        relay_tls: None,
        dane: None,
        tls_reports: false,
        tls_report_rua: None,
        webhook_wake: None,
    })
}

const MSG: &[u8] =
    b"Received: from x\r\nFrom: a@local.example\r\nSubject: hi\r\n\r\n.leading dot\r\nbye\r\n";

#[tokio::test]
async fn delivers_over_starttls() {
    let (_d1, local) = store_with("local.example", "a@local.example");
    let (_d2, remote) = store_with("remote.example", "b@remote.example");
    let addr = remote_server(remote.clone()).await;
    let blob = local.put_blob(MSG).unwrap();
    local
        .enqueue("a@local.example", "b@remote.example", &blob)
        .unwrap();

    let n = run_once(&queue_ctx(local.clone(), addr)).await.unwrap();
    assert_eq!(n, 1);
    assert_eq!(local.queue_len().unwrap(), 0);

    let b = remote
        .account_by_address("b@remote.example")
        .unwrap()
        .unwrap();
    let inbox = remote.mailbox(b.id, "INBOX").unwrap().unwrap();
    let msgs = remote.messages(inbox.id).unwrap();
    assert_eq!(msgs.len(), 1);
    let raw = String::from_utf8(remote.read_blob(&msgs[0].blob).unwrap()).unwrap();
    assert!(raw.contains("with ESMTPS"), "delivery must use TLS: {raw}");
    assert!(raw.ends_with("\r\n.leading dot\r\nbye\r\n"));

    let log = local.deliveries(&Default::default()).unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(
        (log[0].direction.as_str(), log[0].status.as_str()),
        ("out", "delivered")
    );
    assert_eq!(log[0].server, "mx.remote.example");
    assert_eq!(log[0].recipient, "b@remote.example");
    assert!(log[0].detail.contains("accepted"), "{:?}", log[0]);
}

#[tokio::test]
async fn unknown_recipient_bounces_to_sender() {
    let (_d1, local) = store_with("local.example", "a@local.example");
    let (_d2, remote) = store_with("remote.example", "b@remote.example");
    let addr = remote_server(remote).await;
    let blob = local.put_blob(MSG).unwrap();
    local
        .enqueue("a@local.example", "nobody@remote.example", &blob)
        .unwrap();

    run_once(&queue_ctx(local.clone(), addr)).await.unwrap();
    assert_eq!(local.queue_len().unwrap(), 0);
    let a = local
        .account_by_address("a@local.example")
        .unwrap()
        .unwrap();
    let inbox = local.mailbox(a.id, "INBOX").unwrap().unwrap();
    let msgs = local.messages(inbox.id).unwrap();
    assert_eq!(msgs.len(), 1);
    let raw = String::from_utf8(local.read_blob(&msgs[0].blob).unwrap()).unwrap();
    assert!(raw.contains("Subject: Undelivered mail to nobody@remote.example"));
    assert!(raw.contains("550"));
    let log = local.deliveries(&Default::default()).unwrap();
    assert_eq!((log.len(), log[0].status.as_str()), (1, "rejected"));
    assert!(log[0].detail.contains("550"), "{:?}", log[0]);
}

#[tokio::test]
async fn unreachable_server_is_retried_later() {
    let (_d1, local) = store_with("local.example", "a@local.example");
    // Nothing listens on this port.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    let blob = local.put_blob(MSG).unwrap();
    let id = local
        .enqueue("a@local.example", "b@remote.example", &blob)
        .unwrap();
    let ctx = queue_ctx(local.clone(), addr);
    let item = local.due(10).unwrap().pop().unwrap();
    assert!(matches!(
        rexmail_queue::process(&ctx, item).await,
        Outcome::Temporary(_)
    ));
    assert_eq!(local.queue_len().unwrap(), 1);
    assert!(
        local.due(10).unwrap().is_empty(),
        "retry is scheduled later"
    );
    let log = local.deliveries(&Default::default()).unwrap();
    assert_eq!((log.len(), log[0].status.as_str()), (1, "deferred"));

    // Five days on, the same failure is the last one.
    local.lease(id, 0).unwrap();
    let mut item = local.due(10).unwrap().pop().unwrap();
    item.created_at -= rexmail_queue::MAX_QUEUE_AGE + 1;
    rexmail_queue::process(&ctx, item).await;
    let log = local.deliveries(&Default::default()).unwrap();
    assert_eq!(log[0].status, "rejected");
    assert!(log[0].detail.starts_with("gave up after 5 days"));
    let _ = id;
}

/// A relay host that only takes mail from a logged-in user over TLS.
async fn relay_server(store: Store) -> (SocketAddr, tokio_rustls::TlsConnector) {
    let (tls, cert) = rexmail_tls::self_signed("localhost").unwrap();
    let ctx = Arc::new(SmtpContext {
        auth: Arc::new(Authenticator::new(
            store.clone(),
            5,
            Duration::from_secs(60),
        )),
        store: store.clone(),
        hostname: "localhost".into(),
        tls: Some(tls),
        max_message_size: 1_000_000,
        max_recipients: 10,
        timeout: Duration::from_secs(10),
        max_connections: 10,
        delivery: Arc::new(rexmail_delivery::Delivery::new(store.clone(), "localhost")),
        filter: None,
        greylist: None,
        antivirus: None,
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(rexmail_smtp::serve(l, Mode::Submission, ctx));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (addr, tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

#[tokio::test]
async fn sends_through_a_relay_host() {
    let (_d1, local) = store_with("local.example", "a@local.example");
    // The relay knows the sender's account and the recipient.
    let (_d2, relay) = store_with("local.example", "a@local.example");
    relay.add_domain("remote.example").unwrap();
    relay
        .create_account(
            "b@remote.example",
            &hash_password("another long password").unwrap(),
        )
        .unwrap();
    let (addr, tls) = relay_server(relay.clone()).await;

    // Nothing answers at the recipient's MX, so delivery only works
    // through the relay.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let mut ctx = QueueContext {
        relay_tls: Some(tls),
        dane: None,
        tls_reports: false,
        tls_report_rua: None,
        ..Arc::try_unwrap(queue_ctx(local.clone(), dead_addr))
            .ok()
            .unwrap()
    };

    // A wrong login keeps the mail queued.
    let id = local
        .add_relay_host(
            "localhost",
            addr.port(),
            "a@local.example",
            "wrong password",
        )
        .unwrap()
        .id;
    local.set_domain_relay("local.example", Some(id)).unwrap();
    let blob = local.put_blob(MSG).unwrap();
    local
        .enqueue("a@local.example", "b@remote.example", &blob)
        .unwrap();
    let item = local.due(10).unwrap().remove(0);
    match rexmail_queue::process(&ctx, item.clone()).await {
        Outcome::Temporary(m) => assert!(m.contains("refused the login"), "{m}"),
        o => panic!("{o:?}"),
    }

    local.delete_relay_host(id).unwrap();
    let id = local
        .add_relay_host(
            "localhost",
            addr.port(),
            "a@local.example",
            "correct horse battery",
        )
        .unwrap()
        .id;
    local.set_domain_relay("local.example", Some(id)).unwrap();
    ctx.timeout = Duration::from_secs(5);
    match rexmail_queue::process(&ctx, item).await {
        Outcome::Delivered(_) => {}
        o => panic!("{o:?}"),
    }
    let b = relay
        .account_by_address("b@remote.example")
        .unwrap()
        .unwrap();
    let inbox = relay.mailbox(b.id, "INBOX").unwrap().unwrap();
    assert_eq!(relay.messages(inbox.id).unwrap().len(), 1);
}

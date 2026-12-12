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
    let _ = id;
}

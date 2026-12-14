//! Webhook events for sent mail, from the outbound queue.

use rexmail_auth::{Authenticator, hash_password};
use rexmail_queue::{Outcome, QueueContext, Resolver, Target, run_once};
use rexmail_smtp::{Mode, SmtpContext};
use rexmail_store::{
    EVENT_BOUNCED, EVENT_DEFERRED, EVENT_DELIVERED, EVENT_RECEIVED, Store, WebhookSettings, now,
};
use serde_json::Value;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Notify};

struct Local {
    _dir: tempfile::TempDir,
    store: Store,
    ana: i64,
    hook: i64,
}

/// A local store where ana@local.example has a webhook for `events`.
fn local(events: &[&str]) -> Local {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("local.example").unwrap();
    let ana = store.create_account("ana@local.example", "x").unwrap().id;
    store
        .add_alias("sales@local.example", "ana@local.example")
        .unwrap();
    let mut s = WebhookSettings {
        url: "https://hooks.example.net/in".into(),
        events: events.iter().map(|e| e.to_string()).collect(),
        ..WebhookSettings::default()
    };
    s.validate(false).unwrap();
    let hook = store.add_webhook(ana, &s, "whsec_x").unwrap().id;
    Local {
        _dir: dir,
        store,
        ana,
        hook,
    }
}

async fn remote_server() -> (tempfile::TempDir, SocketAddr) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("remote.example").unwrap();
    store
        .create_account(
            "bob@remote.example",
            &hash_password("correct horse battery").unwrap(),
        )
        .unwrap();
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
        delivery: Arc::new(rexmail_delivery::Delivery::new(store, "mx.remote.example")),
        filter: None,
        greylist: None,
        antivirus: None,
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(rexmail_smtp::serve(l, Mode::Inbound, ctx));
    (dir, addr)
}

fn queue_ctx(store: Store, addr: SocketAddr, wake: Arc<Notify>) -> Arc<QueueContext> {
    Arc::new(QueueContext {
        store,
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
        webhook_wake: Some(wake),
    })
}

const MSG: &[u8] = b"From: ana@local.example\r\nTo: bob@remote.example\r\n\
Subject: Quarterly numbers\r\nMessage-ID: <q4@local.example>\r\n\r\nSee attached.\r\n";

/// The posts waiting, as JSON.
fn posts(st: &Store) -> Vec<(String, Value)> {
    st.due_webhook_jobs(100)
        .unwrap()
        .into_iter()
        .map(|j| (j.event, serde_json::from_str(&j.payload).unwrap()))
        .collect()
}

#[tokio::test]
async fn delivered_mail_is_posted() {
    let l = local(&[EVENT_DELIVERED, EVENT_BOUNCED]);
    let (_r, addr) = remote_server().await;
    let wake = Arc::new(Notify::new());
    // Sent from an alias: the account that owns it hears about it.
    let blob = l.store.put_blob(MSG).unwrap();
    l.store
        .enqueue("sales@local.example", "bob@remote.example", &blob)
        .unwrap();
    assert_eq!(
        run_once(&queue_ctx(l.store.clone(), addr, wake.clone()))
            .await
            .unwrap(),
        1
    );
    let got = posts(&l.store);
    assert_eq!(got.len(), 1, "{got:?}");
    let (event, v) = &got[0];
    assert_eq!(event, EVENT_DELIVERED);
    assert_eq!(v["event"], EVENT_DELIVERED);
    assert_eq!(v["account"], "ana@local.example");
    assert_eq!(v["envelope"]["from"], "sales@local.example");
    assert_eq!(v["envelope"]["to"], "bob@remote.example");
    assert_eq!(v["message"]["message_id"], "q4@local.example");
    assert_eq!(v["message"]["subject"], "Quarterly numbers");
    assert_eq!(v["delivery"]["status"], "delivered");
    assert_eq!(v["delivery"]["remote_host"], "mx.remote.example");
    assert_eq!(v["delivery"]["attempts"], 1);
    assert!(
        v["delivery"]["reply"]
            .as_str()
            .unwrap()
            .contains("message accepted"),
        "{v}"
    );
    // The runner was told.
    tokio::time::timeout(Duration::from_secs(1), wake.notified())
        .await
        .expect("the webhook runner is woken");
    assert_eq!(l.store.webhook(l.ana, l.hook).unwrap().unwrap().pending, 1);
}

#[tokio::test]
async fn refused_mail_is_a_bounce() {
    let l = local(&[EVENT_BOUNCED]);
    let (_r, addr) = remote_server().await;
    let blob = l.store.put_blob(MSG).unwrap();
    l.store
        .enqueue("ana@local.example", "nobody@remote.example", &blob)
        .unwrap();
    run_once(&queue_ctx(l.store.clone(), addr, Arc::new(Notify::new())))
        .await
        .unwrap();
    let got = posts(&l.store);
    assert_eq!(got.len(), 1, "{got:?}");
    let v = &got[0].1;
    assert_eq!(v["event"], EVENT_BOUNCED);
    assert_eq!(v["envelope"]["to"], "nobody@remote.example");
    assert_eq!(v["delivery"]["permanent"], true);
    assert_eq!(v["delivery"]["gave_up"], false);
    assert!(v["delivery"]["reply"].as_str().unwrap().contains("550"));
    // The bounce message to ana is not mail she sent: no event for it.
    assert_eq!(l.store.queue_len().unwrap(), 0);
}

#[tokio::test]
async fn deferred_then_given_up() {
    let l = local(&[EVENT_DEFERRED, EVENT_BOUNCED]);
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = dead.local_addr().unwrap();
    drop(dead);
    let blob = l.store.put_blob(MSG).unwrap();
    let id = l
        .store
        .enqueue("ana@local.example", "bob@remote.example", &blob)
        .unwrap();
    let ctx = queue_ctx(l.store.clone(), addr, Arc::new(Notify::new()));
    let item = l.store.due(10).unwrap().pop().unwrap();
    assert!(matches!(
        rexmail_queue::process(&ctx, item).await,
        Outcome::Temporary(_)
    ));
    let got = posts(&l.store);
    assert_eq!(got.len(), 1, "{got:?}");
    let v = &got[0].1;
    assert_eq!(v["event"], EVENT_DEFERRED);
    assert_eq!(v["delivery"]["status"], "deferred");
    let next = v["delivery"]["next_attempt_at"].as_i64().unwrap();
    assert!(next > now(), "{v}");
    let job = l.store.due_webhook_jobs(10).unwrap().remove(0);
    l.store
        .webhook_job_done(job.id, job.webhook_id, "HTTP 200")
        .unwrap();

    // Five days on, the same failure is a bounce.
    l.store.lease(id, 0).unwrap();
    let mut item = l.store.due(10).unwrap().pop().unwrap();
    item.created_at -= rexmail_queue::MAX_QUEUE_AGE + 1;
    rexmail_queue::process(&ctx, item).await;
    let got = posts(&l.store);
    assert_eq!(got.len(), 1, "{got:?}");
    let v = &got[0].1;
    assert_eq!(v["event"], EVENT_BOUNCED);
    assert_eq!(v["delivery"]["gave_up"], true);
    assert_eq!(v["delivery"]["attempts"], 2);
    assert!(v["delivery"].get("next_attempt_at").is_none());
}

#[tokio::test]
async fn only_chosen_events_and_own_mail_are_posted() {
    // This webhook only wants new mail.
    let l = local(&[EVENT_RECEIVED]);
    let (_r, addr) = remote_server().await;
    let ctx = queue_ctx(l.store.clone(), addr, Arc::new(Notify::new()));
    let blob = l.store.put_blob(MSG).unwrap();
    l.store
        .enqueue("ana@local.example", "bob@remote.example", &blob)
        .unwrap();
    // Mail from somebody who has no account here, as forwarding sends.
    let blob = l.store.put_blob(MSG).unwrap();
    l.store
        .enqueue("someone@elsewhere.example", "bob@remote.example", &blob)
        .unwrap();
    assert_eq!(run_once(&ctx).await.unwrap(), 2);
    assert!(posts(&l.store).is_empty());

    // A webhook switched off gets nothing either.
    let mut s = WebhookSettings {
        url: "https://hooks.example.net/in".into(),
        active: false,
        events: vec![EVENT_DELIVERED.into()],
        ..WebhookSettings::default()
    };
    s.validate(false).unwrap();
    l.store.update_webhook(l.ana, l.hook, &s).unwrap();
    let blob = l.store.put_blob(MSG).unwrap();
    l.store
        .enqueue("ana@local.example", "bob@remote.example", &blob)
        .unwrap();
    run_once(&ctx).await.unwrap();
    assert!(posts(&l.store).is_empty());
}

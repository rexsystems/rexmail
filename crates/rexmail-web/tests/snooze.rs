//! Snoozing mail in the webmail.

use rexmail_store::{SNOOZED_FOLDER, Store, now};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

struct Panel {
    url: String,
    store: Store,
    ana: i64,
    bob: i64,
    _dir: tempfile::TempDir,
}

async fn start() -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("x.org").unwrap();
    let ana = store
        .create_account(
            "ana@x.org",
            &rexmail_auth::hash_password("ana password 123").unwrap(),
        )
        .unwrap()
        .id;
    let bob = store
        .create_account(
            "bob@x.org",
            &rexmail_auth::hash_password("bob password 12").unwrap(),
        )
        .unwrap()
        .id;
    let auth = Arc::new(rexmail_auth::Authenticator::new(
        store.clone(),
        20,
        Duration::from_secs(60),
    ));
    let live = rexmail_tls::LiveCert::new(rexmail_tls::self_signed_key("mail.x.org").unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let mut ctx = rexmail_web::WebContext::new(store.clone(), auth, "mail.x.org", &url);
    ctx.live_cert = Some(live.clone());
    let app = rexmail_web::router(Arc::new(ctx));
    let tls = rexmail_web::https_config(rexmail_acme::HttpsCerts {
        live,
        challenges: None,
    })
    .unwrap();
    tokio::spawn(rexmail_web::serve_https(listener, tls, app));
    Panel {
        url,
        store,
        ana,
        bob,
        _dir: dir,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .no_proxy()
        .build()
        .unwrap()
}

async fn call(
    c: &reqwest::Client,
    p: &Panel,
    method: &str,
    path: &str,
    body: Value,
) -> (u16, Value) {
    let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
    let mut req = c.request(m.clone(), format!("{}{path}", p.url));
    if m != reqwest::Method::GET {
        req = req.header("x-rexmail", "1").json(&body);
    }
    let res = req.send().await.unwrap();
    let status = res.status().as_u16();
    let v = res.json::<Value>().await.unwrap_or(Value::Null);
    (status, v)
}

async fn signed_in(p: &Panel, address: &str, password: &str) -> reqwest::Client {
    let c = client();
    let (s, v) = call(
        &c,
        p,
        "POST",
        "/api/auth/login",
        json!({ "address": address, "password": password }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    c
}

fn mail(p: &Panel, account: i64, subject: &str, seen: bool) -> u32 {
    let raw = format!("From: Eve <eve@y.org>\r\nSubject: {subject}\r\n\r\nHello\r\n");
    let blob = p.store.put_blob(raw.as_bytes()).unwrap();
    let inbox = p.store.mailbox(account, "INBOX").unwrap().unwrap();
    let flags = if seen {
        vec!["\\Seen".to_owned()]
    } else {
        vec![]
    };
    p.store
        .append(inbox.id, &blob, raw.len() as u32, 1000, &flags)
        .unwrap()
}

#[tokio::test]
async fn mail_is_snoozed_shown_and_brought_back() {
    let p = start().await;
    let ana = signed_in(&p, "ana@x.org", "ana password 123").await;
    let one = mail(&p, p.ana, "Pay the rent", true);
    let two = mail(&p, p.ana, "Lunch", true);
    let inbox = p.store.mailbox(p.ana, "INBOX").unwrap().unwrap().id;

    // Times must be ahead and within a year.
    for until in [now() - 10, now() + 400 * 86400] {
        let (s, v) = call(
            &ana,
            &p,
            "POST",
            "/api/mail/snooze",
            json!({ "mailbox_id": inbox, "uids": [one], "until": until }),
        )
        .await;
        assert_eq!(s, 400, "{v}");
    }
    assert!(p.store.mailbox(p.ana, SNOOZED_FOLDER).unwrap().is_none());

    let until = now() + 3600;
    let (s, v) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/snooze",
        json!({ "mailbox_id": inbox, "uids": [one, two], "until": until }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["snoozed"], 2);
    let folder = v["folder_id"].as_i64().unwrap();

    // The folder shows up right after INBOX, and its list says until when.
    let (_, boxes) = call(&ana, &p, "GET", "/api/mail/mailboxes", Value::Null).await;
    assert_eq!(boxes["mailboxes"][1]["role"], "snoozed");
    assert_eq!(boxes["mailboxes"][1]["id"], folder);
    assert_eq!(boxes["mailboxes"][1]["total"], 2);
    let (s, list) = call(
        &ana,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{folder}/messages"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200);
    let items = list["messages"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|m| m["snoozed_until"] == until));
    let (_, inbox_list) = call(
        &ana,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{inbox}/messages"),
        Value::Null,
    )
    .await;
    assert_eq!(inbox_list["total"], 0);

    // The folder can't be renamed or deleted from the webmail.
    let (s, _) = call(
        &ana,
        &p,
        "DELETE",
        &format!("/api/mail/mailboxes/{folder}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 400);

    // One comes back by hand, as it was; the other when its time comes,
    // unread and on top.
    let lunch = items.iter().find(|m| m["subject"] == "Lunch").unwrap()["uid"]
        .as_u64()
        .unwrap();
    let (s, v) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/unsnooze",
        json!({ "mailbox_id": folder, "uids": [lunch] }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["returned"], 1);
    p.store.wake_snoozed(until, 10).unwrap();
    let (_, inbox_list) = call(
        &ana,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{inbox}/messages"),
        Value::Null,
    )
    .await;
    let back = inbox_list["messages"].as_array().unwrap();
    assert_eq!(back.len(), 2);
    assert_eq!(back[0]["subject"], "Pay the rent");
    assert_eq!(back[0]["seen"], false);
    assert_eq!(back[0]["snoozed_until"], Value::Null);
    assert_eq!(back[1]["subject"], "Lunch");
    assert_eq!(back[1]["seen"], true);
}

#[tokio::test]
async fn only_ones_own_mail_is_snoozed() {
    let p = start().await;
    let ana = signed_in(&p, "ana@x.org", "ana password 123").await;
    let bob = signed_in(&p, "bob@x.org", "bob password 12").await;
    let uid = mail(&p, p.ana, "Private", false);
    let inbox = p.store.mailbox(p.ana, "INBOX").unwrap().unwrap().id;
    let until = now() + 3600;
    let body = json!({ "mailbox_id": inbox, "uids": [uid], "until": until });

    // Bob can't see Ana's folder at all.
    let (s, _) = call(&bob, &p, "POST", "/api/mail/snooze", body.clone()).await;
    assert_eq!(s, 404);
    // Not even when she shares it with him, with every right.
    p.store
        .share_mailbox(p.ana, "INBOX", "bob@x.org", "lrswipte")
        .unwrap();
    let (s, _) = call(&bob, &p, "POST", "/api/mail/snooze", body.clone()).await;
    assert_eq!(s, 404);
    assert!(p.store.mailbox(p.bob, SNOOZED_FOLDER).unwrap().is_none());
    assert_eq!(p.store.messages(inbox).unwrap().len(), 1);

    // Bob can't bring Ana's snoozed mail back either.
    let (s, v) = call(&ana, &p, "POST", "/api/mail/snooze", body).await;
    assert_eq!(s, 200, "{v}");
    let folder = v["folder_id"].as_i64().unwrap();
    let snoozed_uid = p.store.messages(folder).unwrap()[0].uid;
    let (s, _) = call(
        &bob,
        &p,
        "POST",
        "/api/mail/unsnooze",
        json!({ "mailbox_id": folder, "uids": [snoozed_uid] }),
    )
    .await;
    assert_eq!(s, 404);
    assert_eq!(p.store.snoozes_in(folder).unwrap().len(), 1);

    // Too many at once is refused.
    let (s, _) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/snooze",
        json!({ "mailbox_id": inbox, "uids": (1..=5001).collect::<Vec<u32>>(), "until": until }),
    )
    .await;
    assert_eq!(s, 400);
}

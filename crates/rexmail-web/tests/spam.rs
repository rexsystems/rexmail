//! Spam settings, allow and block lists and the quarantine over the panel
//! API: everyone sees only their own held mail; admins see all of it.

use rexmail_store::{Role, SpamCheck, Store};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

struct Panel {
    url: String,
    store: Store,
    bob: i64,
    _dir: tempfile::TempDir,
}

async fn start() -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("x.org").unwrap();
    let admin = store
        .create_account(
            "admin@x.org",
            &rexmail_auth::hash_password("admin password 1").unwrap(),
        )
        .unwrap();
    store.set_role(admin.id, Role::Admin).unwrap();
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

async fn login(c: &reqwest::Client, p: &Panel, address: &str, password: &str) -> (u16, Value) {
    call(
        c,
        p,
        "POST",
        "/api/auth/login",
        json!({ "address": address, "password": password }),
    )
    .await
}

fn hold(p: &Panel, subject: &str) -> i64 {
    let raw = format!(
        "From: Win <win@example.net>\r\nSubject: {subject}\r\nContent-Type: text/html\r\n\
         X-Spam-Status: Yes, score=15.0\r\n\ttests=SPF_FAIL(3.0)\r\n\r\n\
         <b>click</b> now\r\n"
    );
    let blob = p.store.put_blob(raw.as_bytes()).unwrap();
    let check = SpamCheck {
        score: 15.04,
        sender: "win@example.net".into(),
        mail_from: "bounce@example.net".into(),
        subject: subject.into(),
    };
    p.store
        .quarantine_add(p.bob, &blob, raw.len() as u32, &check, "spam score")
        .unwrap()
}

#[tokio::test]
async fn people_manage_their_spam_and_quarantine() {
    let p = start().await;
    let bob = client();
    assert_eq!(login(&bob, &p, "bob@x.org", "bob password 12").await.0, 200);

    let (s, v) = call(&bob, &p, "GET", "/api/me/spam", Value::Null).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["settings"]["enabled"], true);
    assert_eq!(v["settings"]["junk_score"], 5.0);

    let (s, _) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/spam",
        json!({ "enabled": true, "junk_score": 8.0, "quarantine_score": 6.0 }),
    )
    .await;
    assert_eq!(s, 400, "quarantine below Junk is refused");
    let (s, v) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/spam",
        json!({ "enabled": true, "junk_score": 4.0, "quarantine_score": 10.0 }),
    )
    .await;
    assert_eq!(s, 200, "{v}");

    let (s, e) = call(
        &bob,
        &p,
        "POST",
        "/api/me/spam/lists",
        json!({ "kind": "allow", "pattern": "Friends.Example.org" }),
    )
    .await;
    assert_eq!(s, 200, "{e}");
    assert_eq!(e["pattern"], "friends.example.org");
    let (s, _) = call(
        &bob,
        &p,
        "POST",
        "/api/me/spam/lists",
        json!({ "kind": "maybe", "pattern": "x.example" }),
    )
    .await;
    assert_eq!(s, 400);
    let (_, v) = call(&bob, &p, "GET", "/api/me/spam", Value::Null).await;
    assert_eq!(v["settings"]["junk_score"], 4.0);
    assert_eq!(v["lists"].as_array().unwrap().len(), 1);
    assert_eq!(v["notify"], "off");

    // Summaries of held mail are off until asked for.
    let (s, _) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/spam/notify",
        json!({ "every": "hourly" }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, v) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/spam/notify",
        json!({ "every": "weekly" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = call(&bob, &p, "GET", "/api/me/spam", Value::Null).await;
    assert_eq!(v["notify"], "weekly");

    let held = hold(&p, "You won");
    let (_, v) = call(&bob, &p, "GET", "/api/me/quarantine", Value::Null).await;
    let items = v["messages"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["score"], 15.0);
    let (s, v) = call(
        &bob,
        &p,
        "GET",
        &format!("/api/quarantine/{held}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert!(v["text"].as_str().unwrap().contains("click"));
    assert!(!v["text"].as_str().unwrap().contains("<b>"));
    assert_eq!(v["spam_status"], "Yes, score=15.0 tests=SPF_FAIL(3.0)");

    // Someone else's held mail is not there for a plain user.
    let other = client();
    p.store
        .create_account(
            "eve@x.org",
            &rexmail_auth::hash_password("eve password 12").unwrap(),
        )
        .unwrap();
    assert_eq!(
        login(&other, &p, "eve@x.org", "eve password 12").await.0,
        200
    );
    let path = format!("/api/quarantine/{held}");
    assert_eq!(call(&other, &p, "GET", &path, Value::Null).await.0, 404);
    assert_eq!(call(&other, &p, "DELETE", &path, Value::Null).await.0, 404);
    assert_eq!(
        call(&other, &p, "GET", "/api/quarantine", Value::Null)
            .await
            .0,
        403
    );
    assert_eq!(
        call(&other, &p, "POST", &format!("{path}/release"), Value::Null)
            .await
            .0,
        404
    );

    let (s, _) = call(&bob, &p, "POST", &format!("{path}/release"), Value::Null).await;
    assert_eq!(s, 200);
    let (_, v) = call(&bob, &p, "GET", "/api/me/quarantine", Value::Null).await;
    assert!(v["messages"].as_array().unwrap().is_empty());
    let inbox = p.store.mailbox(p.bob, "INBOX").unwrap().unwrap();
    assert_eq!(p.store.messages(inbox.id).unwrap().len(), 1);

    let id = e["id"].as_i64().unwrap();
    let (s, _) = call(
        &other,
        &p,
        "DELETE",
        &format!("/api/me/spam/lists/{id}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 404, "only the owner removes an entry");
    let (s, _) = call(
        &bob,
        &p,
        "DELETE",
        &format!("/api/me/spam/lists/{id}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200);
}

#[tokio::test]
async fn admins_see_all_held_mail_and_keep_server_lists() {
    let p = start().await;
    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let held = hold(&p, "Cheap pills");
    let (s, v) = call(&admin, &p, "GET", "/api/quarantine", Value::Null).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["messages"][0]["address"], "bob@x.org");
    let (s, _) = call(
        &admin,
        &p,
        "DELETE",
        &format!("/api/quarantine/{held}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200);
    let (_, v) = call(&admin, &p, "GET", "/api/quarantine", Value::Null).await;
    assert!(v["messages"].as_array().unwrap().is_empty());

    let (s, e) = call(
        &admin,
        &p,
        "POST",
        "/api/spam/lists",
        json!({ "kind": "block", "pattern": "spam.example" }),
    )
    .await;
    assert_eq!(s, 200, "{e}");
    let (_, v) = call(&admin, &p, "GET", "/api/spam/lists", Value::Null).await;
    assert_eq!(v["lists"][0]["kind"], "block");
    assert_eq!(v["bayes"]["needed"], 50);

    let bob = client();
    assert_eq!(login(&bob, &p, "bob@x.org", "bob password 12").await.0, 200);
    assert_eq!(
        call(&bob, &p, "GET", "/api/spam/lists", Value::Null)
            .await
            .0,
        403
    );
    let id = e["id"].as_i64().unwrap();
    assert_eq!(
        call(
            &bob,
            &p,
            "DELETE",
            &format!("/api/me/spam/lists/{id}"),
            Value::Null
        )
        .await
        .0,
        404,
        "a server entry is not a personal one"
    );
    let (s, _) = call(
        &admin,
        &p,
        "DELETE",
        &format!("/api/spam/lists/{id}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200);
}

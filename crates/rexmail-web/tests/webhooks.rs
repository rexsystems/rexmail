//! Webhooks over the panel API.

use rexmail_store::{Role, Store};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

struct Panel {
    url: String,
    store: Store,
    bob: i64,
    admin: i64,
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
    let admin = admin.id;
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
        admin,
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

/// An HTTP server that answers 204 to one request at a time and sends
/// each request it gets down the channel.
async fn receiver() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/in", l.local_addr().unwrap());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).into_owned();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text[..end]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            tx.send(String::from_utf8_lossy(&buf).into_owned()).ok();
            s.write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n")
                .await
                .ok();
        }
    });
    (url, rx)
}

#[tokio::test]
async fn people_manage_their_webhooks() {
    let p = start().await;
    let bob = client();
    assert_eq!(login(&bob, &p, "bob@x.org", "bob password 12").await.0, 200);

    let (s, v) = call(&bob, &p, "GET", "/api/me/webhooks", json!(null)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["webhooks"], json!([]));
    assert_eq!(v["may_use_http"], false);

    // Plain HTTP and the local network are for admins only.
    for url in [
        "http://hooks.example.net/in",
        "https://127.0.0.1/in",
        "https://localhost/in",
        "https://10.0.0.1/in",
        "ftp://example.net/",
    ] {
        let (s, v) = call(&bob, &p, "POST", "/api/me/webhooks", json!({ "url": url })).await;
        assert_eq!(s, 400, "{url}: {v}");
    }
    assert!(p.store.webhooks(p.bob).unwrap().is_empty());

    // A public address is taken; its secret is shown once.
    let (s, v) = call(
        &bob,
        &p,
        "POST",
        "/api/me/webhooks",
        json!({ "url": "https://1.1.1.1/hook", "description": "my bot" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let secret = v["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("whsec_") && secret.len() > 40);
    let id = v["webhook"]["id"].as_i64().unwrap();
    assert_eq!(v["webhook"]["include_body"], true);
    assert_eq!(v["webhook"]["include_junk"], false);
    let (_, v) = call(&bob, &p, "GET", "/api/me/webhooks", json!(null)).await;
    let listed = v["webhooks"][0].to_string();
    assert!(
        !listed.contains(&secret),
        "the list doesn't show the secret"
    );
    assert_eq!(v["webhooks"][0]["secret_hint"], secret[..10]);

    // Changes keep what isn't given.
    let path = format!("/api/me/webhooks/{id}");
    let (s, v) = call(
        &bob,
        &p,
        "PATCH",
        &path,
        json!({ "active": false, "include_junk": true }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["webhook"]["active"], false);
    assert_eq!(v["webhook"]["include_junk"], true);
    assert_eq!(v["webhook"]["description"], "my bot");
    let (s, _) = call(
        &bob,
        &p,
        "PATCH",
        &path,
        json!({ "url": "https://192.168.1.2/" }),
    )
    .await;
    assert_eq!(s, 400);

    // A new secret replaces the old one.
    let (s, v) = call(&bob, &p, "POST", &format!("{path}/secret"), json!({})).await;
    assert_eq!(s, 200, "{v}");
    let fresh = v["secret"].as_str().unwrap();
    assert_ne!(fresh, secret);
    assert_eq!(
        p.store.webhook_secret(p.bob, id).unwrap().as_deref(),
        Some(fresh)
    );

    // Nobody else sees or changes it.
    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let (_, v) = call(&admin, &p, "GET", "/api/me/webhooks", json!(null)).await;
    assert_eq!(v["webhooks"], json!([]));
    assert_eq!(
        call(&admin, &p, "PATCH", &path, json!({ "active": true }))
            .await
            .0,
        404
    );
    assert_eq!(call(&admin, &p, "DELETE", &path, json!(null)).await.0, 404);
    assert_eq!(
        call(&admin, &p, "POST", &format!("{path}/test"), json!({}))
            .await
            .0,
        404
    );

    let (s, _) = call(&bob, &p, "DELETE", &path, json!(null)).await;
    assert_eq!(s, 200);
    assert!(p.store.webhooks(p.bob).unwrap().is_empty());
    let audit = p.store.audit_log(50).unwrap();
    assert!(audit.iter().any(|e| e.action == "webhook added"));
    assert!(audit.iter().any(|e| e.action == "webhook removed"));
}

#[tokio::test]
async fn the_test_button_posts_a_signed_event() {
    let p = start().await;
    let (url, mut rx) = receiver().await;
    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let (s, v) = call(
        &admin,
        &p,
        "POST",
        "/api/me/webhooks",
        json!({ "url": url }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let id = v["webhook"]["id"].as_i64().unwrap();
    let secret = v["secret"].as_str().unwrap().to_owned();

    let (s, v) = call(
        &admin,
        &p,
        "POST",
        &format!("/api/me/webhooks/{id}/test"),
        json!({}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["status"], "HTTP 204");
    let req = rx.recv().await.unwrap();
    let (head, body) = req.split_once("\r\n\r\n").unwrap();
    let head = head.to_ascii_lowercase();
    assert!(head.contains("x-rexmail-event: webhook.test"));
    let sig = head
        .lines()
        .find_map(|l| l.strip_prefix("x-rexmail-signature: "))
        .unwrap();
    let t: i64 = sig[2..sig.find(',').unwrap()].parse().unwrap();
    assert_eq!(
        sig,
        rexmail_delivery::webhooks::signature(&secret, t, body.as_bytes())
    );
    let v: Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["account"], "admin@x.org");
    let w = p.store.webhook(p.admin, id).unwrap().unwrap();
    assert_eq!(
        (w.last_ok, w.last_status.as_str()),
        (Some(true), "HTTP 204")
    );
}

#[tokio::test]
async fn webhooks_choose_their_events() {
    let p = start().await;
    let bob = client();
    assert_eq!(login(&bob, &p, "bob@x.org", "bob password 12").await.0, 200);
    let (_, v) = call(&bob, &p, "GET", "/api/me/webhooks", json!(null)).await;
    assert_eq!(
        v["events"],
        json!([
            "message.received",
            "message.delivered",
            "message.deferred",
            "message.bounced"
        ])
    );

    // Without a choice, a webhook gets new mail as before.
    let (s, v) = call(
        &bob,
        &p,
        "POST",
        "/api/me/webhooks",
        json!({ "url": "https://1.1.1.1/a" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["webhook"]["events"], json!(["message.received"]));

    // Unknown events and an empty choice are refused.
    for events in [json!(["message.read"]), json!([]), json!("message.bounced")] {
        let (s, v) = call(
            &bob,
            &p,
            "POST",
            "/api/me/webhooks",
            json!({ "url": "https://1.1.1.1/b", "events": events }),
        )
        .await;
        assert!(s == 400 || s == 422, "{events}: {s} {v}");
    }

    let (s, v) = call(
        &bob,
        &p,
        "POST",
        "/api/me/webhooks",
        json!({
            "url": "https://1.1.1.1/b",
            "events": ["message.bounced", "message.delivered", "message.bounced"]
        }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        v["webhook"]["events"],
        json!(["message.delivered", "message.bounced"])
    );
    let id = v["webhook"]["id"].as_i64().unwrap();
    let path = format!("/api/me/webhooks/{id}");

    // A change of events keeps the rest; other changes keep the events.
    let (s, v) = call(
        &bob,
        &p,
        "PATCH",
        &path,
        json!({ "events": ["message.deferred"] }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["webhook"]["events"], json!(["message.deferred"]));
    assert_eq!(v["webhook"]["url"], "https://1.1.1.1/b");
    let (_, v) = call(&bob, &p, "PATCH", &path, json!({ "description": "x" })).await;
    assert_eq!(v["webhook"]["events"], json!(["message.deferred"]));
    let (s, _) = call(&bob, &p, "PATCH", &path, json!({ "events": ["nope"] })).await;
    assert_eq!(s, 400);
    let targets = p
        .store
        .webhook_targets_for(p.bob, "message.deferred")
        .unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].id, id);
    assert!(
        p.store
            .webhook_targets_for(p.bob, "message.bounced")
            .unwrap()
            .is_empty()
    );
}

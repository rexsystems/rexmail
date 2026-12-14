//! Web Push over the panel API.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rexmail_store::{MAX_PUSH_SUBSCRIPTIONS, Store};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

struct Panel {
    url: String,
    store: Store,
    bob: i64,
    _dir: tempfile::TempDir,
}

/// A panel whose push services may be on this machine, as tests need,
/// or one under the real rules.
async fn start(private_ok: bool) -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("x.org").unwrap();
    store
        .create_account(
            "ana@x.org",
            &rexmail_auth::hash_password("ana password 123").unwrap(),
        )
        .unwrap();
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
    ctx.delivery = Arc::new(rexmail_delivery::Delivery {
        push_private_ok: private_ok,
        ..rexmail_delivery::Delivery::new(store.clone(), "mail.x.org")
    });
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

const FIREFOX_ANDROID: &str =
    "Mozilla/5.0 (Android 14; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0";

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .no_proxy()
        .user_agent(FIREFOX_ANDROID)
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

/// Keys as a browser would make them: a P-256 point and 16 random bytes.
fn browser_keys() -> Value {
    let mut b = [0u8; 32];
    b[31] = 7;
    let secret = p256::SecretKey::from_slice(&b).unwrap();
    use p256::elliptic_curve::sec1::ToSec1Point;
    json!({
        "p256dh": B64.encode(secret.public_key().to_sec1_point(false).as_bytes()),
        "auth": B64.encode([3u8; 16]),
    })
}

/// A push service on this machine answering 201, sending each request's
/// head down the channel.
async fn push_service() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/wpush/v2/abc", l.local_addr().unwrap());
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
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    let len = head
                        .lines()
                        .find_map(|l| {
                            l.strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= end + 4 + len {
                        tx.send(head).ok();
                        break;
                    }
                }
            }
            s.write_all(b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await
                .ok();
        }
    });
    (url, rx)
}

#[tokio::test]
async fn people_turn_notifications_on_test_and_off() {
    let p = start(true).await;
    let anon = client();
    assert_eq!(
        call(&anon, &p, "GET", "/api/me/push", Value::Null).await.0,
        401
    );
    assert_eq!(
        call(&anon, &p, "GET", "/api/me/push/key", Value::Null)
            .await
            .0,
        401
    );
    let bob = signed_in(&p, "bob@x.org", "bob password 12").await;

    let (s, v) = call(&bob, &p, "GET", "/api/me/push/key", Value::Null).await;
    assert_eq!(s, 200, "{v}");
    let key = B64.decode(v["public_key"].as_str().unwrap()).unwrap();
    assert_eq!((key.len(), key[0]), (65, 4), "an uncompressed P-256 point");
    let (_, v) = call(&bob, &p, "GET", "/api/me/push", Value::Null).await;
    assert_eq!(v["devices"], json!([]));
    assert_eq!(v["hide_content"], false);
    assert_eq!(v["max"], MAX_PUSH_SUBSCRIPTIONS);
    assert_eq!(B64.decode(v["public_key"].as_str().unwrap()).unwrap(), key);

    // Keys that aren't a browser's are refused.
    for keys in [
        json!({ "p256dh": "nope", "auth": B64.encode([3u8; 16]) }),
        json!({ "p256dh": browser_keys()["p256dh"], "auth": B64.encode([3u8; 4]) }),
    ] {
        let (s, v) = call(
            &bob,
            &p,
            "POST",
            "/api/me/push",
            json!({ "endpoint": "http://127.0.0.1:9/x", "keys": keys }),
        )
        .await;
        assert_eq!(s, 400, "{v}");
    }

    let (url, mut rx) = push_service().await;
    let (s, v) = call(
        &bob,
        &p,
        "POST",
        "/api/me/push",
        json!({ "endpoint": url, "expirationTime": null, "keys": browser_keys() }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["device"]["device"], "Firefox on Android");
    let id = v["device"]["id"].as_i64().unwrap();

    let (s, v) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/push/settings",
        json!({ "hide_content": true }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert!(p.store.push_hide_content(p.bob).unwrap());

    let (s, v) = call(&bob, &p, "POST", "/api/me/push/test", json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["results"][0]["ok"], true, "{v}");
    let head = rx.recv().await.unwrap();
    assert!(head.starts_with("post /wpush/v2/abc"), "{head}");
    assert!(head.contains("content-encoding: aes128gcm"));
    assert!(head.contains("authorization: vapid t="));

    // Ana sees none of it and can't touch it.
    let ana = signed_in(&p, "ana@x.org", "ana password 123").await;
    let (_, v) = call(&ana, &p, "GET", "/api/me/push", Value::Null).await;
    assert_eq!(v["devices"], json!([]));
    let path = format!("/api/me/push/{id}");
    assert_eq!(call(&ana, &p, "DELETE", &path, Value::Null).await.0, 404);
    let (_, v) = call(
        &ana,
        &p,
        "DELETE",
        "/api/me/push",
        json!({ "endpoint": url }),
    )
    .await;
    assert_eq!(v["removed"], false);
    assert_eq!(p.store.push_subscriptions(p.bob).unwrap().len(), 1);
    let (s, _) = call(&ana, &p, "POST", "/api/me/push/test", json!({})).await;
    assert_eq!(s, 400, "nothing to test");

    // Bob turns this browser off.
    let (_, v) = call(
        &bob,
        &p,
        "DELETE",
        "/api/me/push",
        json!({ "endpoint": url }),
    )
    .await;
    assert_eq!(v["removed"], true);
    assert!(p.store.push_subscriptions(p.bob).unwrap().is_empty());
    let audit = p.store.audit_log(50).unwrap();
    assert!(audit.iter().any(|e| e.action == "notifications on"));
}

#[tokio::test]
async fn devices_are_limited_and_removed_one_by_one() {
    let p = start(true).await;
    let bob = signed_in(&p, "bob@x.org", "bob password 12").await;
    for i in 0..MAX_PUSH_SUBSCRIPTIONS {
        let (s, v) = call(
            &bob,
            &p,
            "POST",
            "/api/me/push",
            json!({ "endpoint": format!("http://127.0.0.1:9/{i}"), "keys": browser_keys() }),
        )
        .await;
        assert_eq!(s, 200, "{v}");
    }
    let (s, v) = call(
        &bob,
        &p,
        "POST",
        "/api/me/push",
        json!({ "endpoint": "http://127.0.0.1:9/more", "keys": browser_keys() }),
    )
    .await;
    assert_eq!(s, 400, "{v}");
    let (s, _) = call(
        &bob,
        &p,
        "POST",
        "/api/me/push",
        json!({ "endpoint": format!("http://127.0.0.1:9/{}", "x".repeat(2000)), "keys": browser_keys() }),
    )
    .await;
    assert_eq!(s, 400);
    let first = p.store.push_subscriptions(p.bob).unwrap()[0].id;
    let (s, _) = call(
        &bob,
        &p,
        "DELETE",
        &format!("/api/me/push/{first}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(
        p.store.push_subscriptions(p.bob).unwrap().len(),
        MAX_PUSH_SUBSCRIPTIONS - 1
    );
}

#[tokio::test]
async fn push_services_must_be_public_and_https() {
    let p = start(false).await;
    let bob = signed_in(&p, "bob@x.org", "bob password 12").await;
    for endpoint in [
        "http://push.example.net/x",
        "https://127.0.0.1/x",
        "https://localhost/x",
        "https://10.1.2.3/x",
        "https://169.254.169.254/latest",
    ] {
        let (s, v) = call(
            &bob,
            &p,
            "POST",
            "/api/me/push",
            json!({ "endpoint": endpoint, "keys": browser_keys() }),
        )
        .await;
        assert_eq!(s, 400, "{endpoint}: {v}");
    }
    assert!(p.store.push_subscriptions(p.bob).unwrap().is_empty());
}

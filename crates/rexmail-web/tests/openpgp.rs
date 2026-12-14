//! OpenPGP keys over the panel API, and the Web Key Directory.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rexmail_store::Store;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

const ANN: &str = include_str!("openpgp/ann.asc");
const ANN_BINARY: &[u8] = include_bytes!("openpgp/ann.pgp");
const MALLORY: &str = include_str!("openpgp/mallory.asc");
const ANN_FPR: &str = "A807D86FF472B18E5BD506EAB95DF16974931AC3";

struct Panel {
    url: String,
    store: Store,
    ann: i64,
    _dir: tempfile::TempDir,
}

async fn start() -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("x.org").unwrap();
    store.add_domain("y.org").unwrap();
    let hash = rexmail_auth::hash_password("a password 123").unwrap();
    let ann = store.create_account("ann@x.org", &hash).unwrap().id;
    store.create_account("bob@x.org", &hash).unwrap();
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
    let ctx = rexmail_web::WebContext::new(store.clone(), auth, "mail.x.org", &url);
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
        ann,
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
    (status, res.json::<Value>().await.unwrap_or(Value::Null))
}

async fn signed_in(p: &Panel, address: &str) -> reqwest::Client {
    let c = client();
    let (s, v) = call(
        &c,
        p,
        "POST",
        "/api/auth/login",
        json!({ "address": address, "password": "a password 123" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    c
}

/// A WKD request: the status, headers and body.
async fn wkd(
    p: &Panel,
    path: &str,
    host: Option<&str>,
) -> (u16, reqwest::header::HeaderMap, Vec<u8>) {
    let mut req = client().get(format!("{}{path}", p.url));
    if let Some(h) = host {
        req = req.header("host", h);
    }
    let res = req.send().await.unwrap();
    let status = res.status().as_u16();
    let headers = res.headers().clone();
    (status, headers, res.bytes().await.unwrap().to_vec())
}

#[tokio::test]
async fn people_publish_and_remove_their_key() {
    let p = start().await;
    let ann = signed_in(&p, "ann@x.org").await;
    let (s, v) = call(&ann, &p, "GET", "/api/me/openpgp", json!(null)).await;
    assert_eq!(s, 200);
    assert_eq!(v["key"], Value::Null);
    assert_eq!(v["max_size"], 65536);

    let (s, v) = call(
        &ann,
        &p,
        "PUT",
        "/api/me/openpgp",
        json!({ "armored": ANN }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let k = &v["key"];
    assert_eq!(k["fingerprint"], ANN_FPR);
    assert_eq!(k["user_ids"], json!(["Ann Example <ann@x.org>"]));
    assert_eq!(k["addresses"], json!(["ann@x.org"]));
    assert_eq!(k["algorithm"], "Ed25519");
    assert_eq!(k["stripped"], true);
    assert_eq!(k["autocrypt"], false);
    assert_eq!(k["expires_at"], Value::Null);
    assert!(
        k["armored"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    );
    let wkd_url = k["wkd"][0]["advanced"].as_str().unwrap();
    assert_eq!(
        wkd_url,
        format!(
            "https://openpgpkey.x.org/.well-known/openpgpkey/x.org/hu/{}?l=ann",
            rexmail_store::wkd_hash("ann")
        )
    );

    let (s, v) = call(
        &ann,
        &p,
        "PATCH",
        "/api/me/openpgp",
        json!({ "autocrypt": true }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert!(p.store.autocrypt_key(p.ann, "ann@x.org").unwrap().is_some());

    // The binary form works too, and replacing the same key keeps the
    // Autocrypt setting.
    let (s, v) = call(
        &ann,
        &p,
        "PUT",
        "/api/me/openpgp",
        json!({ "binary": STANDARD.encode(ANN_BINARY) }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["key"]["autocrypt"], true);

    let audit: Vec<String> = p
        .store
        .audit_log(10)
        .unwrap()
        .into_iter()
        .map(|a| a.action)
        .collect();
    assert!(audit.iter().any(|a| a == "OpenPGP key published"));

    let (s, _) = call(&ann, &p, "DELETE", "/api/me/openpgp", json!(null)).await;
    assert_eq!(s, 200);
    let (_, v) = call(&ann, &p, "GET", "/api/me/openpgp", json!(null)).await;
    assert_eq!(v["key"], Value::Null);
    let path = format!(
        "/.well-known/openpgpkey/x.org/hu/{}",
        rexmail_store::wkd_hash("ann")
    );
    assert_eq!(wkd(&p, &path, None).await.0, 404);
}

#[tokio::test]
async fn keys_that_cant_be_published_are_refused() {
    let p = start().await;
    let ann = signed_in(&p, "ann@x.org").await;
    let put = |body: Value| {
        let ann = ann.clone();
        let p = &p;
        async move { call(&ann, p, "PUT", "/api/me/openpgp", body).await }
    };
    // Someone else's address.
    let (s, v) = put(json!({ "armored": MALLORY })).await;
    assert_eq!(s, 400);
    assert!(
        v["error"].as_str().unwrap().contains("mallory@evil.org"),
        "{v}"
    );
    // Garbage, empty, both or neither form, too big.
    for body in [
        json!({ "armored": "hello" }),
        json!({ "binary": STANDARD.encode(b"hello") }),
        json!({ "binary": "not base64!" }),
        json!({}),
        json!({ "armored": ANN, "binary": "" }),
        json!({ "armored": "x".repeat(70 * 1024) }),
        json!({ "armored": ANN, "other": 1 }),
    ] {
        let (s, v) = put(body).await;
        assert!(s == 400 || s == 422, "{s} {v}");
    }
    assert_eq!(p.store.openpgp_key(p.ann).unwrap(), None);
    // Nothing without a session.
    let (s, _) = call(
        &client(),
        &p,
        "PUT",
        "/api/me/openpgp",
        json!({ "armored": ANN }),
    )
    .await;
    assert_eq!(s, 401);
}

#[tokio::test]
async fn one_person_cant_touch_anothers_key() {
    let p = start().await;
    let ann = signed_in(&p, "ann@x.org").await;
    let bob = signed_in(&p, "bob@x.org").await;
    let (s, _) = call(
        &ann,
        &p,
        "PUT",
        "/api/me/openpgp",
        json!({ "armored": ANN }),
    )
    .await;
    assert_eq!(s, 200);
    // Bob can't publish Ann's key as his: it isn't for his address.
    let (s, _) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/openpgp",
        json!({ "armored": ANN }),
    )
    .await;
    assert_eq!(s, 400);
    let (_, v) = call(&bob, &p, "GET", "/api/me/openpgp", json!(null)).await;
    assert_eq!(v["key"], Value::Null);
    let (s, _) = call(&bob, &p, "DELETE", "/api/me/openpgp", json!(null)).await;
    assert_eq!(s, 404);
    let (s, _) = call(
        &bob,
        &p,
        "PATCH",
        "/api/me/openpgp",
        json!({ "autocrypt": true }),
    )
    .await;
    assert_eq!(s, 404);
    assert!(p.store.openpgp_key(p.ann).unwrap().is_some());
}

#[tokio::test]
async fn the_key_directory_serves_published_keys() {
    let p = start().await;
    let ann = signed_in(&p, "ann@x.org").await;
    let (s, _) = call(
        &ann,
        &p,
        "PUT",
        "/api/me/openpgp",
        json!({ "armored": ANN }),
    )
    .await;
    assert_eq!(s, 200);
    let published = p.store.openpgp_key(p.ann).unwrap().unwrap().key;
    let hash = rexmail_store::wkd_hash("ann");

    // The advanced method names the domain in the path.
    let (s, h, body) = wkd(
        &p,
        &format!("/.well-known/openpgpkey/x.org/hu/{hash}?l=ann"),
        Some("openpgpkey.x.org"),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(h["content-type"], "application/octet-stream");
    assert_eq!(h["access-control-allow-origin"], "*");
    assert_eq!(body, published);
    // The direct method takes it from the host asked for.
    let (s, _, body) = wkd(
        &p,
        &format!("/.well-known/openpgpkey/hu/{hash}?l=ann"),
        Some("X.org"),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(body, published);
    let (s, _, _) = wkd(
        &p,
        &format!("/.well-known/openpgpkey/hu/{hash}"),
        Some("y.org"),
    )
    .await;
    assert_eq!(s, 404);
    // Unknown people, other domains and bad hashes find nothing.
    for path in [
        format!(
            "/.well-known/openpgpkey/x.org/hu/{}",
            rexmail_store::wkd_hash("bob")
        ),
        format!("/.well-known/openpgpkey/y.org/hu/{hash}"),
        "/.well-known/openpgpkey/x.org/hu/..%2f..%2fetc".to_owned(),
        "/.well-known/openpgpkey/x.org/hu/AAAA".to_owned(),
    ] {
        assert_eq!(wkd(&p, &path, None).await.0, 404, "{path}");
    }
    // Policy files say the directory is here, for domains served here.
    let (s, h, _) = wkd(&p, "/.well-known/openpgpkey/x.org/policy", None).await;
    assert_eq!(s, 200);
    assert_eq!(h["access-control-allow-origin"], "*");
    assert_eq!(
        wkd(&p, "/.well-known/openpgpkey/policy", Some("x.org"))
            .await
            .0,
        200
    );
    assert_eq!(
        wkd(&p, "/.well-known/openpgpkey/elsewhere.org/policy", None)
            .await
            .0,
        404
    );
}

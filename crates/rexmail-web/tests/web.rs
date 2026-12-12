//! The panel over real HTTPS: logins, second factors, admin rights and the
//! guard against requests from other sites.

use rexmail_store::{Role, Store};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use totp_rs::{Algorithm, Builder};

struct Panel {
    url: String,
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
    let mut ctx = rexmail_web::WebContext::new(store, auth, "mail.x.org", &url);
    ctx.live_cert = Some(live.clone());
    let app = rexmail_web::router(Arc::new(ctx));
    let tls = rexmail_web::https_config(rexmail_acme::HttpsCerts {
        live,
        challenges: None,
    })
    .unwrap();
    tokio::spawn(rexmail_web::serve_https(listener, tls, app));
    Panel { url, _dir: dir }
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

fn decode_base32(s: &str) -> Vec<u8> {
    let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut buf, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for ch in s.bytes() {
        buf = (buf << 5) | abc.iter().position(|&a| a == ch).unwrap() as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

fn code(secret: &[u8], steps_ahead: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .build_noncompliant()
        .generate(now + steps_ahead * 30)
        .to_string()
}

#[tokio::test]
async fn pages_have_strict_headers() {
    let p = start().await;
    let res = client()
        .get(format!("{}/domains", p.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let csp = res.headers()["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(res.headers()["x-frame-options"], "DENY");
    assert!(res.headers().contains_key("strict-transport-security"));
    let res = client()
        .get(format!("{}/api/me", p.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
    assert_eq!(res.headers()["cache-control"], "no-store");
}

#[tokio::test]
async fn writes_from_other_sites_are_refused() {
    let p = start().await;
    let c = client();
    let res = c
        .post(format!("{}/api/auth/login", p.url))
        .json(&json!({ "address": "admin@x.org", "password": "admin password 1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403, "no X-Rexmail header");
    let res = c
        .post(format!("{}/api/auth/login", p.url))
        .header("x-rexmail", "1")
        .header("origin", "https://evil.example")
        .json(&json!({ "address": "admin@x.org", "password": "admin password 1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403, "foreign origin");
}

#[tokio::test]
async fn admin_manages_accounts_and_users_cannot() {
    let p = start().await;
    let admin = client();
    let (s, v) = login(&admin, &p, "admin@x.org", "wrong").await;
    assert_eq!(s, 401, "{v}");
    let (s, v) = login(&admin, &p, "admin@x.org", "admin password 1").await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["status"], "ok");
    assert_eq!(v["me"]["role"], "admin");

    let (s, v) = call(&admin, &p, "GET", "/api/overview", json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["accounts"], 1);
    assert_eq!(v["certificate"]["self_signed"], true);

    let (s, v) = call(
        &admin,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "ana@x.org", "display_name": "Ana" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let password = v["password"].as_str().unwrap().to_owned();
    let ana_id = v["account"]["id"].as_i64().unwrap();
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "ana@x.org" }),
    )
    .await;
    assert_eq!(s, 409, "same address twice");
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "bob@y.org" }),
    )
    .await;
    assert_eq!(s, 400, "unknown domain");

    let ana = client();
    let (s, v) = login(&ana, &p, "ana@x.org", &password).await;
    assert_eq!(s, 200, "{v}");
    let (s, _) = call(&ana, &p, "GET", "/api/overview", json!({})).await;
    assert_eq!(s, 403);
    let (s, _) = call(&ana, &p, "GET", "/api/accounts", json!({})).await;
    assert_eq!(s, 403);
    let (s, v) = call(&ana, &p, "GET", "/api/me", json!({})).await;
    assert_eq!(s, 200);
    assert_eq!(v["display_name"], "Ana");

    // Aliases.
    let (s, v) = call(
        &admin,
        &p,
        "POST",
        "/api/aliases",
        json!({ "address": "hi@x.org", "target": "ana@x.org" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = call(&admin, &p, "GET", "/api/aliases", json!({})).await;
    assert_eq!(v[0]["address"], "hi@x.org");
    let (s, _) = call(&admin, &p, "DELETE", "/api/aliases/hi@x.org", json!({})).await;
    assert_eq!(s, 200);

    // The admin can't lock themselves out.
    let me = call(&admin, &p, "GET", "/api/me", json!({})).await.1["id"]
        .as_i64()
        .unwrap();
    let (s, _) = call(
        &admin,
        &p,
        "PATCH",
        &format!("/api/accounts/{me}"),
        json!({ "role": "user" }),
    )
    .await;
    assert_eq!(s, 409);
    let (s, _) = call(
        &admin,
        &p,
        "DELETE",
        &format!("/api/accounts/{me}"),
        json!({}),
    )
    .await;
    assert_eq!(s, 409);

    // Turning Ana off ends her session at once.
    let (s, v) = call(
        &admin,
        &p,
        "PATCH",
        &format!("/api/accounts/{ana_id}"),
        json!({ "disabled": true }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["disabled"], true);
    let (s, _) = call(&ana, &p, "GET", "/api/me", json!({})).await;
    assert_eq!(s, 401);
    let (s, _) = login(&ana, &p, "ana@x.org", &password).await;
    assert_eq!(s, 401);

    // Domains and their DNS.
    let (s, v) = call(
        &admin,
        &p,
        "POST",
        "/api/domains",
        json!({ "name": "Shop.Example.com." }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/domains",
        json!({ "name": "https://bad" }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, v) = call(
        &admin,
        &p,
        "GET",
        "/api/domains/shop.example.com/dns",
        json!({}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let kinds: Vec<&str> = v["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds[0], "MX");
    assert!(kinds.len() >= 4, "{kinds:?}");
    let (s, _) = call(
        &admin,
        &p,
        "DELETE",
        "/api/domains/shop.example.com",
        json!({}),
    )
    .await;
    assert_eq!(s, 200);
    let (s, _) = call(&admin, &p, "DELETE", "/api/domains/x.org", json!({})).await;
    assert_eq!(s, 400, "x.org still has accounts");

    let (_, v) = call(&admin, &p, "GET", "/api/audit", json!({})).await;
    let actions: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for a in [
        "login",
        "account added",
        "alias added",
        "account turned off",
        "domain added",
    ] {
        assert!(actions.contains(&a), "{a} missing from {actions:?}");
    }

    let (s, _) = call(&admin, &p, "POST", "/api/auth/logout", json!({})).await;
    assert_eq!(s, 200);
    let (s, _) = call(&admin, &p, "GET", "/api/me", json!({})).await;
    assert_eq!(s, 401);
}

#[tokio::test]
async fn authenticator_app_is_asked_for() {
    let p = start().await;
    let c = client();
    login(&c, &p, "admin@x.org", "admin password 1").await;
    let (s, v) = call(&c, &p, "POST", "/api/me/totp/setup", json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["qr_svg"].as_str().unwrap().contains("<svg"));
    let secret = decode_base32(v["secret"].as_str().unwrap());
    let (s, _) = call(
        &c,
        &p,
        "POST",
        "/api/me/totp/enable",
        json!({ "code": "000000" }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, v) = call(
        &c,
        &p,
        "POST",
        "/api/me/totp/enable",
        json!({ "code": code(&secret, 0) }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    call(&c, &p, "POST", "/api/auth/logout", json!({})).await;

    let (s, v) = login(&c, &p, "admin@x.org", "admin password 1").await;
    assert_eq!(s, 200);
    assert_eq!(v["status"], "second_factor");
    assert_eq!(v["totp"], true);
    let ticket = v["ticket"].as_str().unwrap().to_owned();
    let (s, _) = call(&c, &p, "GET", "/api/me", json!({})).await;
    assert_eq!(s, 401, "no session before the code");
    let (s, _) = call(
        &c,
        &p,
        "POST",
        "/api/auth/totp",
        json!({ "ticket": ticket, "code": "123456" }),
    )
    .await;
    assert_eq!(s, 401);
    // The step used to turn it on can't be used again.
    let (s, _) = call(
        &c,
        &p,
        "POST",
        "/api/auth/totp",
        json!({ "ticket": ticket, "code": code(&secret, 0) }),
    )
    .await;
    assert_eq!(s, 401, "a code works once");
    let (s, v) = call(
        &c,
        &p,
        "POST",
        "/api/auth/totp",
        json!({ "ticket": ticket, "code": code(&secret, 1) }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["me"]["totp"], true);

    // Turning it off needs the password.
    let (s, _) = call(
        &c,
        &p,
        "POST",
        "/api/me/totp/disable",
        json!({ "password": "nope" }),
    )
    .await;
    assert_eq!(s, 401);
    let (s, _) = call(
        &c,
        &p,
        "POST",
        "/api/me/totp/disable",
        json!({ "password": "admin password 1" }),
    )
    .await;
    assert_eq!(s, 200);
}

#[tokio::test]
async fn new_password_signs_out_elsewhere() {
    let p = start().await;
    let (a, b) = (client(), client());
    login(&a, &p, "admin@x.org", "admin password 1").await;
    login(&b, &p, "admin@x.org", "admin password 1").await;
    let (s, _) = call(
        &a,
        &p,
        "POST",
        "/api/me/password",
        json!({ "current": "admin password 1", "new": "short" }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, v) = call(
        &a,
        &p,
        "POST",
        "/api/me/password",
        json!({ "current": "admin password 1", "new": "a much longer password" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        call(&a, &p, "GET", "/api/me", json!({})).await.0,
        200,
        "this browser stays in"
    );
    assert_eq!(
        call(&b, &p, "GET", "/api/me", json!({})).await.0,
        401,
        "the other is out"
    );
}

//! Quotas and sending limits over the panel API.

use rexmail_store::{Role, Store};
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

#[tokio::test]
async fn quotas_and_sending_limits() {
    let p = start().await;
    let bob = client();
    assert_eq!(login(&bob, &p, "bob@x.org", "bob password 12").await.0, 200);
    let (s, v) = call(&bob, &p, "GET", "/api/me/usage", json!(null)).await;
    assert_eq!(
        (s, v["quota_bytes"].clone(), v["send_per_hour"].clone()),
        (200, json!(0), json!(0))
    );
    assert_eq!(
        call(&bob, &p, "GET", "/api/limits", json!(null)).await.0,
        403
    );

    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let (s, v) = call(
        &admin,
        &p,
        "PUT",
        "/api/limits/defaults",
        json!({ "send_per_hour": 100, "send_per_day": 500 }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = call(
        &admin,
        &p,
        "PUT",
        "/api/domains/x.org/limits",
        json!({
            "quota_bytes": 10_000_000,
            "default_quota_bytes": 1_000_000,
            "max_accounts": 3,
            "send_per_hour": 0,
            "send_per_day": 2000,
        }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let bad = json!({
        "quota_bytes": 10,
        "default_quota_bytes": 20,
        "max_accounts": 0,
        "send_per_hour": 0,
        "send_per_day": 0,
    });
    assert_eq!(
        call(&admin, &p, "PUT", "/api/domains/x.org/limits", bad.clone())
            .await
            .0,
        400
    );
    assert_eq!(
        call(&admin, &p, "PUT", "/api/domains/nope.org/limits", bad)
            .await
            .0,
        404
    );

    // New accounts get the domain's default quota, up to its account limit.
    let (s, v) = call(
        &admin,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "carol@x.org", "password": "carol password 1" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["account"]["quota_bytes"], 1_000_000);
    let (s, v) = call(
        &admin,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "dave@x.org", "password": "dave password 12" }),
    )
    .await;
    assert_eq!(s, 400, "{v}");

    let path = format!("/api/accounts/{}/limits", p.bob);
    let (s, v) = call(
        &admin,
        &p,
        "PUT",
        &path,
        json!({ "send_per_hour": 5, "send_per_day": null }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["usage"]["send_per_hour"], 5);
    assert_eq!(v["usage"]["send_per_day"], 500);
    let (_, v) = call(&admin, &p, "GET", "/api/limits", json!(null)).await;
    assert_eq!(v["defaults"]["send_per_day"], 500);
    assert_eq!(v["domains"][0]["accounts"], 3);
    assert_eq!(v["domains"][0]["send_per_day"], 2000);
    let (_, v) = call(&bob, &p, "GET", "/api/me/usage", json!(null)).await;
    assert_eq!(
        (v["send_per_hour"].clone(), v["domain_quota_bytes"].clone()),
        (json!(5), json!(10_000_000))
    );
    let (_, audit) = call(&admin, &p, "GET", "/api/audit", json!(null)).await;
    assert!(audit.to_string().contains("domain limits changed"));
    assert_eq!(
        p.store.account_limits(p.bob).unwrap().send_per_hour,
        Some(5)
    );
}

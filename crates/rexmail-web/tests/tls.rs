//! TLS settings over the panel API.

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
async fn tls_settings_for_people_and_admins() {
    let p = start().await;
    let bob = client();
    assert_eq!(login(&bob, &p, "bob@x.org", "bob password 12").await.0, 200);
    let (s, v) = call(&bob, &p, "GET", "/api/me/tls", json!(null)).await;
    assert_eq!(
        (s, v),
        (200, json!({ "require_in": false, "require_out": false }))
    );
    let (s, _) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/tls",
        json!({ "require_in": true, "require_out": false }),
    )
    .await;
    assert_eq!(s, 200);
    assert!(p.store.account_tls(p.bob).unwrap().require_in);
    // People can't reach the admin's rules or other accounts.
    assert_eq!(call(&bob, &p, "GET", "/api/tls", json!(null)).await.0, 403);
    assert_eq!(
        call(
            &bob,
            &p,
            "PUT",
            "/api/tls/policies/example.org",
            json!({ "policy": "encrypt" })
        )
        .await
        .0,
        403
    );

    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let path = format!("/api/accounts/{}/tls", p.bob);
    let (s, v) = call(&admin, &p, "GET", &path, json!(null)).await;
    assert_eq!((s, v["require_in"].clone()), (200, json!(true)));
    let (s, _) = call(
        &admin,
        &p,
        "PUT",
        &path,
        json!({ "require_in": false, "require_out": true }),
    )
    .await;
    assert_eq!(s, 200);
    assert!(p.store.account_tls(p.bob).unwrap().require_out);
    assert_eq!(
        call(&admin, &p, "GET", "/api/accounts/9999/tls", json!(null))
            .await
            .0,
        404
    );

    let (s, v) = call(
        &admin,
        &p,
        "PUT",
        "/api/tls/policies/Bank.Example.org",
        json!({ "policy": "verify", "note": "statements" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["domain"], "bank.example.org");
    assert_eq!(
        call(
            &admin,
            &p,
            "PUT",
            "/api/tls/policies/x.org",
            json!({ "policy": "strict" })
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            &admin,
            &p,
            "PUT",
            "/api/tls/policies/nodot",
            json!({ "policy": "encrypt" })
        )
        .await
        .0,
        400
    );
    let (_, v) = call(&admin, &p, "GET", "/api/tls", json!(null)).await;
    assert_eq!(v["policies"][0]["policy"], "verify");
    assert_eq!(v["mta_sts"], json!([]));
    let (s, _) = call(
        &admin,
        &p,
        "DELETE",
        "/api/tls/policies/bank.example.org",
        json!(null),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(
        call(
            &admin,
            &p,
            "DELETE",
            "/api/tls/policies/bank.example.org",
            json!(null)
        )
        .await
        .0,
        404
    );
    let log = p.store.audit_log(20).unwrap();
    assert!(log.iter().any(|e| e.action == "TLS rule set"));
}

//! The delivery and sign-in logs over the panel API, and the health and
//! metrics addresses.

use rexmail_store::{DeliveryStatus, Direction, LoggedDelivery, Role, Scope, Store};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

struct Panel {
    url: String,
    store: Store,
    dir: tempfile::TempDir,
}

async fn start() -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("example.com").unwrap();
    for (address, password) in [
        ("admin@example.com", "admin password 1"),
        ("bob@example.com", "bob password 12"),
    ] {
        let hash = rexmail_auth::hash_password(password).unwrap();
        store.create_account(address, &hash).unwrap();
    }
    let admin = store.account_by_address("admin@example.com").unwrap();
    store.set_role(admin.unwrap().id, Role::Admin).unwrap();
    let auth = Arc::new(rexmail_auth::Authenticator::new(
        store.clone(),
        3,
        Duration::from_secs(60),
    ));
    let key = rexmail_tls::self_signed_key("mail.example.com").unwrap();
    let live = rexmail_tls::LiveCert::new(key);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let mut ctx = rexmail_web::WebContext::new(store.clone(), auth, "mail.example.com", &url);
    ctx.logs.delivery_days = 14;
    let app = rexmail_web::router(Arc::new(ctx));
    let tls = rexmail_web::https_config(rexmail_acme::HttpsCerts {
        live,
        challenges: None,
    })
    .unwrap();
    tokio::spawn(rexmail_web::serve_https(listener, tls, app));
    Panel { url, store, dir }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .no_proxy()
        .build()
        .unwrap()
}

async fn get(c: &reqwest::Client, p: &Panel, path: &str) -> (u16, Value) {
    let res = c.get(format!("{}{path}", p.url)).send().await.unwrap();
    let status = res.status().as_u16();
    (status, res.json().await.unwrap_or(Value::Null))
}

async fn login(c: &reqwest::Client, p: &Panel, address: &str, password: &str) -> u16 {
    c.post(format!("{}/api/auth/login", p.url))
        .header("x-rexmail", "1")
        .json(&json!({ "address": address, "password": password }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

fn deliver(p: &Panel, direction: Direction, status: DeliveryStatus, to: &str) {
    p.store.log_delivery(&LoggedDelivery {
        direction,
        status,
        sender: "bob@example.com",
        recipient: to,
        server: "mx.example.net",
        detail: "a reply",
    });
}

fn recipients(v: &Value) -> Vec<&str> {
    let entries = v["entries"].as_array().unwrap();
    entries
        .iter()
        .map(|e| e["recipient"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn admins_search_deliveries() {
    let p = start().await;
    let c = client();
    assert_eq!(
        login(&c, &p, "admin@example.com", "admin password 1").await,
        200
    );
    deliver(
        &p,
        Direction::Out,
        DeliveryStatus::Delivered,
        "one@example.net",
    );
    deliver(
        &p,
        Direction::Out,
        DeliveryStatus::Deferred,
        "two@example.net",
    );
    deliver(
        &p,
        Direction::In,
        DeliveryStatus::Rejected,
        "bob@example.com",
    );

    let (s, v) = get(&c, &p, "/api/logs/deliveries").await;
    assert_eq!(s, 200, "{v}");
    let all = ["bob@example.com", "two@example.net", "one@example.net"];
    assert_eq!(recipients(&v), all);
    assert_eq!(v["entries"][0]["server"], "mx.example.net");
    assert_eq!(v["keep_days"], 14);
    assert_eq!(v["next"], Value::Null);

    for (query, expected) in [
        ("q=TWO", "two@example.net"),
        ("status=rejected", "bob@example.com"),
        ("direction=out&status=delivered", "one@example.net"),
    ] {
        let (_, v) = get(&c, &p, &format!("/api/logs/deliveries?{query}")).await;
        assert_eq!(recipients(&v), [expected], "{query}");
    }
    let later = rexmail_store::now() + 60;
    let (_, v) = get(&c, &p, &format!("/api/logs/deliveries?since={later}")).await;
    assert!(recipients(&v).is_empty());

    // Page by page, until there is nothing older.
    let (_, v) = get(&c, &p, "/api/logs/deliveries?limit=2").await;
    assert_eq!(recipients(&v), all[..2]);
    let next = format!("/api/logs/deliveries?limit=2&before={}", v["next"]);
    let (_, v) = get(&c, &p, &next).await;
    assert_eq!(recipients(&v), all[2..]);
    assert_eq!(v["next"], Value::Null);

    for bad in ["status=lost", "direction=up", "nonsense=1"] {
        let (s, _) = get(&c, &p, &format!("/api/logs/deliveries?{bad}")).await;
        assert_eq!(s, 400, "{bad}");
    }
}

#[tokio::test]
async fn sign_ins_are_logged_and_only_admins_see_them() {
    let p = start().await;
    let c = client();
    assert_eq!(
        login(&c, &p, "bob@example.com", "not his password").await,
        401
    );
    assert_eq!(
        login(&c, &p, "bob@example.com", "bob password 12").await,
        200
    );
    for path in ["/api/logs/logins", "/api/logs/deliveries", "/api/metrics"] {
        assert_eq!(get(&c, &p, path).await.0, 403, "{path}");
        assert_eq!(get(&client(), &p, path).await.0, 401, "{path}");
    }

    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@example.com", "admin password 1").await,
        200
    );
    let (s, v) = get(&admin, &p, "/api/logs/logins?q=bob&protocol=web").await;
    assert_eq!(s, 200, "{v}");
    let e = v["entries"].as_array().unwrap();
    assert_eq!(e.len(), 2);
    assert_eq!(
        (&e[0]["ok"], &e[0]["detail"]),
        (&json!(true), &json!("password"))
    );
    assert_eq!(
        (&e[1]["ok"], &e[1]["detail"]),
        (&json!(false), &json!("wrong password"))
    );
    assert_eq!(e[1]["ip"], "127.0.0.1");

    let (_, v) = get(&admin, &p, "/api/logs/logins?result=failed").await;
    assert_eq!(v["entries"].as_array().unwrap().len(), 1);
    let (_, v) = get(&admin, &p, "/api/logs/logins?protocol=imap").await;
    assert!(v["entries"].as_array().unwrap().is_empty());
    assert_eq!(
        get(&admin, &p, "/api/logs/logins?result=maybe").await.0,
        400
    );
}

#[tokio::test]
async fn wrong_codes_are_logged_with_the_account() {
    let p = start().await;
    let bob = p
        .store
        .account_by_address("bob@example.com")
        .unwrap()
        .unwrap();
    p.store
        .set_totp_secret(bob.id, Some(b"12345678901234567890"))
        .unwrap();
    let c = client();
    let post = |path: &str, body: Value| {
        c.post(format!("{}{path}", p.url))
            .header("x-rexmail", "1")
            .json(&body)
            .send()
    };
    let body = json!({ "address": "bob@example.com", "password": "bob password 12" });
    let first: Value = post("/api/auth/login", body)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first["status"], "second_factor");
    let none = p.store.logins(&Default::default()).unwrap();
    assert!(none.is_empty(), "half a sign-in isn't one yet");
    let body = json!({ "ticket": first["ticket"], "code": "not a code" });
    assert_eq!(post("/api/auth/totp", body).await.unwrap().status(), 401);
    let log = p.store.logins(&Default::default()).unwrap();
    assert_eq!(log[0].address, "bob@example.com");
    assert_eq!(log[0].detail, "wrong authenticator code");
}

#[tokio::test]
async fn metrics_need_a_key_on_the_panel() {
    let p = start().await;
    let admin = p
        .store
        .account_by_address("admin@example.com")
        .unwrap()
        .unwrap();
    p.store
        .add_api_key(admin.id, "prometheus", "rxk_read", &[Scope::Read], &[], 0)
        .unwrap();
    deliver(
        &p,
        Direction::Out,
        DeliveryStatus::Deferred,
        "two@example.net",
    );
    let blob = p.store.put_blob(b"x").unwrap();
    p.store
        .enqueue("bob@example.com", "two@example.net", &blob)
        .unwrap();

    let res = client()
        .get(format!("{}/api/metrics", p.url))
        .header("authorization", "Bearer rxk_read")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let kind = res.headers()["content-type"].to_str().unwrap().to_owned();
    assert!(kind.starts_with("text/plain; version=0.0.4"), "{kind}");
    let page = res.text().await.unwrap();
    for line in [
        "rexmail_healthy 1\n",
        "rexmail_queue_messages{state=\"waiting\"} 1\n",
        "rexmail_queue_messages{state=\"retrying\"} 0\n",
        "# TYPE rexmail_deliveries_total counter\n",
        "rexmail_deliveries_total{direction=\"out\",status=\"deferred\"} ",
        "rexmail_connections_open{listener=\"https\"} ",
        "rexmail_connections_total{listener=\"https\"} ",
    ] {
        assert!(page.contains(line), "{line} missing from\n{page}");
    }
    assert!(!page.contains('@'), "no addresses in the metrics");
}

#[tokio::test]
async fn health_notices_a_broken_disk() {
    let p = start().await;
    let c = client();
    let (s, v) = get(&c, &p, "/healthz").await;
    assert_eq!((s, v), (200, json!({ "status": "ok" })));

    // The folder new messages go through is gone.
    std::fs::remove_dir_all(p.dir.path().join("blobs/tmp")).unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let (s, v) = get(&c, &p, "/healthz").await;
    assert_eq!((s, v), (503, json!({ "status": "failing" })));
}

#[tokio::test]
async fn the_monitoring_listener_needs_no_login() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let key = rexmail_tls::self_signed_key("mail.example.com").unwrap();
    let live = rexmail_tls::LiveCert::new(key);
    let monitor = Arc::new(rexmail_web::Monitor::new(store, Some(live)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(rexmail_web::serve_monitoring(listener, monitor));
    let c = client();
    let fetch = |path: &str| c.get(format!("{url}{path}")).send();
    let res = fetch("/healthz").await.unwrap();
    assert_eq!(res.status(), 200);
    let page = fetch("/metrics").await.unwrap().text().await.unwrap();
    assert!(
        page.contains("rexmail_certificate_expiry_seconds "),
        "{page}"
    );
    assert!(page.contains("rexmail_queue_oldest_age_seconds 0\n"));
    // Nothing else of the panel is here.
    for path in ["/", "/api/overview", "/api/metrics"] {
        assert_eq!(fetch(path).await.unwrap().status(), 404, "{path}");
    }
}

//! Forwarding, the away reply and Sieve scripts over the panel API.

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
async fn people_set_forwarding_away_reply_and_scripts() {
    let p = start().await;
    let bob = client();
    assert_eq!(login(&bob, &p, "bob@x.org", "bob password 12").await.0, 200);

    let (s, v) = call(&bob, &p, "GET", "/api/me/rules", json!(null)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["rules"]["forward_to"], json!([]));
    assert_eq!(v["addresses"], json!(["bob@x.org"]));

    let rules = json!({
        "forward_to": ["Bob@Example.net"],
        "forward_keep": true,
        "vacation": true,
        "vacation_subject": "Away",
        "vacation_body": "Back on Monday.",
        "vacation_start": null,
        "vacation_end": null,
        "vacation_days": 4,
    });
    let (s, v) = call(&bob, &p, "PUT", "/api/me/rules", rules.clone()).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["rules"]["forward_to"], json!(["bob@example.net"]));
    assert_eq!(p.store.mail_rules(p.bob).unwrap().vacation_days, 4);

    // Forwarding to oneself and an away reply with no text are refused.
    let mut own = rules.clone();
    own["forward_to"] = json!(["bob@x.org"]);
    assert_eq!(call(&bob, &p, "PUT", "/api/me/rules", own).await.0, 400);
    let mut empty = rules.clone();
    empty["vacation_body"] = json!("");
    assert_eq!(call(&bob, &p, "PUT", "/api/me/rules", empty).await.0, 400);

    // Scripts: checked, saved, switched on, renamed, deleted.
    let good = "require \"fileinto\";\nif header :contains \"subject\" \"invoice\" { fileinto \"Bills\"; }\n";
    let (s, v) = call(
        &bob,
        &p,
        "POST",
        "/api/me/sieve-check",
        json!({ "content": good }),
    )
    .await;
    assert_eq!((s, v["ok"].clone()), (200, json!(true)), "{v}");
    let (s, v) = call(
        &bob,
        &p,
        "POST",
        "/api/me/sieve-check",
        json!({ "content": "fileinto \"x\";" }),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(v["ok"], json!(false));
    assert!(v["error"].as_str().unwrap().contains("fileinto"), "{v}");
    let (s, _) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/sieve/main",
        json!({ "content": "require \"enotify\"; keep;" }),
    )
    .await;
    assert_eq!(s, 400);

    let (s, v) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/sieve/main",
        json!({ "content": good }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["active"], json!(false));
    let (s, v) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/sieve-active",
        json!({ "name": "main" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = call(&bob, &p, "GET", "/api/me/sieve", json!(null)).await;
    assert_eq!(v["scripts"][0]["name"], json!("main"));
    assert_eq!(v["scripts"][0]["active"], json!(true));
    assert!(
        v["extensions"]
            .as_array()
            .unwrap()
            .contains(&json!("vacation"))
    );

    // The active script can't be deleted until another takes over.
    assert_eq!(
        call(&bob, &p, "DELETE", "/api/me/sieve/main", json!(null))
            .await
            .0,
        400
    );
    let (s, v) = call(
        &bob,
        &p,
        "POST",
        "/api/me/sieve/main/rename",
        json!({ "to": "filters" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = call(&bob, &p, "GET", "/api/me/sieve/filters", json!(null)).await;
    assert_eq!(s, 200);
    assert_eq!(v["content"], json!(good));
    assert_eq!(
        call(
            &bob,
            &p,
            "PUT",
            "/api/me/sieve-active",
            json!({ "name": null })
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(&bob, &p, "DELETE", "/api/me/sieve/filters", json!(null))
            .await
            .0,
        200
    );
    assert_eq!(
        call(&bob, &p, "GET", "/api/me/sieve/filters", json!(null))
            .await
            .0,
        404
    );

    // Someone else's scripts stay out of reach.
    p.store.put_sieve_script(p.bob, "mine", "keep;").unwrap();
    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    assert_eq!(
        call(&admin, &p, "GET", "/api/me/sieve/mine", json!(null))
            .await
            .0,
        404
    );
}

#[tokio::test]
async fn replies_for_one_address_and_saved_texts() {
    let p = start().await;
    p.store.add_alias("help@x.org", "bob@x.org").unwrap();
    let bob = client();
    assert_eq!(login(&bob, &p, "bob@x.org", "bob password 12").await.0, 200);

    let (s, v) = call(&bob, &p, "GET", "/api/me/auto-replies", json!(null)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["replies"], json!([]));
    assert_eq!(v["addresses"], json!(["bob@x.org", "help@x.org"]));

    // Saved without saying "active", it stays off.
    let (s, v) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/auto-replies",
        json!({ "address": "help@x.org", "body": "We answer within a day." }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["reply"]["active"], json!(false));
    let id = v["reply"]["id"].as_i64().unwrap();

    // Another person's address, or one that isn't anyone's, is refused.
    let (s, _) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/auto-replies",
        json!({ "address": "admin@x.org", "body": "x", "active": true }),
    )
    .await;
    assert_eq!(s, 400);

    let (s, v) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/auto-replies",
        json!({ "address": "help@x.org", "body": "We answer within a day.", "active": true, "days": 1 }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["reply"]["id"], json!(id));
    assert!(p.store.auto_replies(p.bob).unwrap()[0].active);

    let (s, v) = call(
        &bob,
        &p,
        "PUT",
        "/api/me/reply-templates",
        json!({ "name": "Holiday", "subject": "Away", "body": "Back on the 5th." }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let t = v["template"]["id"].as_i64().unwrap();
    let (_, v) = call(&bob, &p, "GET", "/api/me/auto-replies", json!(null)).await;
    assert_eq!(v["templates"][0]["name"], json!("Holiday"));

    assert_eq!(
        call(
            &bob,
            &p,
            "DELETE",
            &format!("/api/me/reply-templates/{t}"),
            json!(null)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &bob,
            &p,
            "DELETE",
            &format!("/api/me/auto-replies/{id}"),
            json!(null)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &bob,
            &p,
            "DELETE",
            &format!("/api/me/auto-replies/{id}"),
            json!(null)
        )
        .await
        .0,
        404
    );
}

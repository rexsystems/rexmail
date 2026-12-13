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
    start_behind(rexmail_config::WebConfig::default()).await
}

async fn start_behind(web: rexmail_config::WebConfig) -> Panel {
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
    tokio::spawn(rexmail_web::serve_https_behind(listener, tls, app, web));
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

#[tokio::test]
async fn webmail_reads_sends_moves_and_deletes() {
    let p = start().await;
    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "ana@x.org", "password": "ana password 123", "role": "user" }),
    )
    .await;
    assert_eq!(s, 200);

    // Admin writes to Ana, with an attachment and a reply-worthy subject.
    let (s, sent) = call(
        &admin,
        &p,
        "POST",
        "/api/mail/send",
        json!({
            "to": ["Ana <ana@x.org>"],
            "subject": "Raport lunar",
            "text": "Salut Ana,\nraportul e atașat.",
            "attachments": [{ "name": "raport.txt", "type": "text/plain", "data": "aGVsbG8=" }],
        }),
    )
    .await;
    assert_eq!(s, 200, "{sent}");
    assert_eq!(sent["local"], 1);

    // Sending as someone else's address is refused.
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/mail/send",
        json!({ "from": "ana@x.org", "to": ["ana@x.org"], "subject": "x", "text": "x" }),
    )
    .await;
    assert_eq!(s, 400);

    let ana = client();
    assert_eq!(
        login(&ana, &p, "ana@x.org", "ana password 123").await.0,
        200
    );
    let (_, boxes) = call(&ana, &p, "GET", "/api/mail/mailboxes", Value::Null).await;
    let list = boxes["mailboxes"].as_array().unwrap();
    assert_eq!(list[0]["role"], "inbox");
    assert_eq!(list[0]["unread"], 1);
    let inbox = list[0]["id"].as_i64().unwrap();
    let id_of = |role: &str| {
        list.iter().find(|m| m["role"] == role).unwrap()["id"]
            .as_i64()
            .unwrap()
    };
    let archive = id_of("archive");
    let trash = id_of("trash");

    let (_, page) = call(
        &ana,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{inbox}/messages?q=lunar"),
        Value::Null,
    )
    .await;
    assert_eq!(page["total"], 1);
    let m = &page["messages"][0];
    assert_eq!(m["subject"], "Raport lunar");
    assert_eq!(m["from"]["address"], "admin@x.org");
    assert_eq!(m["attachments"], 1);
    assert_eq!(m["seen"], false);
    let uid = m["uid"].as_u64().unwrap();

    let (_, full) = call(
        &ana,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{inbox}/messages/{uid}"),
        Value::Null,
    )
    .await;
    assert!(full["text"].as_str().unwrap().contains("raportul e atașat"));
    assert_eq!(full["attachments"][0]["name"], "raport.txt");
    let index = full["attachments"][0]["index"].as_u64().unwrap();
    let res = ana
        .get(format!(
            "{}/api/mail/mailboxes/{inbox}/messages/{uid}/attachments/{index}",
            p.url
        ))
        .send()
        .await
        .unwrap();
    assert!(
        res.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert_eq!(res.text().await.unwrap(), "hello");

    // The admin can't read Ana's folders.
    let (s, _) = call(
        &admin,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{inbox}/messages"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 404);

    // Mark read, reply, and the original shows as answered.
    let (s, _) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/flags",
        json!({ "mailbox_id": inbox, "uids": [uid], "add": ["seen"] }),
    )
    .await;
    assert_eq!(s, 204);
    let (s, _) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/send",
        json!({
            "to": ["admin@x.org"],
            "subject": "Re: Raport lunar",
            "text": "Mulțumesc!",
            "in_reply_to": { "mailbox_id": inbox, "uid": uid },
        }),
    )
    .await;
    assert_eq!(s, 200);
    let (_, page) = call(
        &ana,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{inbox}/messages"),
        Value::Null,
    )
    .await;
    assert_eq!(page["messages"][0]["seen"], true);
    assert_eq!(page["messages"][0]["answered"], true);
    let sent = id_of("sent");
    let (_, page) = call(
        &ana,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{sent}/messages"),
        Value::Null,
    )
    .await;
    assert_eq!(page["total"], 1);

    // The admin's reply carries In-Reply-To.
    let (_, boxes) = call(&admin, &p, "GET", "/api/mail/mailboxes", Value::Null).await;
    let admin_inbox = boxes["mailboxes"][0]["id"].as_i64().unwrap();
    let (_, page) = call(
        &admin,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{admin_inbox}/messages"),
        Value::Null,
    )
    .await;
    let reply_uid = page["messages"][0]["uid"].as_u64().unwrap();
    let raw = admin
        .get(format!(
            "{}/api/mail/mailboxes/{admin_inbox}/messages/{reply_uid}/raw",
            p.url
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(raw.contains("In-Reply-To: <"), "{raw}");

    // Drafts: save, then replace.
    let (_, d1) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/drafts",
        json!({ "to": ["x@remote.example"], "bcc": ["y@remote.example"], "subject": "ciornă", "text": "1" }),
    )
    .await;
    let (_, d2) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/drafts",
        json!({ "to": ["x@remote.example"], "subject": "ciornă", "text": "2", "draft_uid": d1["uid"] }),
    )
    .await;
    assert_ne!(d1["uid"], d2["uid"]);
    let drafts = id_of("drafts");
    let (_, page) = call(
        &ana,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{drafts}/messages"),
        Value::Null,
    )
    .await;
    assert_eq!(page["total"], 1);
    assert_eq!(page["messages"][0]["draft"], true);

    // Move to Archive, delete to Trash, then delete for good.
    let (_, r) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/move",
        json!({ "mailbox_id": inbox, "uids": [uid], "to": archive }),
    )
    .await;
    assert_eq!(r["moved"], 1);
    let (_, page) = call(
        &ana,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{archive}/messages"),
        Value::Null,
    )
    .await;
    let auid = page["messages"][0]["uid"].as_u64().unwrap();
    let (_, r) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/delete",
        json!({ "mailbox_id": archive, "uids": [auid] }),
    )
    .await;
    assert_eq!(r["deleted_for_good"], false);
    let (_, page) = call(
        &ana,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{trash}/messages"),
        Value::Null,
    )
    .await;
    let tuid = page["messages"][0]["uid"].as_u64().unwrap();
    let (_, r) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/delete",
        json!({ "mailbox_id": trash, "uids": [tuid] }),
    )
    .await;
    assert_eq!(r["deleted_for_good"], true);

    // Folders: create, rename, refuse special names, delete.
    let (s, f) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/mailboxes",
        json!({ "name": "Proiecte" }),
    )
    .await;
    assert_eq!(s, 200);
    let fid = f["id"].as_i64().unwrap();
    let (s, _) = call(
        &ana,
        &p,
        "PATCH",
        &format!("/api/mail/mailboxes/{fid}"),
        json!({ "name": "Clienți" }),
    )
    .await;
    assert_eq!(s, 200);
    let (s, _) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/mailboxes",
        json!({ "name": "trash" }),
    )
    .await;
    assert_eq!(s, 409);
    let (s, _) = call(
        &ana,
        &p,
        "DELETE",
        &format!("/api/mail/mailboxes/{inbox}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 400);
    let (s, _) = call(
        &ana,
        &p,
        "DELETE",
        &format!("/api/mail/mailboxes/{fid}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 204);
}

#[tokio::test]
async fn app_passwords_are_shown_once_and_never_open_the_panel() {
    let p = start().await;
    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let (s, made) = call(
        &admin,
        &p,
        "POST",
        "/api/me/app-passwords",
        json!({ "name": "Thunderbird", "protocols": ["imap", "smtp"] }),
    )
    .await;
    assert_eq!(s, 200, "{made}");
    let secret = made["password"].as_str().unwrap().to_owned();
    assert_eq!(secret.len(), 24);

    let (s, list) = call(&admin, &p, "GET", "/api/me/app-passwords", Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(list["required"], false);
    let items = list["app_passwords"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert!(items[0].get("password").is_none(), "shown only once");
    assert_eq!(items[0]["protocols"], json!(["imap", "smtp"]));

    // An app password is not the panel password.
    assert_eq!(login(&client(), &p, "admin@x.org", &secret).await.0, 401);

    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/me/app-passwords",
        json!({ "name": "x", "protocols": ["ftp"] }),
    )
    .await;
    assert_eq!(s, 400);

    let id = items[0]["id"].as_i64().unwrap();
    let (s, _) = call(
        &admin,
        &p,
        "DELETE",
        &format!("/api/me/app-passwords/{id}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200);
    let (_, list) = call(&admin, &p, "GET", "/api/me/app-passwords", Value::Null).await;
    assert!(list["app_passwords"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn webmail_sends_later_and_calls_it_off() {
    let p = start().await;
    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "ana@x.org", "password": "ana password 123", "role": "user" }),
    )
    .await;
    assert_eq!(s, 200);
    let ana = client();
    assert_eq!(
        login(&ana, &p, "ana@x.org", "ana password 123").await.0,
        200
    );
    let unread = |c: reqwest::Client| {
        let p = &p;
        async move {
            let (_, boxes) = call(&c, p, "GET", "/api/mail/mailboxes", Value::Null).await;
            boxes["mailboxes"][0]["unread"].as_i64().unwrap()
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // A time that has passed is refused.
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/mail/send",
        json!({ "to": ["ana@x.org"], "subject": "x", "text": "x", "send_at": now - 60 }),
    )
    .await;
    assert_eq!(s, 400);

    let (s, v) = call(
        &admin,
        &p,
        "POST",
        "/api/mail/send",
        json!({
            "to": ["ana@x.org"],
            "bcc": ["admin@x.org"],
            "subject": "Mâine dimineață",
            "text": "Ne vedem la 9.",
            "send_at": now + 3600,
        }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let first = v["scheduled"].as_i64().unwrap();
    assert_eq!(unread(ana.clone()).await, 0, "nothing goes early");
    let (_, list) = call(&admin, &p, "GET", "/api/mail/scheduled", Value::Null).await;
    assert_eq!(list["scheduled"][0]["subject"], "Mâine dimineață");
    assert_eq!(list["scheduled"][0]["status"], "pending");
    // Only its sender sees it.
    let (_, theirs) = call(&ana, &p, "GET", "/api/mail/scheduled", Value::Null).await;
    assert_eq!(theirs["scheduled"], json!([]));
    assert_eq!(
        call(
            &ana,
            &p,
            "DELETE",
            &format!("/api/mail/scheduled/{first}"),
            Value::Null
        )
        .await
        .0,
        404
    );

    // Send it now.
    let (s, v) = call(
        &admin,
        &p,
        "PATCH",
        &format!("/api/mail/scheduled/{first}"),
        json!({ "send_at": null }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["sent"], true);
    assert_eq!(unread(ana.clone()).await, 1);

    // Another, called off: it comes back as a draft, Bcc and all.
    let (_, v) = call(
        &admin,
        &p,
        "POST",
        "/api/mail/send",
        json!({
            "to": ["ana@x.org"],
            "bcc": ["admin@x.org"],
            "subject": "Răzgândit",
            "text": "x",
            "send_at": now + 7200,
        }),
    )
    .await;
    let second = v["scheduled"].as_i64().unwrap();
    let (s, v) = call(
        &admin,
        &p,
        "DELETE",
        &format!("/api/mail/scheduled/{second}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let uid = v["draft_uid"].as_i64().unwrap();
    let (_, boxes) = call(&admin, &p, "GET", "/api/mail/mailboxes", Value::Null).await;
    let drafts = boxes["mailboxes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "drafts")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let (s, m) = call(
        &admin,
        &p,
        "GET",
        &format!("/api/mail/mailboxes/{drafts}/messages/{uid}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200, "{m}");
    assert_eq!(m["subject"], "Răzgândit");
    assert_eq!(m["bcc"][0]["address"], "admin@x.org", "{m}");
    assert_eq!(unread(ana.clone()).await, 1);
    let (_, list) = call(&admin, &p, "GET", "/api/mail/scheduled", Value::Null).await;
    assert_eq!(list["scheduled"], json!([]));
}

#[tokio::test]
async fn folders_are_shared_only_as_their_owner_allows() {
    let p = start().await;
    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "ana@x.org", "password": "ana password 123", "role": "user" }),
    )
    .await;
    assert_eq!(s, 200);
    let ana = client();
    assert_eq!(
        login(&ana, &p, "ana@x.org", "ana password 123").await.0,
        200
    );
    // Something in the admin's inbox to share.
    let (s, _) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/send",
        json!({ "to": ["admin@x.org"], "subject": "Factura", "text": "Atașată." }),
    )
    .await;
    assert_eq!(s, 200);
    let (_, boxes) = call(&admin, &p, "GET", "/api/mail/mailboxes", Value::Null).await;
    let inbox = boxes["mailboxes"][0]["id"].as_i64().unwrap();
    let (_, mine) = call(&ana, &p, "GET", "/api/mail/mailboxes", Value::Null).await;
    assert_eq!(mine["shared"], json!([]), "nothing shared at first");
    let ana_inbox = mine["mailboxes"][0]["id"].as_i64().unwrap();
    let list = format!("/api/mail/mailboxes/{inbox}/messages");
    assert_eq!(call(&ana, &p, "GET", &list, Value::Null).await.0, 404);

    // Ana can't share someone else's folder or give admin rights.
    let shares = format!("/api/mail/mailboxes/{inbox}/shares");
    let (s, _) = call(
        &ana,
        &p,
        "PUT",
        &shares,
        json!({ "address": "ana@x.org", "rights": "lr" }),
    )
    .await;
    assert_eq!(s, 404);
    let (s, _) = call(
        &admin,
        &p,
        "PUT",
        &shares,
        json!({ "address": "ana@x.org", "rights": "lra" }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, _) = call(
        &admin,
        &p,
        "PUT",
        &shares,
        json!({ "address": "nobody@x.org", "rights": "lr" }),
    )
    .await;
    assert_eq!(s, 400);

    // Read only.
    let (s, _) = call(
        &admin,
        &p,
        "PUT",
        &shares,
        json!({ "address": "ana@x.org", "rights": "lr" }),
    )
    .await;
    assert_eq!(s, 204);
    let (_, v) = call(&admin, &p, "GET", &shares, Value::Null).await;
    assert_eq!(
        v["shares"],
        json!([{ "address": "ana@x.org", "rights": "lr" }])
    );
    let (_, mine) = call(&ana, &p, "GET", "/api/mail/mailboxes", Value::Null).await;
    assert_eq!(mine["shared"][0]["owner"], "admin@x.org");
    assert_eq!(mine["shared"][0]["unread"], 1);
    let (s, v) = call(&ana, &p, "GET", &list, Value::Null).await;
    assert_eq!(s, 200);
    let uid = v["messages"][0]["uid"].as_u64().unwrap();
    let (s, _) = call(&ana, &p, "GET", &format!("{list}/{uid}"), Value::Null).await;
    assert_eq!(s, 200);
    let flags = json!({ "mailbox_id": inbox, "uids": [uid], "add": ["seen"] });
    assert_eq!(
        call(&ana, &p, "POST", "/api/mail/flags", flags.clone())
            .await
            .0,
        403
    );
    let del = json!({ "mailbox_id": inbox, "uids": [uid] });
    assert_eq!(
        call(&ana, &p, "POST", "/api/mail/delete", del.clone())
            .await
            .0,
        403
    );
    let mv = json!({ "mailbox_id": inbox, "uids": [uid], "to": ana_inbox });
    assert_eq!(
        call(&ana, &p, "POST", "/api/mail/move", mv.clone()).await.0,
        403
    );
    // Sharing doesn't let her manage the folder or its shares.
    assert_eq!(call(&ana, &p, "GET", &shares, Value::Null).await.0, 404);
    let (s, _) = call(
        &ana,
        &p,
        "DELETE",
        &format!("/api/mail/mailboxes/{inbox}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 404);

    // With s she marks it read; with t and e she can delete for good.
    call(
        &admin,
        &p,
        "PUT",
        &shares,
        json!({ "address": "ana@x.org", "rights": "lrste" }),
    )
    .await;
    assert_eq!(
        call(&ana, &p, "POST", "/api/mail/flags", flags).await.0,
        204
    );
    let (s, v) = call(&ana, &p, "POST", "/api/mail/delete", del).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["deleted_for_good"], true);
    let (_, v) = call(&admin, &p, "GET", &list, Value::Null).await;
    assert_eq!(v["total"], 0);

    // Unsharing hides it again.
    let (s, _) = call(
        &admin,
        &p,
        "DELETE",
        &format!("{shares}/ana@x.org"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 204);
    let (_, mine) = call(&ana, &p, "GET", "/api/mail/mailboxes", Value::Null).await;
    assert_eq!(mine["shared"], json!([]));
    assert_eq!(call(&ana, &p, "GET", &list, Value::Null).await.0, 404);

    // "Shared" is kept for mail apps.
    let (s, _) = call(
        &ana,
        &p,
        "POST",
        "/api/mail/mailboxes",
        json!({ "name": "Shared" }),
    )
    .await;
    assert_eq!(s, 400);
}

#[tokio::test]
async fn login_limits_count_per_visitor_behind_a_proxy() {
    let attempt = async |p: &Panel, visitor: &str, password: &str| {
        client()
            .post(format!("{}/api/auth/login", p.url))
            .header("x-rexmail", "1")
            .header("cf-connecting-ip", visitor)
            .json(&json!({ "address": "admin@x.org", "password": password }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    let behind = |proxies: &str| rexmail_config::WebConfig {
        trusted_proxies: vec![proxies.parse().unwrap()],
        client_ip_header: Some("CF-Connecting-IP".into()),
        ..Default::default()
    };
    let p = start_behind(behind("127.0.0.0/8")).await;
    for _ in 0..20 {
        assert_eq!(attempt(&p, "192.0.2.1", "wrong").await, 401);
    }
    assert_eq!(attempt(&p, "192.0.2.1", "admin password 1").await, 429);
    assert_eq!(attempt(&p, "192.0.2.2", "admin password 1").await, 200);

    // From anywhere else, changing the header doesn't get around the limit.
    let p = start_behind(behind("10.0.0.1/32")).await;
    for i in 0..20 {
        assert_eq!(attempt(&p, &format!("192.0.2.{i}"), "wrong").await, 401);
    }
    assert_eq!(attempt(&p, "192.0.2.99", "admin password 1").await, 429);
}

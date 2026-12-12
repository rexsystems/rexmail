//! API keys: the admin API for scripts and the HTTP send API.

use base64::Engine as _;
use rexmail_store::{Role, Scope, Store};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

const PASSWORD: &str = "ana password 1";

struct Server {
    url: String,
    store: Store,
    _dir: tempfile::TempDir,
}

async fn start() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("example.com").unwrap();
    let hash = rexmail_auth::hash_password(PASSWORD).unwrap();
    store.create_account("ana@example.com", &hash).unwrap();
    store.create_account("mihai@example.com", &hash).unwrap();
    rexmail_mailauth::ensure_keys(&store, "example.com", 1_797_086_400).unwrap();
    let auth = Arc::new(rexmail_auth::Authenticator::new(
        store.clone(),
        20,
        Duration::from_secs(60),
    ));
    let live =
        rexmail_tls::LiveCert::new(rexmail_tls::self_signed_key("mail.example.com").unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let mut ctx = rexmail_web::WebContext::new(store.clone(), auth, "mail.example.com", &url);
    ctx.live_cert = Some(live.clone());
    let app = rexmail_web::router(Arc::new(ctx));
    let tls = rexmail_web::https_config(rexmail_acme::HttpsCerts {
        live,
        challenges: None,
    })
    .unwrap();
    tokio::spawn(rexmail_web::serve_https(listener, tls, app));
    Server {
        url,
        store,
        _dir: dir,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .build()
        .unwrap()
}

fn inbox(st: &Store, who: &str) -> Vec<Vec<u8>> {
    let acc = st.account_by_address(who).unwrap().unwrap();
    let mb = st.mailbox(acc.id, "INBOX").unwrap().unwrap();
    st.messages(mb.id)
        .unwrap()
        .iter()
        .map(|m| st.read_blob(&m.blob).unwrap())
        .collect()
}

#[tokio::test]
async fn keys_open_only_what_they_allow() {
    let s = start().await;
    let ana = s
        .store
        .account_by_address("ana@example.com")
        .unwrap()
        .unwrap();
    let mihai = s
        .store
        .account_by_address("mihai@example.com")
        .unwrap()
        .unwrap();
    s.store.set_role(ana.id, Role::Admin).unwrap();
    let key = |acc: i64, secret: &str, scopes: &[Scope], ips: &[&str]| {
        let ips: Vec<String> = ips.iter().map(|s| s.to_string()).collect();
        s.store
            .add_api_key(acc, "script", secret, scopes, &ips, 0)
            .unwrap();
    };
    key(ana.id, "rxk_read", &[Scope::Read], &[]);
    key(ana.id, "rxk_write", &[Scope::Write], &["127.0.0.0/8"]);
    key(ana.id, "rxk_far", &[Scope::Write], &["10.0.0.0/8"]);
    key(mihai.id, "rxk_send", &[Scope::Send], &[]);
    // Mihai isn't an admin, so his admin key does nothing.
    key(mihai.id, "rxk_mihai_read", &[Scope::Read], &[]);
    let c = client();
    let get = |k: &'static str| {
        c.get(format!("{}/api/accounts", s.url))
            .header("authorization", format!("Bearer {k}"))
            .send()
    };
    assert_eq!(get("rxk_read").await.unwrap().status(), 200);
    assert_eq!(get("rxk_write").await.unwrap().status(), 200);
    assert_eq!(get("rxk_far").await.unwrap().status(), 403);
    assert_eq!(get("rxk_send").await.unwrap().status(), 403);
    assert_eq!(get("rxk_mihai_read").await.unwrap().status(), 403);
    assert_eq!(get("rxk_wrong").await.unwrap().status(), 401);

    // Writing needs the write scope, and no panel header with a key.
    let add = |k: &'static str, d: &'static str| {
        c.post(format!("{}/api/domains", s.url))
            .header("authorization", format!("Bearer {k}"))
            .json(&json!({ "name": d }))
            .send()
    };
    assert_eq!(add("rxk_read", "one.example").await.unwrap().status(), 403);
    assert_eq!(add("rxk_write", "two.example").await.unwrap().status(), 200);
    assert!(
        s.store
            .domains()
            .unwrap()
            .contains(&"two.example".to_owned())
    );
    let log = s.store.audit_log(20).unwrap();
    assert!(
        log.iter()
            .any(|e| e.detail.contains("two.example") && e.detail.contains("API key script")),
        "{log:?}"
    );

    // A key never opens the user's own pages, which need the panel.
    let r = c
        .get(format!("{}/api/me/api-keys", s.url))
        .header("authorization", "Bearer rxk_write")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
}

#[tokio::test]
async fn send_api_delivers_mail() {
    let s = start().await;
    let mihai = s
        .store
        .account_by_address("mihai@example.com")
        .unwrap()
        .unwrap();
    s.store
        .add_api_key(mihai.id, "app", "rxk_send", &[Scope::Send], &[], 0)
        .unwrap();
    let c = client();
    let send = |body: Value| {
        c.post(format!("{}/api/v1/send", s.url))
            .header("authorization", "Bearer rxk_send")
            .json(&body)
            .send()
    };

    let r = send(json!({
        "to": ["ana@example.com"],
        "subject": "Factura",
        "text": "Salut, factura e gata.",
    }))
    .await
    .unwrap();
    assert_eq!(r.status(), 202);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["local"], 1);
    let got = inbox(&s.store, "ana@example.com");
    assert_eq!(got.len(), 1);
    let text = String::from_utf8_lossy(&got[0]);
    assert!(text.contains("Subject: Factura"), "{text}");
    assert!(text.contains("mihai@example.com"));

    // A raw message keeps hidden recipients hidden.
    let raw = "From: mihai@example.com\r\nTo: ana@example.com\r\nBcc: ana@example.com\r\nSubject: Raw\r\n\r\nhello\r\n";
    let r = send(json!({
        "raw": base64::engine::general_purpose::STANDARD.encode(raw),
        "to": ["ana@example.com"],
    }))
    .await
    .unwrap();
    assert_eq!(r.status(), 202);
    let got = inbox(&s.store, "ana@example.com");
    let last = String::from_utf8_lossy(got.last().unwrap()).to_string();
    assert!(
        last.contains("Subject: Raw") && !last.contains("Bcc:"),
        "{last}"
    );

    // Held to send later: accepted, listed, not delivered yet.
    let r = send(json!({
        "to": ["ana@example.com"],
        "subject": "Later",
        "text": "x",
        "send_at": rexmail_store::now() + 600,
    }))
    .await
    .unwrap();
    assert_eq!(r.status(), 202);
    let v: Value = r.json().await.unwrap();
    assert!(v["scheduled"].is_i64(), "{v}");
    assert_eq!(inbox(&s.store, "ana@example.com").len(), got.len());
    assert_eq!(s.store.scheduled_for(mihai.id).unwrap().len(), 1);

    // Only the key owner's own addresses.
    let r = send(json!({
        "from": "ana@example.com",
        "to": ["ana@example.com"],
        "text": "x",
    }))
    .await
    .unwrap();
    assert_eq!(r.status(), 400);
    let raw = "From: ana@example.com\r\nTo: ana@example.com\r\n\r\nx\r\n";
    let r = send(json!({
        "raw": base64::engine::general_purpose::STANDARD.encode(raw),
        "to": ["ana@example.com"],
    }))
    .await
    .unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());

    // No key, no mail.
    let r = c
        .post(format!("{}/api/v1/send", s.url))
        .header("x-rexmail", "1")
        .json(&json!({ "to": ["ana@example.com"], "text": "x" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
}

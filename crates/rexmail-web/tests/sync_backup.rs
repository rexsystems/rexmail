//! The sync job and backup pages' API over real HTTPS: who may do what,
//! that secrets never come back, and a backup, check and restore through
//! the panel.

use rexmail_store::{Role, Store};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

const PW: &str = "admin password 1";

struct Panel {
    url: String,
    store: Store,
    _dir: tempfile::TempDir,
}

async fn start() -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("x.org").unwrap();
    for (who, admin) in [("admin", true), ("alice", false), ("bob", false)] {
        let a = store
            .create_account(
                &format!("{who}@x.org"),
                &rexmail_auth::hash_password(PW).unwrap(),
            )
            .unwrap();
        if admin {
            store.set_role(a.id, Role::Admin).unwrap();
        }
    }
    let alice = store.account_by_address("alice@x.org").unwrap().unwrap();
    for i in 0..3 {
        let raw = format!("Subject: {i}\r\n\r\nhi {i}\r\n");
        let b = store.put_blob(raw.as_bytes()).unwrap();
        store
            .deliver_to_inbox(alice.id, &b, raw.len() as u32)
            .unwrap();
    }
    let auth = Arc::new(rexmail_auth::Authenticator::new(
        store.clone(),
        50,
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
    ctx.sync = Some(rexmail_sync::SyncService::open(store.clone(), dir.path(), "test").unwrap());
    ctx.backup = Some(
        rexmail_backup::BackupService::open(store.clone(), dir.path(), None, "mail.x.org")
            .unwrap()
            .with_kdf(rexmail_backup::cli::test_kdf()),
    );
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

async fn signed_in(p: &Panel, who: &str) -> reqwest::Client {
    let c = client();
    let (s, _) = call(
        &c,
        p,
        "POST",
        "/api/auth/login",
        json!({ "address": format!("{who}@x.org"), "password": PW }),
    )
    .await;
    assert_eq!(s, 200);
    c
}

fn job(host: &str, port: u16, security: &str) -> Value {
    json!({
        "name": "old provider",
        "host": host,
        "port": port,
        "security": security,
        "username": "alice@example.net",
        "password": "the remote password",
        "include": "",
        "exclude": "Spam\nTrash",
        "map": "Old/* => Archive/*",
        "prefix": "",
        "mode": "sync",
        "interval_minutes": 60,
    })
}

#[tokio::test]
async fn sync_jobs_are_per_person() {
    let p = start().await;
    let alice = signed_in(&p, "alice").await;
    let bob = signed_in(&p, "bob").await;
    let admin = signed_in(&p, "admin").await;

    // People can't reach this machine's own network.
    let (s, _) = call(
        &alice,
        &p,
        "POST",
        "/api/sync/jobs",
        job("127.0.0.1", 143, "starttls"),
    )
    .await;
    assert_eq!(s, 400);
    let (s, v) = call(
        &alice,
        &p,
        "POST",
        "/api/sync/jobs",
        job("imap.example.net", 143, "starttls"),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let id = v["id"].as_i64().unwrap();
    let (s, _) = call(
        &alice,
        &p,
        "POST",
        "/api/sync/jobs",
        job("imap.example.net", 2525, "tls"),
    )
    .await;
    assert_eq!(s, 400, "only the usual IMAP ports");
    let mut for_bob = job("imap.example.net", 993, "tls");
    for_bob["account"] = json!("bob@x.org");
    let (s, _) = call(&alice, &p, "POST", "/api/sync/jobs", for_bob.clone()).await;
    assert_eq!(s, 400, "not for someone else");

    // The password never comes back.
    let (s, v) = call(&alice, &p, "GET", "/api/sync/jobs", json!(null)).await;
    assert_eq!(s, 200);
    assert_eq!(v["jobs"].as_array().unwrap().len(), 1);
    assert!(!v.to_string().contains("the remote password"));
    assert_eq!(
        v["jobs"][0]["folders"]["map"][0],
        json!(["Old/*", "Archive/*"])
    );

    // Bob can't see or touch it; an admin can.
    let (s, v) = call(&bob, &p, "GET", "/api/sync/jobs?all=true", json!(null)).await;
    assert_eq!((s, v["jobs"].as_array().unwrap().len()), (200, 0));
    for (m, path) in [
        ("GET", format!("/api/sync/jobs/{id}")),
        ("DELETE", format!("/api/sync/jobs/{id}")),
        ("POST", format!("/api/sync/jobs/{id}/run")),
        ("GET", format!("/api/sync/jobs/{id}/runs")),
    ] {
        let (s, _) = call(&bob, &p, m, &path, json!({})).await;
        assert_eq!(s, 404, "{m} {path}");
    }
    let (_, v) = call(&admin, &p, "GET", "/api/sync/jobs?all=true", json!(null)).await;
    assert_eq!(v["jobs"].as_array().unwrap().len(), 1);
    let (s, _) = call(&admin, &p, "POST", "/api/sync/jobs", for_bob).await;
    assert_eq!(s, 200, "admins make jobs for anyone");

    // Saving without a password keeps it.
    let mut edit = job("imap.example.net", 993, "tls");
    edit["password"] = json!("");
    edit["name"] = json!("renamed");
    let (s, v) = call(&alice, &p, "PUT", &format!("/api/sync/jobs/{id}"), edit).await;
    assert_eq!((s, v["name"].as_str()), (200, Some("renamed")));

    // An admin can turn jobs off for people.
    let (s, _) = call(
        &alice,
        &p,
        "PUT",
        "/api/sync/settings",
        json!({ "users_allowed": false, "concurrency": 2 }),
    )
    .await;
    assert_eq!(s, 403);
    let (s, _) = call(
        &admin,
        &p,
        "PUT",
        "/api/sync/settings",
        json!({ "users_allowed": false, "concurrency": 3 }),
    )
    .await;
    assert_eq!(s, 200);
    let (s, _) = call(
        &alice,
        &p,
        "POST",
        "/api/sync/jobs",
        job("imap.example.net", 993, "tls"),
    )
    .await;
    assert_eq!(s, 400);
    let (_, v) = call(&alice, &p, "GET", "/api/sync/jobs", json!(null)).await;
    assert_eq!(v["can_manage"], json!(false));
    let (s, _) = call(
        &alice,
        &p,
        "DELETE",
        &format!("/api/sync/jobs/{id}"),
        json!({}),
    )
    .await;
    assert_eq!(s, 200, "people can still remove their jobs");
}

#[tokio::test]
async fn connection_test_against_a_local_server() {
    let p = start().await;
    // The panel's own store doubles as the other server here.
    let (tls, cert) = rexmail_tls::self_signed("imap.x.org").unwrap();
    let ctx = Arc::new(rexmail_imap::ImapContext {
        auth: Arc::new(rexmail_auth::Authenticator::new(
            p.store.clone(),
            50,
            Duration::from_secs(60),
        )),
        store: p.store.clone(),
        hostname: "imap.x.org".into(),
        tls: Some(tls),
        timeout: Duration::from_secs(30),
        max_message_size: 1 << 20,
        max_connections: 10,
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(rexmail_imap::serve(l, true, ctx));
    let admin = signed_in(&p, "admin").await;
    let mut j = job("127.0.0.1", port, "tls");
    j["username"] = json!("alice@x.org");
    j["password"] = json!(PW);
    // Self-signed: refused, with the fingerprint to pin.
    let (s, v) = call(&admin, &p, "POST", "/api/sync/test", j.clone()).await;
    assert_eq!((s, v["ok"].as_bool()), (200, Some(false)), "{v}");
    let fp = v["fingerprint"].as_str().unwrap().to_owned();
    assert_eq!(fp, rexmail_sync::fingerprint_of(cert.as_ref()));
    j["fingerprint"] = json!(fp);
    let (s, v) = call(&admin, &p, "POST", "/api/sync/test", j.clone()).await;
    assert_eq!((s, v["ok"].as_bool()), (200, Some(true)), "{v}");
    let trash = v["folders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["remote"] == "Trash")
        .unwrap();
    assert_eq!(trash["local"], Value::Null, "excluded");
    j["password"] = json!("wrong");
    let (_, v) = call(&admin, &p, "POST", "/api/sync/test", j).await;
    assert_eq!(v["ok"], json!(false));
    assert!(!v.to_string().contains("\"wrong\""));
}

async fn wait_idle(c: &reqwest::Client, p: &Panel) -> Value {
    for _ in 0..200 {
        let (_, v) = call(c, p, "GET", "/api/backup", json!(null)).await;
        if v["activity"].is_null() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the backup never ended");
}

#[tokio::test]
async fn backups_through_the_panel() {
    let p = start().await;
    let alice = signed_in(&p, "alice").await;
    let admin = signed_in(&p, "admin").await;
    let (s, _) = call(&alice, &p, "GET", "/api/backup", json!(null)).await;
    assert_eq!(s, 403, "admins only");

    let folder = tempfile::tempdir().unwrap();
    let (s, v) = call(
        &admin,
        &p,
        "POST",
        "/api/backup/targets",
        json!({ "name": "disk", "kind": "local", "path": folder.path() }),
    )
    .await;
    assert_eq!((s, &v["test_error"]), (200, &Value::Null), "{v}");
    let target = v["target"]["id"].as_i64().unwrap();
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/backup/targets",
        json!({ "name": "bad", "kind": "local", "path": "relative/path" }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, _) = call(&admin, &p, "POST", "/api/backup/targets", json!({
        "name": "plain http", "kind": "s3", "endpoint": "http://s3.example.com", "region": "us-east-1",
        "bucket": "b-1", "access_key": "a", "secret_key": "s"
    }))
    .await;
    assert_eq!(s, 400, "storage must use https");

    // A passphrase first; it is shown once.
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/backup/run",
        json!({ "target_id": target, "scope": "server" }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, v) = call(&admin, &p, "POST", "/api/backup/passphrase", json!({})).await;
    assert_eq!(s, 200);
    let pass = v["passphrase"].as_str().unwrap().to_owned();
    assert_eq!(pass.len(), 35);
    let (s, _) = call(&admin, &p, "POST", "/api/backup/passphrase", json!({})).await;
    assert_eq!(s, 409);
    let (_, v) = call(&admin, &p, "GET", "/api/backup", json!(null)).await;
    assert_eq!(v["passphrase_set"], json!(true));
    assert!(!v.to_string().contains(&pass));

    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/backup/run",
        json!({ "target_id": target, "scope": "server" }),
    )
    .await;
    assert_eq!(s, 200);
    let v = wait_idle(&admin, &p).await;
    assert_eq!(v["runs"][0]["status"], json!("ok"), "{v}");
    let archive = v["archives"][0].clone();
    let id = archive["id"].as_str().unwrap().to_owned();
    assert_eq!(archive["kind"], json!("full"));

    // Download: the encrypted file itself.
    let res = admin
        .get(format!("{}/api/backup/archives/{id}/download", p.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert!(
        res.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .contains(".rxb")
    );
    let bytes = res.bytes().await.unwrap();
    assert!(bytes.starts_with(b"RXMBAK"));
    let res = alice
        .get(format!("{}/api/backup/archives/{id}/download", p.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 403);

    let (s, _) = call(
        &admin,
        &p,
        "POST",
        &format!("/api/backup/archives/{id}/verify"),
        json!({}),
    )
    .await;
    assert_eq!(s, 200);
    let v = wait_idle(&admin, &p).await;
    assert_eq!(
        (
            v["runs"][0]["action"].as_str(),
            v["runs"][0]["status"].as_str()
        ),
        (Some("verify"), Some("ok")),
        "{v}"
    );

    // A whole server isn't restored from the panel; one mailbox is.
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        &format!("/api/backup/archives/{id}/restore"),
        json!({ "mode": "new" }),
    )
    .await;
    assert_eq!(s, 400);
    p.store.delete_account("alice@x.org").unwrap();
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        &format!("/api/backup/archives/{id}/restore"),
        json!({ "mode": "new", "accounts": ["alice@x.org"] }),
    )
    .await;
    assert_eq!(s, 200);
    let v = wait_idle(&admin, &p).await;
    assert_eq!(v["runs"][0]["status"], json!("ok"), "{v}");
    let a = p.store.account_by_address("alice@x.org").unwrap().unwrap();
    let inbox = p.store.mailbox(a.id, "INBOX").unwrap().unwrap();
    assert_eq!(p.store.messages(inbox.id).unwrap().len(), 3);
    // Alice can sign in again with her password, as before.
    signed_in(&p, "alice").await;

    let (s, v) = call(&admin, &p, "POST", "/api/backup/schedules", json!({
        "target_id": target, "scope": "domain:x.org", "every": "weekly", "at_minute": 90, "weekday": 6, "keep": 4
    }))
    .await;
    assert_eq!(s, 200, "{v}");
    assert!(v["next_run_at"].as_i64().unwrap() > rexmail_store::now());
    let (s, _) = call(&admin, &p, "POST", "/api/backup/schedules", json!({
        "target_id": target, "scope": "domain:nope.org", "every": "daily", "at_minute": 90, "keep": 4
    }))
    .await;
    assert_eq!(s, 404);

    let (s, _) = call(
        &admin,
        &p,
        "DELETE",
        &format!("/api/backup/archives/{id}"),
        json!({}),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 0);
}

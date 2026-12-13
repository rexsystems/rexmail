//! The API description has to match the server: every operation in it
//! exists, takes API keys and asks for the scope it says.

use rexmail_store::{Role, Scope, Store};
use serde_json::Value;
use std::{collections::BTreeSet, sync::Arc, time::Duration};

async fn start() -> (String, Store, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("x.org").unwrap();
    let hash = rexmail_auth::hash_password("admin password 1").unwrap();
    let admin = store.create_account("admin@x.org", &hash).unwrap().id;
    store.set_role(admin, Role::Admin).unwrap();
    for (secret, scope) in [
        ("rxk_send", Scope::Send),
        ("rxk_read", Scope::Read),
        ("rxk_write", Scope::Write),
    ] {
        store
            .add_api_key(admin, secret, secret, &[scope], &[], 0)
            .unwrap();
    }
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
    (url, store, dir)
}

#[tokio::test]
async fn the_description_matches_the_server() {
    let (url, _store, _dir) = start().await;
    let c = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .build()
        .unwrap();
    let spec: Value = c
        .get(format!("{url}/api/openapi.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut ids = BTreeSet::new();
    for (path, ops) in spec["paths"].as_object().unwrap() {
        for (method, op) in ops.as_object().unwrap() {
            let name = format!("{method} {path}");
            assert!(ids.insert(op["operationId"].as_str().unwrap()), "{name}");
            let mut real = path.clone();
            for p in op["parameters"].as_array().into_iter().flatten() {
                let n = format!("{{{}}}", p["name"].as_str().unwrap());
                if p["in"] == "path" {
                    assert!(real.contains(&n), "{name}");
                    real = real.replace(&n, "1");
                }
            }
            assert!(!real.contains('{'), "{name}: a path parameter isn't listed");
            let ask = async |key: &str| {
                let m = reqwest::Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
                let res = c
                    .request(m, format!("{url}/api{real}"))
                    .bearer_auth(key)
                    .send()
                    .await
                    .unwrap();
                let status = res.status().as_u16();
                (status, res.text().await.unwrap())
            };
            let scope = op["x-scope"].as_str().unwrap();
            let wrong = match scope {
                "send" => "rxk_write",
                "read" => "rxk_send",
                "write" => "rxk_read",
                s => panic!("{name}: no scope {s}"),
            };
            let (status, body) = ask(wrong).await;
            assert_eq!(status, 403, "{name}: {body}");
            assert!(
                body.contains(&format!("doesn't have the {scope} scope")),
                "{name}: {body}"
            );
            // Lists that need nothing else answer.
            if scope == "read" && !path.contains('{') {
                let (status, body) = ask("rxk_read").await;
                // Backups and imports aren't running in this test.
                assert!(matches!(status, 200 | 503), "{name}: {status} {body}");
            }
        }
    }
    assert!(ids.len() > 70);
}

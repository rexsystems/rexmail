//! BIMI logos over the panel API and the public logo address.

use rexmail_store::{Role, Store};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

struct Panel {
    url: String,
    store: Store,
    _dir: tempfile::TempDir,
}

const PASSWORD: &str = "a long password 1";

const LOGO: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 10 10"><title>X Org</title><rect width="10" height="10" fill="#246"/></svg>"##;

async fn start() -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let hash = rexmail_auth::hash_password(PASSWORD).unwrap();
    for d in ["x.org", "y.org"] {
        store.add_domain(d).unwrap();
    }
    let admin = store.create_account("admin@x.org", &hash).unwrap().id;
    store.set_role(admin, Role::Admin).unwrap();
    let dana = store.create_account("dana@y.org", &hash).unwrap().id;
    store.set_managed_domains(dana, &["y.org".into()]).unwrap();
    store.create_account("bob@y.org", &hash).unwrap();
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

async fn signed_in(p: &Panel, address: &str) -> reqwest::Client {
    let c = client();
    let (s, v) = call(
        &c,
        p,
        "POST",
        "/api/auth/login",
        json!({ "address": address, "password": PASSWORD }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    c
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

#[tokio::test]
async fn logos_are_uploaded_checked_and_served() {
    let p = start().await;
    let admin = signed_in(&p, "admin@x.org").await;
    let path = "/api/domains/x.org/bimi";

    let (s, v) = call(&admin, &p, "GET", path, json!(null)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!((&v["logo"], &v["record"]), (&Value::Null, &Value::Null));

    // Unsafe or unfit logos are refused and nothing is kept.
    for bad in [
        LOGO.replace("<rect ", "<script>alert(1)</script><rect "),
        LOGO.replace("<rect ", "<rect onload=\"alert(1)\" "),
        LOGO.replace("<title>X Org</title>", ""),
        LOGO.replace(
            "<rect ",
            "<image href=\"https://evil.example/a.png\"/><rect ",
        ),
        format!("{LOGO}<!-- {} -->", "x".repeat(33 * 1024)),
        "<html></html>".to_owned(),
    ] {
        let (s, v) = call(&admin, &p, "PUT", path, json!({ "logo_svg": bad })).await;
        assert!(s == 400 || s == 413, "{s} {v}");
    }
    assert!(p.store.bimi("x.org").unwrap().is_none());
    let (s, _) = call(
        &admin,
        &p,
        "PUT",
        path,
        json!({ "logo_svg": LOGO, "logo_url": "https://cdn.x.org/l.svg" }),
    )
    .await;
    assert_eq!(s, 400);

    let (s, v) = call(&admin, &p, "PUT", path, json!({ "logo_svg": LOGO })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["logo"], "uploaded");
    assert_eq!(v["warnings"], json!([]));
    let logo_url = format!("{}/.well-known/bimi/x.org.svg", p.url);
    assert_eq!(v["logo_url"], logo_url);
    assert_eq!(v["record"]["name"], "default._bimi.x.org");
    assert_eq!(v["record"]["content"], format!("v=BIMI1; l={logo_url}; a="));

    // Anyone can fetch it, as an image that can't run anything.
    let res = client().get(&logo_url).send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let h = res.headers();
    assert_eq!(h["content-type"], "image/svg+xml");
    assert!(
        h["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("sandbox")
    );
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(res.text().await.unwrap(), LOGO);
    for missing in ["y.org.svg", "x.org", "%2e%2e%2fx.org.svg"] {
        let res = client()
            .get(format!("{}/.well-known/bimi/{missing}", p.url))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 404, "{missing}");
    }

    // A certificate is added and the logo kept.
    let (s, v) = call(
        &admin,
        &p,
        "PUT",
        path,
        json!({ "vmc_url": "https://cdn.x.org/vmc.pem" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["logo"], "uploaded");
    assert!(
        v["record"]["content"]
            .as_str()
            .unwrap()
            .ends_with("; a=https://cdn.x.org/vmc.pem")
    );
    let (s, _) = call(
        &admin,
        &p,
        "PUT",
        path,
        json!({ "vmc_url": "http://cdn.x.org/vmc.pem" }),
    )
    .await;
    assert_eq!(s, 400);

    // A logo elsewhere replaces the uploaded one, which is no longer served.
    let (s, v) = call(
        &admin,
        &p,
        "PUT",
        path,
        json!({ "logo_url": "https://cdn.x.org/l.svg" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["logo"], "url");
    assert_eq!(
        v["record"]["content"],
        "v=BIMI1; l=https://cdn.x.org/l.svg; a=https://cdn.x.org/vmc.pem"
    );
    let res = client().get(&logo_url).send().await.unwrap();
    assert_eq!(res.status().as_u16(), 404);
    for bad in ["http://cdn.x.org/l.svg", "https://cdn.x.org/a;b.svg"] {
        let (s, _) = call(&admin, &p, "PUT", path, json!({ "logo_url": bad })).await;
        assert_eq!(s, 400, "{bad}");
    }

    let (s, v) = call(&admin, &p, "DELETE", path, json!(null)).await;
    assert_eq!((s, &v["logo"]), (200, &Value::Null));
    assert!(p.store.bimi("x.org").unwrap().is_none());
    let audit = p.store.audit_log(20).unwrap();
    assert!(audit.iter().any(|e| e.action == "BIMI logo changed"));
    assert!(audit.iter().any(|e| e.action == "BIMI logo removed"));
}

#[tokio::test]
async fn domain_admins_set_only_their_logos() {
    let p = start().await;
    let dana = signed_in(&p, "dana@y.org").await;
    let bob = signed_in(&p, "bob@y.org").await;
    let (s, v) = call(
        &dana,
        &p,
        "PUT",
        "/api/domains/y.org/bimi",
        json!({ "logo_svg": LOGO }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    for (method, body) in [
        ("GET", json!(null)),
        ("PUT", json!({ "logo_svg": LOGO })),
        ("DELETE", json!(null)),
    ] {
        let (s, _) = call(&dana, &p, method, "/api/domains/x.org/bimi", body.clone()).await;
        assert_eq!(s, 404, "{method}");
        let (s, _) = call(&bob, &p, method, "/api/domains/y.org/bimi", body).await;
        assert_eq!(s, 403, "{method}");
    }
    assert!(p.store.bimi("x.org").unwrap().is_none());
    assert!(p.store.bimi("y.org").unwrap().is_some());
}

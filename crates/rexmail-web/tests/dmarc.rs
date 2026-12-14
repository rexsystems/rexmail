//! DMARC reports over the panel API: who may see and set what.

use rexmail_store::{DmarcAuth, DmarcReport, DmarcRow, Role, Store, now};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

struct Panel {
    url: String,
    store: Store,
    _dir: tempfile::TempDir,
}

const PASSWORD: &str = "a long password 1";

async fn start() -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let hash = rexmail_auth::hash_password(PASSWORD).unwrap();
    for d in ["x.org", "y.org"] {
        store.add_domain(d).unwrap();
    }
    let admin = store.create_account("admin@x.org", &hash).unwrap().id;
    store.set_role(admin, Role::Admin).unwrap();
    // Looks after y.org only.
    let dana = store.create_account("dana@y.org", &hash).unwrap().id;
    store.set_managed_domains(dana, &["y.org".into()]).unwrap();
    store.create_account("bob@y.org", &hash).unwrap();
    store.create_account("dmarc@x.org", &hash).unwrap();
    store.create_account("dmarc@y.org", &hash).unwrap();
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

async fn signed_in(p: &Panel, address: &str) -> reqwest::Client {
    let c = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .no_proxy()
        .build()
        .unwrap();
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

fn row(ip: &str, count: u64, dkim: &str, spf: &str) -> DmarcRow {
    DmarcRow {
        source_ip: ip.into(),
        count,
        disposition: if dkim == "pass" || spf == "pass" {
            "none".into()
        } else {
            "reject".into()
        },
        dkim: dkim.into(),
        spf: spf.into(),
        header_from: "x.org".into(),
        envelope_from: String::new(),
        reasons: vec![],
        auth: vec![DmarcAuth {
            method: "spf".into(),
            domain: "x.org".into(),
            detail: "mfrom".into(),
            result: spf.into(),
        }],
    }
}

fn report(domain: &str, id: &str, rows: Vec<DmarcRow>) -> DmarcReport {
    let t = now();
    DmarcReport {
        org_name: "google.com".into(),
        email: "noreply-dmarc-support@google.com".into(),
        report_id: id.into(),
        date_begin: t - 86_400,
        date_end: t - 60,
        policy_domain: domain.into(),
        p: "reject".into(),
        pct: Some(100),
        rows,
        ..Default::default()
    }
}

#[tokio::test]
async fn report_addresses_are_set_by_who_manages_the_domain() {
    let p = start().await;
    let admin = signed_in(&p, "admin@x.org").await;
    let dana = signed_in(&p, "dana@y.org").await;
    let bob = signed_in(&p, "bob@y.org").await;

    let (s, v) = call(&admin, &p, "GET", "/api/domains/x.org/dmarc", json!(null)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["report_address"], Value::Null);
    assert_eq!(v["keep_days"], 180);

    let (s, v) = call(
        &admin,
        &p,
        "PUT",
        "/api/domains/x.org/dmarc",
        json!({ "report_address": "DMARC@x.org" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["report_address"], "dmarc@x.org");
    assert_eq!(v["rua"], "mailto:dmarc@x.org");
    assert_eq!(v["authorization_record"], Value::Null);
    // An address nobody has is refused.
    let (s, _) = call(
        &admin,
        &p,
        "PUT",
        "/api/domains/x.org/dmarc",
        json!({ "report_address": "nobody@x.org" }),
    )
    .await;
    assert_eq!(s, 400);

    // Another domain's address needs that domain's leave in DNS.
    let (s, v) = call(
        &admin,
        &p,
        "PUT",
        "/api/domains/y.org/dmarc",
        json!({ "report_address": "dmarc@x.org" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        v["authorization_record"]["name"],
        "y.org._report._dmarc.x.org"
    );

    // Dana sets her own domain, with an address in it, and nothing else.
    let (s, v) = call(
        &dana,
        &p,
        "PUT",
        "/api/domains/y.org/dmarc",
        json!({ "report_address": "dmarc@y.org" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, _) = call(
        &dana,
        &p,
        "PUT",
        "/api/domains/y.org/dmarc",
        json!({ "report_address": "dmarc@x.org" }),
    )
    .await;
    assert_eq!(s, 400, "not an address in a domain she looks after");
    for (method, body) in [
        ("GET", json!(null)),
        ("PUT", json!({ "report_address": "" })),
    ] {
        let (s, _) = call(&dana, &p, method, "/api/domains/x.org/dmarc", body).await;
        assert_eq!(s, 404, "{method}");
    }
    assert_eq!(
        p.store.dmarc_report_address("x.org").unwrap().as_deref(),
        Some("dmarc@x.org")
    );

    // People who manage nothing get nothing.
    let (s, _) = call(&bob, &p, "GET", "/api/domains/y.org/dmarc", json!(null)).await;
    assert_eq!(s, 403);

    // Clearing it.
    let (s, v) = call(
        &dana,
        &p,
        "PUT",
        "/api/domains/y.org/dmarc",
        json!({ "report_address": null }),
    )
    .await;
    assert_eq!((s, &v["report_address"]), (200, &Value::Null));
    assert!(
        p.store
            .audit_log(20)
            .unwrap()
            .iter()
            .any(|e| e.action == "DMARC report address changed")
    );
}

#[tokio::test]
async fn domain_admins_see_only_their_reports() {
    let p = start().await;
    p.store
        .add_dmarc_report(
            "x.org",
            &report(
                "x.org",
                "1",
                vec![
                    row("203.0.113.25", 90, "pass", "pass"),
                    row("198.51.100.77", 10, "fail", "fail"),
                ],
            ),
        )
        .unwrap();
    p.store
        .add_dmarc_report(
            "y.org",
            &report("y.org", "2", vec![row("192.0.2.1", 4, "pass", "fail")]),
        )
        .unwrap();
    let admin = signed_in(&p, "admin@x.org").await;
    let dana = signed_in(&p, "dana@y.org").await;
    let bob = signed_in(&p, "bob@y.org").await;

    let (s, v) = call(&admin, &p, "GET", "/api/dmarc/summary", json!(null)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (v["reports"].as_u64(), v["messages"].as_u64()),
        (Some(2), Some(104))
    );

    let (s, v) = call(
        &admin,
        &p,
        "GET",
        "/api/dmarc/summary?domain=x.org",
        json!(null),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["messages"], 100);
    assert_eq!(v["dmarc_pass"], 90);
    assert_eq!(v["dmarc_rate"], 0.9);
    assert_eq!(v["rejected"], 10);
    assert_eq!(v["sources"][1]["source_ip"], "198.51.100.77");
    assert_eq!(v["sources"][1]["dmarc_fail"], 10);

    // A time before any report.
    let (_, v) = call(
        &admin,
        &p,
        "GET",
        "/api/dmarc/summary?since=1000&until=2000",
        json!(null),
    )
    .await;
    assert_eq!(
        (v["messages"].as_u64(), &v["dmarc_rate"]),
        (Some(0), &Value::Null)
    );
    let (s, _) = call(
        &admin,
        &p,
        "GET",
        "/api/dmarc/summary?since=2000&until=1000",
        json!(null),
    )
    .await;
    assert_eq!(s, 400);

    // Dana sees y.org alone, whether she asks for all or for x.org.
    let (s, v) = call(&dana, &p, "GET", "/api/dmarc/summary", json!(null)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["messages"], 4);
    let (_, v) = call(&dana, &p, "GET", "/api/dmarc/reports", json!(null)).await;
    let list = v["reports"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["domain"], "y.org");
    let (s, _) = call(
        &dana,
        &p,
        "GET",
        "/api/dmarc/summary?domain=x.org",
        json!(null),
    )
    .await;
    assert_eq!(s, 404);
    let (s, _) = call(
        &dana,
        &p,
        "GET",
        "/api/dmarc/reports?domain=x.org",
        json!(null),
    )
    .await;
    assert_eq!(s, 404);

    // One report with its rows, for whoever may see its domain.
    let (_, v) = call(
        &admin,
        &p,
        "GET",
        "/api/dmarc/reports?domain=x.org",
        json!(null),
    )
    .await;
    let id = v["reports"][0]["id"].as_i64().unwrap();
    assert_eq!(v["reports"][0]["failed"], 10);
    assert_eq!(v["reports"][0]["policy"]["p"], "reject");
    let path = format!("/api/dmarc/reports/{id}");
    let (s, v) = call(&admin, &p, "GET", &path, json!(null)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["rows"].as_array().unwrap().len(), 2);
    assert_eq!(v["rows"][1]["dmarc"], "fail");
    assert_eq!(v["rows"][1]["auth"][0]["detail"], "mfrom");
    assert_eq!(call(&dana, &p, "GET", &path, json!(null)).await.0, 404);
    assert_eq!(
        call(&admin, &p, "GET", "/api/dmarc/reports/99999", json!(null))
            .await
            .0,
        404
    );

    // Ordinary accounts get nothing.
    for path in ["/api/dmarc/summary", "/api/dmarc/reports", &path] {
        assert_eq!(
            call(&bob, &p, "GET", path, json!(null)).await.0,
            403,
            "{path}"
        );
    }
}

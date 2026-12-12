//! CalDAV and CardDAV on the panel's HTTPS port, and the panel's
//! calendars and contacts API.

use base64::Engine as _;
use rexmail_store::Store;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

const PASSWORD: &str = "ana password 1";

struct Server {
    url: String,
    _dir: tempfile::TempDir,
}

async fn start() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("example.com").unwrap();
    let hash = rexmail_auth::hash_password(PASSWORD).unwrap();
    store.create_account("ana@example.com", &hash).unwrap();
    store.create_account("mihai@example.com", &hash).unwrap();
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
    let mut ctx =
        rexmail_web::WebContext::new(store.clone(), auth.clone(), "mail.example.com", &url);
    ctx.live_cert = Some(live.clone());
    let dav = rexmail_dav::Dav::open(dir.path(), store, auth, Some(ctx.delivery.clone())).unwrap();
    ctx.dav = Some(Arc::new(dav));
    let app = rexmail_web::router(Arc::new(ctx));
    let tls = rexmail_web::https_config(rexmail_acme::HttpsCerts {
        live,
        challenges: None,
    })
    .unwrap();
    tokio::spawn(rexmail_web::serve_https(listener, tls, app));
    Server { url, _dir: dir }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .cookie_store(true)
        .no_proxy()
        .build()
        .unwrap()
}

fn basic(user: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{PASSWORD}"))
    )
}

async fn dav(
    c: &reqwest::Client,
    s: &Server,
    method: &str,
    path: &str,
    depth: Option<&str>,
    body: &str,
) -> (u16, String) {
    let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
    let mut req = c
        .request(m, format!("{}{path}", s.url))
        .header("authorization", basic("ana@example.com"))
        .body(body.to_owned());
    if let Some(d) = depth {
        req = req.header("depth", d);
    }
    let res = req.send().await.unwrap();
    let status = res.status().as_u16();
    (status, res.text().await.unwrap())
}

async fn api(
    c: &reqwest::Client,
    s: &Server,
    method: &str,
    path: &str,
    body: Value,
) -> (u16, Value) {
    let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
    let mut req = c.request(m.clone(), format!("{}/api{path}", s.url));
    if m != reqwest::Method::GET {
        req = req.header("x-rexmail", "1").json(&body);
    }
    let res = req.send().await.unwrap();
    let status = res.status().as_u16();
    (status, res.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn caldav_over_https() {
    let s = start().await;
    let c = client();
    let res = c
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            format!("{}/.well-known/carddav", s.url),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 308);
    assert_eq!(res.headers()["location"], "/dav/");

    // Some clients start at the root.
    let (code, body) = dav(
        &c,
        &s,
        "PROPFIND",
        "/",
        Some("0"),
        r#"<d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>"#,
    )
    .await;
    assert_eq!(code, 207);
    assert!(body.contains("/dav/principals/ana@example.com/"), "{body}");
    // The panel's pages are still at the root for browsers.
    let res = c.get(format!("{}/", s.url)).send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert!(
        res.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );

    let ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20261212T100000Z\r\nDTEND:20261212T110000Z\r\nSUMMARY:Hello\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let (code, _) = dav(
        &c,
        &s,
        "PUT",
        "/dav/calendars/ana@example.com/default/e1.ics",
        None,
        ev,
    )
    .await;
    assert_eq!(code, 201);
    let res = c
        .get(format!(
            "{}/dav/calendars/ana@example.com/default/e1.ics",
            s.url
        ))
        .header("authorization", basic("ana@example.com"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    assert!(
        res.headers()["dav"]
            .to_str()
            .unwrap()
            .contains("calendar-access")
    );
    assert!(res.headers().contains_key("content-security-policy"));
    assert_eq!(res.text().await.unwrap(), ev);
}

#[tokio::test]
async fn panel_calendars_and_sharing() {
    let s = start().await;
    let ana = client();
    let (code, _) = api(&ana, &s, "GET", "/dav/collections", Value::Null).await;
    assert_eq!(code, 401);
    let (code, _) = api(
        &ana,
        &s,
        "POST",
        "/auth/login",
        json!({"address": "ana@example.com", "password": PASSWORD}),
    )
    .await;
    assert_eq!(code, 200);
    let (code, v) = api(&ana, &s, "GET", "/dav/collections", Value::Null).await;
    assert_eq!(code, 200);
    assert!(v["server"].as_str().unwrap().ends_with("/dav/"));
    let list = v["collections"].as_array().unwrap();
    assert_eq!(
        list.len(),
        2,
        "a calendar and an address book to start: {v}"
    );

    let (code, cal) = api(
        &ana,
        &s,
        "POST",
        "/dav/collections",
        json!({"kind": "calendar", "name": "Family trips", "color": "#ff0000"}),
    )
    .await;
    assert_eq!(code, 200, "{cal}");
    assert_eq!(cal["path"], "/dav/calendars/ana@example.com/family-trips/");
    let id = cal["id"].as_i64().unwrap();
    let (code, _) = api(
        &ana,
        &s,
        "POST",
        "/dav/collections",
        json!({"kind": "calendar", "name": "x", "color": "red"}),
    )
    .await;
    assert_eq!(code, 400);
    let (code, v) = api(
        &ana,
        &s,
        "PATCH",
        &format!("/dav/collections/{id}"),
        json!({"name": "Trips"}),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(v["name"], "Trips");

    let (code, v) = api(
        &ana,
        &s,
        "POST",
        &format!("/dav/collections/{id}/shares"),
        json!({"address": "mihai@example.com", "writable": true}),
    )
    .await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["shares"][0]["address"], "mihai@example.com");
    let (code, _) = api(
        &ana,
        &s,
        "POST",
        &format!("/dav/collections/{id}/shares"),
        json!({"address": "nobody@example.com"}),
    )
    .await;
    assert_eq!(code, 400);

    // Mihai sees it, can't change or share it, and can leave it.
    let mihai = client();
    api(
        &mihai,
        &s,
        "POST",
        "/auth/login",
        json!({"address": "mihai@example.com", "password": PASSWORD}),
    )
    .await;
    let (_, v) = api(&mihai, &s, "GET", "/dav/collections", Value::Null).await;
    let shared = v["collections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"].as_i64() == Some(id))
        .cloned()
        .unwrap();
    assert_eq!(shared["shared_by"], "ana@example.com");
    assert_eq!(
        shared["path"],
        format!("/dav/calendars/mihai@example.com/shared-{id}/")
    );
    let (code, _) = api(
        &mihai,
        &s,
        "PATCH",
        &format!("/dav/collections/{id}"),
        json!({"name": "Mine"}),
    )
    .await;
    assert_eq!(code, 404);
    let (code, _) = api(
        &mihai,
        &s,
        "DELETE",
        &format!("/dav/collections/{id}"),
        Value::Null,
    )
    .await;
    assert_eq!(code, 404);
    let (code, _) = api(
        &mihai,
        &s,
        "POST",
        &format!("/dav/collections/{id}/shares"),
        json!({"address": "ana@example.com"}),
    )
    .await;
    assert_eq!(code, 404);
    let (code, _) = api(
        &mihai,
        &s,
        "DELETE",
        &format!("/dav/shared/{id}"),
        Value::Null,
    )
    .await;
    assert_eq!(code, 200);
    let (_, v) = api(&mihai, &s, "GET", "/dav/collections", Value::Null).await;
    assert!(!v.to_string().contains("shared-"));

    // Writes need the panel's header.
    let res = ana
        .delete(format!("{}/api/dav/collections/{id}", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 403);
    let (code, _) = api(
        &ana,
        &s,
        "DELETE",
        &format!("/dav/collections/{id}"),
        Value::Null,
    )
    .await;
    assert_eq!(code, 200);
}

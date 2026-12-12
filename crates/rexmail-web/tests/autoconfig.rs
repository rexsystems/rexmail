//! Settings for mail apps over real HTTPS: Thunderbird's file, Outlook's
//! answers, the Apple profile, and the plain HTTP address that leads there.

use rexmail_autoconfig::autodiscover::OUTLOOK_SCHEMA;
use rexmail_dav::xml::{self, Element};
use rexmail_store::Store;
use serde_json::json;
use std::{sync::Arc, time::Duration};

const PASSWORD: &str = "ana password 1";

struct Server {
    url: String,
    http: String,
    _dir: tempfile::TempDir,
}

async fn start() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("example.com").unwrap();
    store
        .add_alias_domain("alias.example.org", "example.com")
        .unwrap();
    let hash = rexmail_auth::hash_password(PASSWORD).unwrap();
    let ana = store.create_account("ana@example.com", &hash).unwrap();
    store.set_display_name(ana.id, "Ana & co").unwrap();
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
    let mut ctx = rexmail_web::WebContext::new(store, auth, "mail.example.com", &url);
    ctx.services =
        rexmail_autoconfig::Services::standard("mail.example.com", "https://mail.example.com");
    let app = rexmail_web::router(Arc::new(ctx));
    let tls = rexmail_web::https_config(rexmail_acme::HttpsCerts {
        live,
        challenges: None,
    })
    .unwrap();
    tokio::spawn(rexmail_web::serve_https(listener, tls, app));
    let plain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http = format!("http://{}", plain.local_addr().unwrap());
    tokio::spawn(rexmail_web::http_redirect(plain, url.clone()));
    Server {
        url,
        http,
        _dir: dir,
    }
}

fn client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .no_proxy()
}

fn outlook(address: &str, schema: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\">\
         <Request><EMailAddress>{address}</EMailAddress>\
         <AcceptableResponseSchema>{schema}</AcceptableResponseSchema></Request></Autodiscover>"
    )
}

/// The first element with this name, however deep.
fn find<'a>(e: &'a Element, name: &str) -> Option<&'a Element> {
    if e.name == name {
        return Some(e);
    }
    e.children.iter().find_map(|c| find(c, name))
}

#[tokio::test]
async fn thunderbird_finds_the_domain_in_the_address_or_the_host() {
    let s = start().await;
    let c = client().build().unwrap();
    let get = |path: &str, host: &str| {
        c.get(format!("{}{path}", s.url))
            .header("host", host.to_owned())
            .send()
    };
    for (path, host) in [
        (
            "/mail/config-v1.1.xml?emailaddress=ana%40Example.com",
            "mail.example.com",
        ),
        ("/mail/config-v1.1.xml", "autoconfig.example.com"),
        (
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            "example.com:443",
        ),
    ] {
        let res = get(path, host).await.unwrap();
        assert_eq!(res.status(), 200, "{path} {host}");
        assert_eq!(res.headers()["content-type"], "text/xml; charset=utf-8");
        let root = xml::parse(&res.text().await.unwrap()).unwrap();
        assert_eq!(find(&root, "domain").unwrap().text, "example.com");
        assert_eq!(find(&root, "port").unwrap().text, "993");
    }
    for (path, host) in [
        (
            "/mail/config-v1.1.xml?emailaddress=x@example.net",
            "mail.example.com",
        ),
        ("/mail/config-v1.1.xml?emailaddress=nonsense", "example.com"),
        ("/mail/config-v1.1.xml", "autoconfig.example.net"),
    ] {
        assert_eq!(get(path, host).await.unwrap().status(), 404, "{path}");
    }
}

#[tokio::test]
async fn unknown_addresses_look_like_known_ones() {
    let s = start().await;
    let c = client().build().unwrap();
    let mut answers = Vec::new();
    for who in ["ana", "zoe"] {
        let file = c
            .get(format!(
                "{}/mail/config-v1.1.xml?emailaddress={who}@example.com",
                s.url
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let outlook = c
            .post(format!("{}/autodiscover/autodiscover.xml", s.url))
            .body(outlook(&format!("{who}@example.com"), OUTLOOK_SCHEMA))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        answers.push((file, outlook.replace(who, "")));
    }
    assert_eq!(answers[0], answers[1]);
}

#[tokio::test]
async fn outlook_gets_settings_or_an_error_code() {
    let s = start().await;
    let c = client().build().unwrap();
    let ask = async |path: &str, body: String| {
        let res = c
            .post(format!("{}{path}", s.url))
            .header("content-type", "text/xml")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        xml::parse(&res.text().await.unwrap()).unwrap()
    };
    for path in [
        "/autodiscover/autodiscover.xml",
        "/Autodiscover/Autodiscover.xml",
        "/AutoDiscover/AutoDiscover.xml",
    ] {
        let root = ask(path, outlook("Ana@example.com", OUTLOOK_SCHEMA)).await;
        assert_eq!(find(&root, "LoginName").unwrap().text, "ana@example.com");
        assert_eq!(find(&root, "Server").unwrap().text, "mail.example.com");
    }
    let phone = "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006";
    for (body, code) in [
        (outlook("x@example.net", OUTLOOK_SCHEMA), "500"),
        (outlook("not an address", OUTLOOK_SCHEMA), "600"),
        (outlook("a&lt;b@example.com", OUTLOOK_SCHEMA), "600"),
        (outlook("ana@example.com", phone), "601"),
        ("junk".to_owned(), "600"),
        (
            "<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a>&x;</a>".to_owned(),
            "600",
        ),
    ] {
        let root = ask("/autodiscover/autodiscover.xml", body.clone()).await;
        assert_eq!(find(&root, "ErrorCode").unwrap().text, code, "{body}");
    }
    let res = c
        .post(format!("{}/autodiscover/autodiscover.xml", s.url))
        .body("x".repeat(20_000))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 413);
}

#[tokio::test]
async fn plain_http_leads_to_the_settings() {
    let s = start().await;
    // Thunderbird asks autoconfig.<domain>, which the certificate doesn't
    // name, so it has to be able to start over HTTP.
    let res = client()
        .build()
        .unwrap()
        .get(format!(
            "{}/mail/config-v1.1.xml?emailaddress=ana@example.com",
            s.http
        ))
        .header("host", "autoconfig.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.url().scheme(), "https");

    let c = client()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for (path, status) in [("/Autodiscover/Autodiscover.xml", 302), ("/mail", 308)] {
        let res = c.get(format!("{}{path}", s.http)).send().await.unwrap();
        assert_eq!(res.status(), status, "{path}");
        assert_eq!(
            res.headers()["location"].to_str().unwrap(),
            format!("{}{path}", s.url)
        );
    }
}

#[tokio::test]
async fn apple_profile_is_for_the_signed_in_person() {
    let s = start().await;
    let c = client().build().unwrap();
    let url = format!("{}/api/me/apple-profile", s.url);
    assert_eq!(c.get(&url).send().await.unwrap().status(), 401);
    let res = c
        .post(format!("{}/api/auth/login", s.url))
        .header("x-rexmail", "1")
        .json(&json!({ "address": "ana@example.com", "password": PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let res = c.get(&url).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers()["content-type"],
        "application/x-apple-aspen-config"
    );
    let cd = res.headers()["content-disposition"].to_str().unwrap();
    assert!(cd.contains(".mobileconfig"), "{cd}");
    let text = res.text().await.unwrap();
    assert!(text.contains("<string>ana@example.com</string>"));
    assert!(text.contains("<string>Ana &amp; co</string>"));
    assert!(!text.contains(PASSWORD));
}

#[tokio::test]
async fn alias_domains_get_the_name_that_can_sign_in() {
    let s = start().await;
    let c = client().build().unwrap();
    let file = c
        .get(format!("{}/mail/config-v1.1.xml", s.url))
        .header("host", "autoconfig.alias.example.org")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let root = xml::parse(&file).unwrap();
    assert_eq!(
        find(&root, "username").unwrap().text,
        "%EMAILLOCALPART%@example.com"
    );
    let answer = c
        .post(format!("{}/autodiscover/autodiscover.xml", s.url))
        .body(outlook("ana@alias.example.org", OUTLOOK_SCHEMA))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let root = xml::parse(&answer).unwrap();
    assert_eq!(find(&root, "LoginName").unwrap().text, "ana@example.com");
}

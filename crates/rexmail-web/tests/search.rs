//! The panel's search: it finds mail, contacts, events and what admins
//! manage, and nothing its user couldn't open anyway.

use rexmail_store::{Role, Store};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

const PASSWORD: &str = "long password 1";

struct Panel {
    url: String,
    store: Store,
    _dir: tempfile::TempDir,
}

async fn start() -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("x.org").unwrap();
    store.add_domain("y.org").unwrap();
    let hash = rexmail_auth::hash_password(PASSWORD).unwrap();
    for a in ["admin@x.org", "bob@x.org", "carol@y.org", "dana@y.org"] {
        store.create_account(a, &hash).unwrap();
    }
    let admin = store.account_by_address("admin@x.org").unwrap().unwrap().id;
    store.set_role(admin, Role::Admin).unwrap();
    let bob = store.account_by_address("bob@x.org").unwrap().unwrap().id;
    store
        .set_managed_domains(bob, &["x.org".to_owned()])
        .unwrap();
    store.add_alias("office@x.org", "bob@x.org").unwrap();
    store.add_alias("office@y.org", "dana@y.org").unwrap();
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
    let mut ctx = rexmail_web::WebContext::new(store.clone(), auth.clone(), "mail.x.org", &url);
    let dav = rexmail_dav::Dav::open(dir.path(), store.clone(), auth, Some(ctx.delivery.clone()))
        .unwrap();
    ctx.dav = Some(Arc::new(dav));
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

async fn signed_in(p: &Panel, who: &str) -> reqwest::Client {
    let c = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .no_proxy()
        .build()
        .unwrap();
    let res = c
        .post(format!("{}/api/auth/login", p.url))
        .header("x-rexmail", "1")
        .json(&json!({ "address": who, "password": PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    c
}

async fn search(c: &reqwest::Client, p: &Panel, query: &[(&str, &str)]) -> (u16, Value) {
    let mut url = url::Url::parse(&format!("{}/api/search", p.url)).unwrap();
    url.query_pairs_mut().extend_pairs(query);
    let res = c.get(url).send().await.unwrap();
    (res.status().as_u16(), res.json().await.unwrap())
}

fn put_mail(p: &Panel, who: &str, folder: &str, subject: &str, at: i64) -> i64 {
    let id = p.store.account_by_address(who).unwrap().unwrap().id;
    let mailbox = match p.store.mailbox(id, folder).unwrap() {
        Some(m) => m,
        None => p.store.create_mailbox(id, folder).unwrap(),
    };
    let raw = format!("From: Eve <eve@z.org>\r\nTo: {who}\r\nSubject: {subject}\r\n\r\nhello\r\n");
    let blob = p.store.put_blob(raw.as_bytes()).unwrap();
    p.store
        .append(mailbox.id, &blob, raw.len() as u32, at, &[])
        .unwrap();
    mailbox.id
}

fn names(v: &Value, key: &str) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x[key].as_str().unwrap_or_default().to_owned())
        .collect()
}

#[tokio::test]
async fn finds_mail_in_every_folder() {
    let p = start().await;
    put_mail(&p, "carol@y.org", "INBOX", "Budget one", 100);
    put_mail(&p, "carol@y.org", "Work", "Budget two", 300);
    put_mail(&p, "dana@y.org", "INBOX", "Budget of dana", 200);
    let c = signed_in(&p, "carol@y.org").await;

    let (s, r) = search(&c, &p, &[("q", "budget from:eve")]).await;
    assert_eq!(s, 200);
    assert_eq!(r["messages_total"], 2);
    assert_eq!(
        names(&r["messages"], "subject"),
        ["Budget two", "Budget one"],
        "newest first, and never another person's mail"
    );
    assert_eq!(r["messages"][0]["folder"], "Work");
    let (_, r) = search(&c, &p, &[("q", "budget"), ("limit", "1")]).await;
    assert_eq!(r["messages"].as_array().unwrap().len(), 1);
    assert_eq!(r["messages_total"], 2);

    // A shared folder counts once it can be read.
    let id = |a| p.store.account_by_address(a).unwrap().unwrap().id;
    p.store
        .share_mailbox(id("dana@y.org"), "INBOX", "carol@y.org", "lr")
        .unwrap();
    let (_, r) = search(&c, &p, &[("q", "budget")]).await;
    assert_eq!(r["messages_total"], 3);
    assert_eq!(r["messages"][1]["owner"], "dana@y.org");

    assert_eq!(search(&c, &p, &[("q", "  ")]).await.0, 400);
    assert_eq!(search(&c, &p, &[("q", &"x".repeat(201))]).await.0, 400);
    assert_eq!(search(&c, &p, &[("q", "\"")]).await.0, 200);
}

#[tokio::test]
async fn shows_only_what_one_manages() {
    let p = start().await;
    let found = async |who: &str| {
        let c = signed_in(&p, who).await;
        let (s, r) = search(&c, &p, &[("q", "org"), ("limit", "50")]).await;
        assert_eq!(s, 200);
        (
            names(&r["accounts"], "address"),
            r["domains"].clone(),
            names(&r["aliases"], "address"),
        )
    };
    let (accounts, domains, aliases) = found("admin@x.org").await;
    assert_eq!(accounts.len(), 4);
    assert_eq!(domains, json!(["x.org", "y.org"]));
    assert_eq!(aliases, ["office@x.org", "office@y.org"]);

    // A domain admin: only their domain.
    let (accounts, domains, aliases) = found("bob@x.org").await;
    assert_eq!(accounts, ["admin@x.org", "bob@x.org"]);
    assert_eq!(domains, json!(["x.org"]));
    assert_eq!(aliases, ["office@x.org"]);

    // Anyone else: nothing.
    let (accounts, domains, aliases) = found("carol@y.org").await;
    assert!(accounts.is_empty() && aliases.is_empty());
    assert_eq!(domains, json!([]));

    // And nobody without signing in.
    let res = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
        .get(format!("{}/api/search?q=org", p.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 401);
}

#[tokio::test]
async fn finds_contacts_and_events() {
    let p = start().await;
    let c = signed_in(&p, "carol@y.org").await;
    // The folded line breaks "Ionescu" in two.
    let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c1\r\nFN:Maria Ione\r\n scu\r\nN:Ionescu;Maria;;;\r\n\
                ORG:Țara Books\\, Ltd\r\nEMAIL:maria@books.ro\r\nTEL:+40 700\r\nEND:VCARD\r\n";
    let event = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:t\r\nBEGIN:VEVENT\r\nUID:e1\r\n\
                 DTSTAMP:20260101T000000Z\r\nDTSTART:20260110T100000Z\r\nDTEND:20260110T110000Z\r\n\
                 RRULE:FREQ=WEEKLY\r\nSUMMARY:Dentist\r\nLOCATION:Main street 5\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let (_, r) = {
        let res = c
            .get(format!("{}/api/dav/collections", p.url))
            .send()
            .await
            .unwrap();
        (res.status(), res.json::<Value>().await.unwrap())
    };
    for (kind, name, ctype, body) in [
        ("addressbook", "c1.vcf", "text/vcard", card),
        ("calendar", "e1.ics", "text/calendar", event),
    ] {
        let path = r["collections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["kind"] == kind)
            .unwrap()["path"]
            .as_str()
            .unwrap()
            .to_owned();
        let res = c
            .put(format!("{}{path}{name}", p.url))
            .basic_auth("carol@y.org", Some(PASSWORD))
            .header("content-type", ctype)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 201, "{kind}");
    }
    for q in ["ionescu", "maria books.ro", "țara", "BOOKS, maria"] {
        let (_, r) = search(&c, &p, &[("q", q)]).await;
        assert_eq!(names(&r["contacts"], "name"), ["Maria Ionescu"], "{q}");
        assert_eq!(r["contacts"][0]["emails"][0], "maria@books.ro");
    }
    let (_, r) = search(&c, &p, &[("q", "dentist main")]).await;
    assert_eq!(r["events"][0]["title"], "Dentist");
    assert_eq!(r["events"][0]["starts"], 1_768_039_200);
    assert_eq!(r["events"][0]["repeats"], true);
    assert!(r["contacts"].as_array().unwrap().is_empty());
    // Words inside the format itself don't count.
    let (_, r) = search(&c, &p, &[("q", "vevent")]).await;
    assert!(r["events"].as_array().unwrap().is_empty());

    let other = signed_in(&p, "admin@x.org").await;
    let (_, r) = search(&other, &p, &[("q", "dentist")]).await;
    assert!(r["events"].as_array().unwrap().is_empty());
    let (_, r) = search(&other, &p, &[("q", "ionescu")]).await;
    assert!(r["contacts"].as_array().unwrap().is_empty());
}

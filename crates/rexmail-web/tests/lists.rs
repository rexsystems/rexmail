//! Mailing lists over the panel API and the public pages.

use rexmail_store::{Role, Store, SubscriberStatus};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

struct Panel {
    url: String,
    store: Store,
    ctx: Arc<rexmail_web::WebContext>,
    _dir: tempfile::TempDir,
}

const PASSWORD: &str = "a password 123";

async fn start() -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    for d in ["x.org", "y.org"] {
        store.add_domain(d).unwrap();
    }
    rexmail_mailauth::ensure_keys(&store, "x.org", 1_797_086_400).unwrap();
    let hash = rexmail_auth::hash_password(PASSWORD).unwrap();
    for a in ["ann@x.org", "bob@x.org", "dom@x.org", "admin@y.org"] {
        store.create_account(a, &hash).unwrap();
    }
    let id = |a: &str| store.account_by_address(a).unwrap().unwrap().id;
    store.set_role(id("admin@y.org"), Role::Admin).unwrap();
    store
        .set_managed_domains(id("dom@x.org"), &["x.org".into()])
        .unwrap();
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
    let ctx = Arc::new(rexmail_web::WebContext::new(
        store.clone(),
        auth,
        "mail.x.org",
        &url,
    ));
    let app = rexmail_web::router(ctx.clone());
    let tls = rexmail_web::https_config(rexmail_acme::HttpsCerts {
        live,
        challenges: None,
    })
    .unwrap();
    tokio::spawn(rexmail_web::serve_https(listener, tls, app));
    Panel {
        url,
        store,
        ctx,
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

/// A form post from another site: no panel header, no session.
async fn form(p: &Panel, path: &str, body: &str) -> (u16, String) {
    let res = client()
        .post(format!("{}{path}", p.url))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("origin", "https://elsewhere.example")
        .body(body.to_owned())
        .send()
        .await
        .unwrap();
    (res.status().as_u16(), res.text().await.unwrap())
}

async fn page(p: &Panel, path: &str) -> (u16, String) {
    let res = client()
        .get(format!("{}{path}", p.url))
        .send()
        .await
        .unwrap();
    (res.status().as_u16(), res.text().await.unwrap())
}

/// Messages waiting on the queue: recipient and decoded text.
fn queued(p: &Panel) -> Vec<(String, String, String)> {
    p.store
        .due(1000)
        .unwrap()
        .into_iter()
        .map(|q| {
            let raw = p.store.read_blob(&q.blob).unwrap();
            let m = mail_parser::MessageParser::default().parse(&raw).unwrap();
            let text = m.body_text(0).unwrap_or_default().into_owned();
            p.store.dequeue(q.id).unwrap();
            (
                q.recipient,
                String::from_utf8_lossy(&raw).into_owned(),
                text,
            )
        })
        .collect()
}

async fn make_list(p: &Panel, c: &reqwest::Client) -> i64 {
    let (s, v) = call(
        c,
        p,
        "POST",
        "/api/me/lists",
        json!({ "address": "news@x.org", "name": "X news", "footer": "From X." }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    v["list"]["id"].as_i64().unwrap()
}

#[tokio::test]
async fn only_owners_and_managers_reach_a_list() {
    let p = start().await;
    let ann = signed_in(&p, "ann@x.org").await;
    let id = make_list(&p, &ann).await;
    let (_, v) = call(&ann, &p, "GET", "/api/me/lists", json!(null)).await;
    assert_eq!(v["lists"][0]["address"], "news@x.org");
    assert_eq!(v["lists"][0]["double_opt_in"], true);

    // People make lists only in their own domain, never as postmaster@,
    // and never for someone else.
    for (body, want) in [
        (json!({ "address": "news@y.org" }), 400),
        (json!({ "address": "postmaster@x.org" }), 400),
        (json!({ "address": "news@x.org" }), 409),
        (json!({ "address": "ann@x.org" }), 409),
        (
            json!({ "address": "other@x.org", "owner": "bob@x.org" }),
            403,
        ),
    ] {
        let (s, v) = call(&ann, &p, "POST", "/api/me/lists", body.clone()).await;
        assert_eq!(s, want, "{body} {v}");
    }

    let bob = signed_in(&p, "bob@x.org").await;
    let (_, v) = call(&bob, &p, "GET", "/api/me/lists", json!(null)).await;
    assert_eq!(v["lists"], json!([]));
    let base = format!("/api/me/lists/{id}");
    for (m, path, body) in [
        ("GET", base.clone(), json!(null)),
        ("PATCH", base.clone(), json!({ "name": "mine" })),
        ("DELETE", base.clone(), json!(null)),
        ("GET", format!("{base}/subscribers"), json!(null)),
        (
            "POST",
            format!("{base}/subscribers"),
            json!({ "addresses": "a@y.org", "consent": true }),
        ),
        ("GET", format!("{base}/subscribers.csv"), json!(null)),
        ("GET", format!("{base}/campaigns"), json!(null)),
        (
            "POST",
            format!("{base}/campaigns"),
            json!({ "subject": "x", "text": "y" }),
        ),
        (
            "POST",
            format!("{base}/test"),
            json!({ "subject": "x", "text": "y" }),
        ),
    ] {
        let (s, _) = call(&bob, &p, m, &path, body).await;
        assert_eq!(s, 404, "{m} {path}");
    }
    assert_eq!(p.store.mailing_list(id).unwrap().unwrap().name, "X news");

    // The domain's admin and full admins can.
    for who in ["dom@x.org", "admin@y.org"] {
        let c = signed_in(&p, who).await;
        let (_, v) = call(&c, &p, "GET", "/api/me/lists", json!(null)).await;
        assert_eq!(v["lists"].as_array().unwrap().len(), 1, "{who}");
        let (s, _) = call(&c, &p, "PATCH", &base, json!({ "description": who })).await;
        assert_eq!(s, 200, "{who}");
    }
    // A domain admin can make a list for someone in their domain.
    let dom = signed_in(&p, "dom@x.org").await;
    let (s, v) = call(
        &dom,
        &p,
        "POST",
        "/api/me/lists",
        json!({ "address": "team@x.org", "owner": "bob@x.org" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["list"]["owner"], "bob@x.org");
    // Nothing without a session.
    let (s, _) = call(&client(), &p, "GET", "/api/me/lists", json!(null)).await;
    assert_eq!(s, 401);
}

#[tokio::test]
async fn managers_add_export_and_remove_subscribers() {
    let p = start().await;
    let ann = signed_in(&p, "ann@x.org").await;
    let id = make_list(&p, &ann).await;
    let path = format!("/api/me/lists/{id}/subscribers");
    let (s, _) = call(
        &ann,
        &p,
        "POST",
        &path,
        json!({ "addresses": "a@y.org", "consent": false }),
    )
    .await;
    assert_eq!(s, 400, "consent is needed");
    let (s, v) = call(
        &ann,
        &p,
        "POST",
        &path,
        json!({ "addresses": "a@y.org, <B@y.org>\n=c@y.org;not-an-address", "consent": true }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (v["added"].as_i64(), v["skipped"].as_i64()),
        (Some(3), Some(1))
    );
    let (_, v) = call(&ann, &p, "GET", &format!("{path}?q=b%40"), json!(null)).await;
    assert_eq!(v["subscribers"][0]["address"], "b@y.org");
    assert_eq!(v["subscribers"][0]["source"], "import");
    let sub = v["subscribers"][0]["id"].as_i64().unwrap();

    let res = ann
        .get(format!("{}/api/me/lists/{id}/subscribers.csv", p.url))
        .send()
        .await
        .unwrap();
    assert!(
        res.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/csv")
    );
    let csv = res.text().await.unwrap();
    assert!(csv.starts_with("address,status,"));
    assert!(csv.contains("\r\nb@y.org,confirmed,"));
    assert!(csv.contains("\r\n'=c@y.org,"), "no formulas: {csv}");

    let (s, _) = call(&ann, &p, "DELETE", &format!("{path}/{sub}"), json!(null)).await;
    assert_eq!(s, 200);
    assert!(p.store.subscriber(sub).unwrap().is_none());
}

#[tokio::test]
async fn people_subscribe_confirm_and_leave_without_a_login() {
    let p = start().await;
    let ann = signed_in(&p, "ann@x.org").await;
    let id = make_list(&p, &ann).await;

    let (s, page_html) = page(&p, "/lists/subscribe?list=news%40x.org").await;
    assert_eq!(s, 200);
    assert!(page_html.contains("action=\"/lists/subscribe\""));

    // The same answer whether the list exists, the address is new or the
    // request is a robot's.
    let (s, yes) = form(
        &p,
        "/lists/subscribe",
        "list=news%40x.org&email=Reader%40elsewhere.example",
    )
    .await;
    assert_eq!(s, 200);
    let (_, no_list) = form(
        &p,
        "/lists/subscribe",
        "list=nope%40x.org&email=r%40elsewhere.example",
    )
    .await;
    let (_, robot) = form(
        &p,
        "/lists/subscribe",
        "list=news%40x.org&email=bot%40elsewhere.example&website=spam",
    )
    .await;
    assert_eq!(yes, no_list);
    assert_eq!(yes, robot);
    // The work happens after the answer.
    let mut sub = None;
    for _ in 0..50 {
        sub = p
            .store
            .subscribers(id, "reader@", None, 10, 0)
            .unwrap()
            .pop();
        if sub.is_some() && !p.store.due(10).unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let sub = sub.unwrap();
    assert_eq!(sub.status, SubscriberStatus::Pending);
    assert!(
        p.store
            .subscribers(id, "bot@", None, 10, 0)
            .unwrap()
            .is_empty()
    );

    // The confirmation went through the queue, with a link.
    let q = queued(&p);
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].0, "reader@elsewhere.example");
    let link = q[0]
        .2
        .lines()
        .find(|l| l.contains("/lists/confirm?t="))
        .unwrap()
        .trim()
        .to_owned();
    let path = &link[link.find("/lists/").unwrap()..];
    // Opening the link only shows a button: scanners confirm nothing.
    let (s, html) = page(&p, path).await;
    assert_eq!(s, 200);
    assert!(html.contains("Yes, subscribe"));
    let status = |p: &Panel| p.store.subscriber(sub.id).unwrap().unwrap().status;
    assert_eq!(status(&p), SubscriberStatus::Pending);
    let token = path.split("t=").nth(1).unwrap();
    let (s, html) = form(&p, "/lists/confirm", &format!("t={token}")).await;
    assert_eq!(s, 200);
    assert!(html.contains("re subscribed</h1>"), "{html}");
    assert_eq!(status(&p), SubscriberStatus::Confirmed);
    // A changed token is refused, and an unsubscribe one can't confirm.
    let (s, _) = form(&p, "/lists/confirm", &format!("t={token}0")).await;
    assert_eq!(s, 404);

    // A post goes to the subscriber with their own one-click link.
    let (s, v) = call(
        &ann,
        &p,
        "POST",
        &format!("/api/me/lists/{id}/campaigns"),
        json!({ "subject": "First news", "text": "Hello readers", "html": "<p>Hello</p>" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["campaign"]["recipients"], 1);
    let ctx = p.ctx.clone();
    tokio::task::spawn_blocking(move || ctx.delivery.run_lists_once().unwrap())
        .await
        .unwrap();
    let q = queued(&p);
    assert_eq!(q.len(), 1);
    let raw = &q[0].1;
    assert!(raw.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"));
    let header = raw
        .lines()
        .find(|l| l.starts_with("List-Unsubscribe: <"))
        .unwrap();
    let url = header.split('<').nth(1).unwrap().split('>').next().unwrap();
    let path = &url[url.find("/lists/").unwrap()..];
    let (_, v) = call(
        &ann,
        &p,
        "GET",
        &format!("/api/me/lists/{id}/campaigns"),
        json!(null),
    )
    .await;
    assert_eq!(v["campaigns"][0]["status"], "sent");
    assert_eq!(v["campaigns"][0]["sent"], 1);

    // RFC 8058: the mail app posts to the link itself.
    let (s, html) = form(&p, path, "List-Unsubscribe=One-Click").await;
    assert_eq!(s, 200, "{html}");
    assert_eq!(status(&p), SubscriberStatus::Unsubscribed);
    let (s, _) = form(
        &p,
        "/lists/unsubscribe?t=1-00",
        "List-Unsubscribe=One-Click",
    )
    .await;
    assert_eq!(s, 404);
}

#[tokio::test]
async fn the_subscribe_form_is_rate_limited() {
    let p = start().await;
    let mut last = 0;
    for i in 0..11 {
        last = form(
            &p,
            "/lists/subscribe",
            &format!("list=news%40x.org&email=r{i}%40y.org"),
        )
        .await
        .0;
    }
    assert_eq!(last, 429);
}

#[tokio::test]
async fn posts_are_previewed_and_tested_first() {
    let p = start().await;
    let ann = signed_in(&p, "ann@x.org").await;
    let id = make_list(&p, &ann).await;
    let body = json!({
        "subject": "News",
        "text": "Plain words",
        "html": "<p onclick=\"x()\">Rich <b>words</b></p><script>alert(1)</script>",
    });
    let (s, v) = call(
        &ann,
        &p,
        "POST",
        &format!("/api/me/lists/{id}/preview"),
        body.clone(),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert!(v["text"].as_str().unwrap().contains("Plain words"));
    assert!(v["text"].as_str().unwrap().contains("From X."));
    let html = v["html"].as_str().unwrap();
    assert!(html.contains("<b>words</b>") && html.contains("Unsubscribe"));
    assert!(!html.contains("script") && !html.contains("onclick"));

    let (s, v) = call(&ann, &p, "POST", &format!("/api/me/lists/{id}/test"), body).await;
    assert_eq!(s, 200, "{v}");
    let ann_id = p.store.account_by_address("ann@x.org").unwrap().unwrap().id;
    let inbox = p.store.mailbox(ann_id, "INBOX").unwrap().unwrap();
    let msgs = p.store.messages(inbox.id).unwrap();
    assert_eq!(msgs.len(), 1);
    let raw = String::from_utf8(p.store.read_blob(&msgs[0].blob).unwrap()).unwrap();
    assert!(raw.contains("Subject: [Test] News"));
    assert!(raw.contains("List-Id: \"X news\" <news.x.org>"));

    // Nobody to send to yet, and bad posts, are refused.
    for body in [
        json!({ "subject": "News", "text": "x" }),
        json!({ "subject": "", "text": "x" }),
        json!({ "subject": "News", "text": " " }),
        json!({ "subject": "x".repeat(400), "text": "x" }),
    ] {
        let (s, _) = call(
            &ann,
            &p,
            "POST",
            &format!("/api/me/lists/{id}/campaigns"),
            body,
        )
        .await;
        assert_eq!(s, 400);
    }
}

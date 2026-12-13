//! Domain admins over the panel API: what they see and what they can't
//! touch.

use rexmail_store::{Role, Store};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

struct Panel {
    url: String,
    store: Store,
    bob: i64,
    _dir: tempfile::TempDir,
}

async fn start() -> Panel {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("x.org").unwrap();
    store.add_domain("y.org").unwrap();
    let admin = store
        .create_account(
            "admin@x.org",
            &rexmail_auth::hash_password("admin password 1").unwrap(),
        )
        .unwrap();
    store.set_role(admin.id, Role::Admin).unwrap();
    let pw = rexmail_auth::hash_password("long password 1").unwrap();
    let bob = store.create_account("bob@x.org", &pw).unwrap().id;
    store.create_account("dana@x.org", &pw).unwrap();
    store.create_account("carol@y.org", &pw).unwrap();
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
        bob,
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

fn id_of(list: &Value, address: &str) -> i64 {
    list.as_array()
        .unwrap()
        .iter()
        .find(|a| a["address"] == address)
        .map(|a| a["id"].as_i64().unwrap())
        .unwrap()
}

#[tokio::test]
async fn domain_admins_manage_only_their_domains() {
    let p = start().await;
    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let (_, all) = call(&admin, &p, "GET", "/api/accounts", json!(null)).await;
    let dana = id_of(&all, "dana@x.org");
    let admin_id = id_of(&all, "admin@x.org");
    let carol = id_of(&all, "carol@y.org");

    // Only for plain accounts, and only for domains that exist.
    let (s, _) = call(
        &admin,
        &p,
        "PUT",
        &format!("/api/accounts/{admin_id}/manages"),
        json!({ "domains": ["x.org"] }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, _) = call(
        &admin,
        &p,
        "PUT",
        &format!("/api/accounts/{dana}/manages"),
        json!({ "domains": ["z.example"] }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, v) = call(
        &admin,
        &p,
        "PUT",
        &format!("/api/accounts/{dana}/manages"),
        json!({ "domains": ["X.org."] }),
    )
    .await;
    assert_eq!((s, v["manages"].clone()), (200, json!(["x.org"])));

    let d = client();
    assert_eq!(login(&d, &p, "dana@x.org", "long password 1").await.0, 200);
    let (_, me) = call(&d, &p, "GET", "/api/me", json!(null)).await;
    assert_eq!(me["manages"], json!(["x.org"]));

    // Sees only x.org.
    let (s, v) = call(&d, &p, "GET", "/api/domains", json!(null)).await;
    assert_eq!(s, 200);
    assert_eq!(v.as_array().unwrap().len(), 1);
    let (_, v) = call(&d, &p, "GET", "/api/accounts", json!(null)).await;
    let seen: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["address"].as_str().unwrap())
        .collect();
    assert!(seen.iter().all(|a| a.ends_with("@x.org")), "{seen:?}");
    assert_eq!(
        call(&d, &p, "GET", "/api/domains/y.org/dns", json!(null))
            .await
            .0,
        404
    );

    // Server-wide pages stay closed.
    for path in [
        "/api/overview",
        "/api/audit",
        "/api/relays",
        "/api/tls",
        "/api/quarantine",
    ] {
        assert_eq!(
            call(&d, &p, "GET", path, json!(null)).await.0,
            403,
            "{path}"
        );
    }
    assert_eq!(
        call(
            &d,
            &p,
            "POST",
            "/api/domains",
            json!({ "name": "new.example" })
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(&d, &p, "DELETE", "/api/domains/x.org", json!(null))
            .await
            .0,
        403
    );
    assert_eq!(call(&d, &p, "PUT", "/api/domains/x.org/limits", json!({"quota_bytes":0,"default_quota_bytes":0,"max_accounts":0,"send_per_hour":0,"send_per_day":0})).await.0, 403);

    // Accounts: in x.org yes, elsewhere no, and never an admin.
    let (s, v) = call(
        &d,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "eve@x.org", "password": "another password" }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let eve = v["account"]["id"].as_i64().unwrap();
    let (s, _) = call(
        &d,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "eve@y.org", "password": "another password" }),
    )
    .await;
    assert_eq!(s, 404);
    let (s, _) = call(
        &d,
        &p,
        "POST",
        "/api/accounts",
        json!({ "address": "boss@x.org", "password": "another password", "admin": true }),
    )
    .await;
    assert_eq!(s, 403);
    let (s, _) = call(
        &d,
        &p,
        "PATCH",
        &format!("/api/accounts/{eve}"),
        json!({ "role": "admin" }),
    )
    .await;
    assert_eq!(s, 403);
    let (s, _) = call(
        &d,
        &p,
        "PATCH",
        &format!("/api/accounts/{eve}"),
        json!({ "display_name": "Eve" }),
    )
    .await;
    assert_eq!(s, 200);

    // The server admin's account lives in x.org too, but it's off limits.
    for (m, path) in [
        ("POST", format!("/api/accounts/{admin_id}/password")),
        ("POST", format!("/api/accounts/{admin_id}/reset-2fa")),
        ("PATCH", format!("/api/accounts/{admin_id}")),
        ("DELETE", format!("/api/accounts/{admin_id}")),
        ("GET", format!("/api/accounts/{admin_id}/limits")),
    ] {
        assert_eq!(call(&d, &p, m, &path, json!({})).await.0, 403, "{m} {path}");
    }
    // Another domain's account doesn't exist as far as dana can tell.
    assert_eq!(
        call(
            &d,
            &p,
            "POST",
            &format!("/api/accounts/{carol}/password"),
            json!({})
        )
        .await
        .0,
        404
    );
    // Nor can dana hand out domains.
    assert_eq!(
        call(
            &d,
            &p,
            "PUT",
            &format!("/api/accounts/{eve}/manages"),
            json!({ "domains": ["x.org"] })
        )
        .await
        .0,
        403
    );

    // Aliases follow the same line.
    assert_eq!(
        call(
            &d,
            &p,
            "POST",
            "/api/aliases",
            json!({ "address": "sales@x.org", "target": "bob@x.org" })
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &d,
            &p,
            "POST",
            "/api/aliases",
            json!({ "address": "sales@y.org", "target": "bob@x.org" })
        )
        .await
        .0,
        404
    );
    assert_eq!(
        call(
            &admin,
            &p,
            "POST",
            "/api/aliases",
            json!({ "address": "info@y.org", "target": "carol@y.org" })
        )
        .await
        .0,
        200
    );
    let (_, v) = call(&d, &p, "GET", "/api/aliases", json!(null)).await;
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    assert_eq!(
        call(&d, &p, "DELETE", "/api/aliases/info@y.org", json!(null))
            .await
            .0,
        404
    );

    // Quotas fit inside the domain's own.
    call(&admin, &p, "PUT", "/api/domains/x.org/limits", json!({"quota_bytes":1_000_000,"default_quota_bytes":0,"max_accounts":0,"send_per_hour":0,"send_per_day":0})).await;
    assert_eq!(
        call(
            &d,
            &p,
            "PATCH",
            &format!("/api/accounts/{eve}"),
            json!({ "quota_bytes": 2_000_000 })
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            &d,
            &p,
            "PATCH",
            &format!("/api/accounts/{eve}"),
            json!({ "quota_bytes": 500_000 })
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(
            &d,
            &p,
            "PATCH",
            &format!("/api/accounts/{eve}"),
            json!({ "quota_bytes": 0 })
        )
        .await
        .0,
        400
    );
    let (s, v) = call(&d, &p, "GET", "/api/limits", json!(null)).await;
    assert_eq!(
        (
            s,
            v["can_change"].clone(),
            v["domains"].as_array().unwrap().len()
        ),
        (200, json!(false), 1)
    );
    assert_eq!(
        call(
            &d,
            &p,
            "PUT",
            &format!("/api/accounts/{eve}/limits"),
            json!({ "send_per_hour": 0 })
        )
        .await
        .0,
        403
    );

    // Taking the domain away closes the panel again, right away.
    assert_eq!(
        call(
            &admin,
            &p,
            "PUT",
            &format!("/api/accounts/{dana}/manages"),
            json!({ "domains": [] })
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(&d, &p, "GET", "/api/accounts", json!(null)).await.0,
        403
    );
    assert!(p.store.managed_domains(dana).unwrap().is_empty());
    let _ = p.bob;
}

#[tokio::test]
async fn rooms_and_equipment() {
    let p = start().await;
    let admin = client();
    assert_eq!(
        login(&admin, &p, "admin@x.org", "admin password 1").await.0,
        200
    );
    let (_, all) = call(&admin, &p, "GET", "/api/accounts", json!(null)).await;
    let dana = id_of(&all, "dana@x.org");
    call(
        &admin,
        &p,
        "PUT",
        &format!("/api/accounts/{dana}/manages"),
        json!({ "domains": ["x.org"] }),
    )
    .await;
    let d = client();
    assert_eq!(login(&d, &p, "dana@x.org", "long password 1").await.0, 200);

    let room = json!({ "address": "room1@x.org", "display_name": "Room 1", "kind": "room", "booking": "accept_if_free", "capacity": 8 });
    let (s, v) = call(&d, &p, "POST", "/api/resources", room).await;
    assert_eq!(s, 200, "{v}");
    let id = v["id"].as_i64().unwrap();
    assert_eq!(
        (v["kind"].clone(), v["capacity"].clone()),
        (json!("room"), json!(8))
    );
    let other = json!({ "address": "room1@y.org", "display_name": "Room", "kind": "room", "booking": "manual" });
    assert_eq!(call(&d, &p, "POST", "/api/resources", other).await.0, 404);
    let bad = json!({ "address": "room2@x.org", "display_name": "Room", "kind": "castle", "booking": "manual" });
    assert_eq!(call(&d, &p, "POST", "/api/resources", bad).await.0, 400);

    let (_, v) = call(&admin, &p, "GET", "/api/accounts", json!(null)).await;
    let row = v
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == id)
        .unwrap()
        .clone();
    assert_eq!(row["resource"]["booking"], "accept_if_free");
    // A projector seats nobody.
    let (s, v) = call(
        &d,
        &p,
        "PUT",
        &format!("/api/accounts/{id}/resource"),
        json!({ "kind": "equipment", "booking": "accept", "capacity": 5 }),
    )
    .await;
    assert_eq!((s, v["capacity"].clone()), (200, json!(0)));
    let (s, v) = call(&d, &p, "GET", "/api/resources", json!(null)).await;
    assert_eq!((s, v.as_array().unwrap().len()), (200, 1));
    let (s, v) = call(
        &d,
        &p,
        "GET",
        &format!("/api/accounts/{id}/bookings"),
        json!(null),
    )
    .await;
    assert_eq!((s, v), (200, json!([])));
    // A resource doesn't manage domains.
    assert_eq!(
        call(
            &admin,
            &p,
            "PUT",
            &format!("/api/accounts/{id}/manages"),
            json!({ "domains": ["x.org"] })
        )
        .await
        .0,
        400
    );
    // Nor can an admin become one.
    assert_eq!(
        call(
            &d,
            &p,
            "PUT",
            &format!("/api/accounts/{dana}/resource"),
            json!({ "kind": "room", "booking": "manual" })
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &d,
            &p,
            "DELETE",
            &format!("/api/accounts/{id}/resource"),
            json!(null)
        )
        .await
        .0,
        200
    );
    assert!(p.store.resource(id).unwrap().is_none());
}

#[tokio::test]
async fn forwarding_hosts_are_for_server_admins() {
    let p = start().await;
    let admin = client();
    login(&admin, &p, "admin@x.org", "admin password 1").await;

    let (s, h) = call(
        &admin,
        &p,
        "POST",
        "/api/forwarding-hosts",
        json!({ "host": " 192.0.2.0/24 ", "note": "backup MX", "filter_spam": false }),
    )
    .await;
    assert_eq!(s, 200, "{h}");
    assert_eq!(h["host"], "192.0.2.0/24");
    assert_eq!(h["kind"], "address");
    assert_eq!(h["filter_spam"], false);
    let id = h["id"].as_i64().unwrap();

    for bad in ["10.0.0.0/8", "not a host", "mx.invalid"] {
        let (s, v) = call(
            &admin,
            &p,
            "POST",
            "/api/forwarding-hosts",
            json!({ "host": bad }),
        )
        .await;
        assert_eq!(s, 400, "{bad}: {v}");
    }
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/forwarding-hosts",
        json!({ "host": "192.0.2.0/24" }),
    )
    .await;
    assert_eq!(s, 400, "a second copy is refused");

    let (s, h) = call(
        &admin,
        &p,
        "PATCH",
        &format!("/api/forwarding-hosts/{id}"),
        json!({ "filter_spam": true, "note": "backup MX" }),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(h["filter_spam"], true);

    // Domain admins and users can't see or change them.
    p.store
        .set_managed_domains(p.bob, &["x.org".into()])
        .unwrap();
    let bob = client();
    login(&bob, &p, "bob@x.org", "long password 1").await;
    let (s, _) = call(&bob, &p, "GET", "/api/forwarding-hosts", json!(null)).await;
    assert_eq!(s, 403);
    let (s, _) = call(
        &bob,
        &p,
        "DELETE",
        &format!("/api/forwarding-hosts/{id}"),
        json!(null),
    )
    .await;
    assert_eq!(s, 403);

    let (s, _) = call(
        &admin,
        &p,
        "DELETE",
        &format!("/api/forwarding-hosts/{id}"),
        json!(null),
    )
    .await;
    assert_eq!(s, 200);
    let (_, list) = call(&admin, &p, "GET", "/api/forwarding-hosts", json!(null)).await;
    assert_eq!(list, json!([]));
    assert!(p.store.forwarding_hosts().unwrap().is_empty());
}

#[tokio::test]
async fn address_options_and_who_may_change_them() {
    let p = start().await;
    let admin = client();
    login(&admin, &p, "admin@x.org", "admin password 1").await;
    let (_, all) = call(&admin, &p, "GET", "/api/accounts", json!(null)).await;
    let dana = id_of(&all, "dana@x.org");
    call(
        &admin,
        &p,
        "PUT",
        &format!("/api/accounts/{dana}/manages"),
        json!({ "domains": ["x.org"] }),
    )
    .await;

    // Off on a new domain.
    let (s, o) = call(&admin, &p, "GET", "/api/domains/x.org/options", json!(null)).await;
    assert_eq!(s, 200);
    assert_eq!(o["catch_all"], Value::Null);
    assert_eq!(o["plus_mode"], "off");
    assert_eq!(o["footer_on"], false);

    let d = client();
    login(&d, &p, "dana@x.org", "long password 1").await;
    // A domain admin sets their own domain, not another one, and the
    // catch-all must live on the same domain.
    let (s, _) = call(
        &d,
        &p,
        "PUT",
        "/api/domains/x.org/options",
        json!({ "catch_all": "carol@y.org", "plus_mode": "folder" }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, o) = call(
        &d,
        &p,
        "PUT",
        "/api/domains/x.org/options",
        json!({ "catch_all": "bob@x.org", "plus_mode": "folder" }),
    )
    .await;
    assert_eq!(s, 200, "{o}");
    assert_eq!(o["catch_all"], "bob@x.org");
    let (s, _) = call(
        &d,
        &p,
        "PUT",
        "/api/domains/y.org/options",
        json!({ "plus_mode": "inbox" }),
    )
    .await;
    assert_eq!(s, 404);
    assert_eq!(
        p.store.resolve_recipient("stray@x.org").unwrap(),
        Some(p.bob)
    );

    // Send-as grants within the domain.
    let (s, _) = call(
        &d,
        &p,
        "POST",
        "/api/send-as",
        json!({ "account": "bob@x.org", "address": "info@x.org" }),
    )
    .await;
    assert_eq!(s, 200);
    assert!(p.store.may_send_as(p.bob, "info@x.org").unwrap());
    let (s, _) = call(
        &d,
        &p,
        "POST",
        "/api/send-as",
        json!({ "account": "bob@x.org", "address": "carol@y.org" }),
    )
    .await;
    assert_eq!(s, 404);
    let (s, _) = call(
        &d,
        &p,
        "DELETE",
        "/api/send-as?account=bob@x.org&address=info@x.org",
        json!(null),
    )
    .await;
    assert_eq!(s, 200);
    assert!(!p.store.may_send_as(p.bob, "info@x.org").unwrap());

    // Copies and new domains are for server admins only.
    let (s, _) = call(
        &d,
        &p,
        "POST",
        "/api/bcc-maps",
        json!({ "kind": "recipient", "pattern": "@x.org", "bcc": "archive@y.org" }),
    )
    .await;
    assert_eq!(s, 403);
    let (s, _) = call(
        &d,
        &p,
        "POST",
        "/api/alias-domains",
        json!({ "name": "x.example", "target": "x.org" }),
    )
    .await;
    assert_eq!(s, 403);
    let (s, m) = call(
        &admin,
        &p,
        "POST",
        "/api/bcc-maps",
        json!({ "kind": "recipient", "pattern": "@x.org", "bcc": "archive@y.org" }),
    )
    .await;
    assert_eq!(s, 200, "{m}");
    let (s, _) = call(
        &admin,
        &p,
        "POST",
        "/api/alias-domains",
        json!({ "name": "x.example", "target": "x.org" }),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(p.store.owner_of("bob@x.example").unwrap(), Some(p.bob));

    // Recipient maps must point at a real account.
    let (s, _) = call(
        &d,
        &p,
        "POST",
        "/api/recipient-maps",
        json!({ "original": "old@x.org", "target": "nobody@x.org" }),
    )
    .await;
    assert_eq!(s, 400);
    let (s, _) = call(
        &d,
        &p,
        "POST",
        "/api/recipient-maps",
        json!({ "original": "old@x.org", "target": "dana@x.org" }),
    )
    .await;
    assert_eq!(s, 200);

    // A domain admin can't take a server admin's mail or name, even in
    // their own domain.
    let (s, _) = call(
        &d,
        &p,
        "POST",
        "/api/recipient-maps",
        json!({ "original": "admin@x.org", "target": "dana@x.org" }),
    )
    .await;
    assert_eq!(s, 403);
    let (s, _) = call(
        &d,
        &p,
        "POST",
        "/api/send-as",
        json!({ "account": "dana@x.org", "address": "Admin@x.org" }),
    )
    .await;
    assert_eq!(s, 403);
    p.store.add_alias("boss@x.org", "admin@x.org").unwrap();
    let (s, _) = call(&d, &p, "DELETE", "/api/aliases/boss@x.org", json!(null)).await;
    assert_eq!(s, 403);
    let admin_id = id_of(&all, "admin@x.org");
    assert_eq!(p.store.owner_of("boss@x.org").unwrap(), Some(admin_id));
    assert_eq!(
        p.store.resolve_recipient("admin@x.org").unwrap(),
        Some(admin_id)
    );

    // Everyone makes temporary aliases for themselves.
    let b = client();
    login(&b, &p, "bob@x.org", "long password 1").await;
    let (s, t) = call(
        &b,
        &p,
        "POST",
        "/api/me/temporary-aliases",
        json!({ "days": 7, "note": "a shop" }),
    )
    .await;
    assert_eq!(s, 200, "{t}");
    let address = t["address"].as_str().unwrap().to_owned();
    assert!(address.ends_with("@x.org"));
    assert_eq!(p.store.owner_of(&address).unwrap(), Some(p.bob));
    let (s, _) = call(
        &b,
        &p,
        "POST",
        "/api/me/temporary-aliases",
        json!({ "days": 999 }),
    )
    .await;
    assert_eq!(s, 400);
    let (_, l) = call(&b, &p, "GET", "/api/me/temporary-aliases", json!(null)).await;
    assert_eq!(l["aliases"].as_array().unwrap().len(), 1);
    let (s, _) = call(
        &b,
        &p,
        "DELETE",
        &format!("/api/me/temporary-aliases/{address}"),
        json!(null),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(p.store.owner_of(&address).unwrap(), None);
    let (s, _) = call(&b, &p, "GET", "/api/bcc-maps", json!(null)).await;
    assert_eq!(s, 403);
}

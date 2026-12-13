//! JMAP over real HTTPS, the way a mail app uses it.

use base64::Engine as _;
use rexmail_store::Store;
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

fn basic(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    )
}

fn deliver(st: &Store, to: &str, subject: &str, body: &str) {
    let raw = format!(
        "From: Mihai <mihai@example.com>\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{subject}@example.com>\r\nDate: Sat, 12 Dec 2026 10:00:00 +0000\r\n\r\n{body}\r\n"
    );
    let acc = st.account_by_address(to).unwrap().unwrap();
    let blob = st.put_blob(raw.as_bytes()).unwrap();
    st.deliver_to_inbox(acc.id, &blob, raw.len() as u32)
        .unwrap();
}

struct Jmap {
    c: reqwest::Client,
    url: String,
    auth: String,
    account: String,
}

impl Jmap {
    async fn new(s: &Server, user: &str) -> Jmap {
        let c = client();
        let auth = basic(user, PASSWORD);
        let session: Value = c
            .get(format!("{}/jmap/session", s.url))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(session["username"], user);
        assert!(session["apiUrl"].as_str().unwrap().ends_with("/jmap/api"));
        Jmap {
            c,
            url: s.url.clone(),
            auth,
            account,
        }
    }

    async fn call(&self, calls: Value) -> Vec<Value> {
        let res = self
            .c
            .post(format!("{}/jmap/api", self.url))
            .header("authorization", &self.auth)
            .header("content-type", "application/json")
            .body(
                json!({
                    "using": [
                        "urn:ietf:params:jmap:core",
                        "urn:ietf:params:jmap:mail",
                        "urn:ietf:params:jmap:submission"
                    ],
                    "methodCalls": calls,
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let v: Value = res.json().await.unwrap();
        v["methodResponses"].as_array().unwrap().clone()
    }

    async fn one(&self, name: &str, mut args: Value) -> Value {
        args["accountId"] = json!(self.account);
        let r = self.call(json!([[name, args, "0"]])).await;
        assert_eq!(r[0][0], name, "{r:?}");
        r[0][1].clone()
    }

    async fn mailbox(&self, role: &str) -> String {
        let r = self
            .one("Mailbox/query", json!({ "filter": { "role": role } }))
            .await;
        r["ids"][0].as_str().unwrap().to_owned()
    }
}

#[tokio::test]
async fn logins_are_checked() {
    let s = start().await;
    let c = client();
    let res = c
        .get(format!("{}/jmap/session", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
    assert!(res.headers().contains_key("www-authenticate"));
    let res = c
        .get(format!("{}/jmap/session", s.url))
        .header("authorization", basic("ana@example.com", "wrong"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
    // A form from another site can't send JSON with a saved login.
    let res = c
        .post(format!("{}/jmap/api", s.url))
        .header("authorization", basic("ana@example.com", PASSWORD))
        .header("content-type", "text/plain")
        .body(r#"{"using":[],"methodCalls":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 415);
    let res = c
        .get(format!("{}/.well-known/jmap", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401, "the redirect is followed to the session");
}

#[tokio::test]
async fn mail_app_flow() {
    let s = start().await;
    deliver(
        &s.store,
        "ana@example.com",
        "salut",
        "Ce faci? Vii la cafea?",
    );
    deliver(
        &s.store,
        "ana@example.com",
        "factura",
        "Factura pe iunie e atașată.",
    );
    let ana = Jmap::new(&s, "ana@example.com").await;

    // Folders, with roles.
    let boxes = ana.one("Mailbox/get", json!({ "ids": null })).await;
    let list = boxes["list"].as_array().unwrap();
    let inbox = list.iter().find(|m| m["role"] == "inbox").unwrap();
    assert_eq!(inbox["totalEmails"], 2);
    assert_eq!(inbox["unreadEmails"], 2);
    let inbox_id = inbox["id"].as_str().unwrap().to_owned();
    let trash = ana.mailbox("trash").await;
    let drafts = ana.mailbox("drafts").await;

    // Query then get in one request, with a back reference.
    let r = ana
        .call(json!([
            ["Email/query", {
                "accountId": ana.account,
                "filter": { "inMailbox": inbox_id },
                "sort": [{ "property": "receivedAt", "isAscending": false }],
                "calculateTotal": true
            }, "q"],
            ["Email/get", {
                "accountId": ana.account,
                "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
                "properties": ["subject", "from", "keywords", "mailboxIds", "preview", "textBody", "bodyValues"],
                "fetchTextBodyValues": true
            }, "g"]
        ]))
        .await;
    assert_eq!(r[0][1]["total"], 2);
    let mails = r[1][1]["list"].as_array().unwrap();
    assert_eq!(mails.len(), 2);
    let factura = mails.iter().find(|m| m["subject"] == "factura").unwrap();
    assert_eq!(factura["from"][0]["email"], "mihai@example.com");
    assert_eq!(factura["from"][0]["name"], "Mihai");
    assert_eq!(factura["keywords"], json!({}));
    assert!(
        factura["preview"]
            .as_str()
            .unwrap()
            .starts_with("Factura pe iunie")
    );
    let part = factura["textBody"][0]["partId"].as_str().unwrap();
    assert!(
        factura["bodyValues"][part]["value"]
            .as_str()
            .unwrap()
            .contains("atașată")
    );
    let fid = factura["id"].as_str().unwrap().to_owned();

    // Search, with a snippet.
    let r = ana
        .one("Email/query", json!({ "filter": { "text": "cafea" } }))
        .await;
    assert_eq!(r["ids"].as_array().unwrap().len(), 1);
    let sn = ana
        .one(
            "SearchSnippet/get",
            json!({ "emailIds": r["ids"], "filter": { "text": "cafea" } }),
        )
        .await;
    assert!(
        sn["list"][0]["preview"]
            .as_str()
            .unwrap()
            .contains("<mark>cafea</mark>")
    );

    // Mark read and move to Trash; changes show it.
    let state = ana.one("Email/get", json!({ "ids": [] })).await["state"].clone();
    let set = ana
        .one(
            "Email/set",
            json!({ "update": { fid.clone(): {
                "keywords/$seen": true,
                "mailboxIds": { trash.clone(): true }
            } } }),
        )
        .await;
    assert!(set["updated"].get(&fid).is_some(), "{set}");
    let got = ana
        .one(
            "Email/get",
            json!({ "ids": [fid], "properties": ["keywords", "mailboxIds"] }),
        )
        .await;
    assert_eq!(got["list"][0]["keywords"], json!({ "$seen": true }));
    assert_eq!(got["list"][0]["mailboxIds"], json!({ trash.clone(): true }));
    let ch = ana
        .one("Email/changes", json!({ "sinceState": state }))
        .await;
    assert_eq!(ch["updated"], json!([fid]));
    let mch = ana
        .one("Mailbox/changes", json!({ "sinceState": "0" }))
        .await;
    assert!(mch["created"].as_array().unwrap().len() >= 5);

    // Two folders in one message isn't possible here.
    let set = ana
        .one(
            "Email/set",
            json!({ "update": { fid.clone(): { "mailboxIds": { trash.clone(): true, inbox_id.clone(): true } } } }),
        )
        .await;
    assert_eq!(set["notUpdated"][&fid]["type"], "invalidProperties");

    // A new folder, then a message destroyed.
    let set = ana
        .one(
            "Mailbox/set",
            json!({ "create": { "w": { "name": "Work", "parentId": null } } }),
        )
        .await;
    assert!(set["created"]["w"]["id"].is_string(), "{set}");
    let set = ana.one("Email/set", json!({ "destroy": [fid] })).await;
    assert_eq!(set["destroyed"], json!([fid]));
    let got = ana.one("Email/get", json!({ "ids": [fid] })).await;
    assert_eq!(got["notFound"], json!([fid]));

    // Upload a file, write a draft with it, send it to Mihai, then file it
    // in Sent in the same request.
    let res = ana
        .c
        .post(format!("{}/jmap/upload/{}", s.url, ana.account))
        .header("authorization", &ana.auth)
        .header("content-type", "text/plain")
        .body("notes for mihai")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 201);
    let up: Value = res.json().await.unwrap();
    let blob = up["blobId"].as_str().unwrap().to_owned();
    let other = Jmap::new(&s, "mihai@example.com").await;
    let res = other
        .c
        .get(format!(
            "{}/jmap/download/{}/{blob}/x.txt",
            s.url, other.account
        ))
        .header("authorization", &other.auth)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404, "uploads belong to one account");

    let ids = ana.one("Identity/get", json!({})).await;
    let identity = ids["list"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(ids["list"][0]["email"], "ana@example.com");
    let sent = ana.mailbox("sent").await;
    let r = ana
        .call(json!([
            ["Email/set", {
                "accountId": ana.account,
                "create": { "d": {
                    "mailboxIds": { drafts.clone(): true },
                    "keywords": { "$draft": true, "$seen": true },
                    "from": [{ "name": "Ana", "email": "ana@example.com" }],
                    "to": [{ "email": "mihai@example.com" }],
                    "bcc": [{ "email": "ana@example.com" }],
                    "subject": "Notițe",
                    "textBody": [{ "partId": "1", "type": "text/plain" }],
                    "bodyValues": { "1": { "value": "Uite notițele." } },
                    "attachments": [{ "blobId": blob, "type": "text/plain", "name": "notes.txt" }]
                } }
            }, "c"],
            ["EmailSubmission/set", {
                "accountId": ana.account,
                "create": { "s": { "identityId": identity, "emailId": "#d" } },
                "onSuccessUpdateEmail": { "#s": {
                    "mailboxIds": { sent.clone(): true },
                    "keywords/$draft": null
                } }
            }, "s"]
        ]))
        .await;
    assert!(r[0][1]["created"]["d"]["id"].is_string(), "{r:?}");
    assert!(r[1][1]["created"]["s"]["id"].is_string(), "{r:?}");
    assert_eq!(r[2][0], "Email/set", "{r:?}");
    let draft_id = r[0][1]["created"]["d"]["id"].as_str().unwrap();
    assert!(r[2][1]["updated"].get(draft_id).is_some(), "{r:?}");

    // Mihai got it, with the file and without the Bcc header.
    let q = other
        .call(json!([
            ["Email/query", { "accountId": other.account, "filter": { "subject": "Notițe" } }, "q"],
            ["Email/get", {
                "accountId": other.account,
                "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
                "properties": ["subject", "attachments", "bcc", "blobId", "header:Bcc"]
            }, "g"]
        ]))
        .await;
    let m = &q[1][1]["list"][0];
    assert_eq!(m["subject"], "Notițe", "{q:?}");
    assert_eq!(m["bcc"], Value::Null);
    assert_eq!(m["header:Bcc"], Value::Null);
    let att = &m["attachments"][0];
    assert_eq!(att["name"], "notes.txt");
    let res = other
        .c
        .get(format!(
            "{}/jmap/download/{}/{}/notes.txt",
            s.url,
            other.account,
            att["blobId"].as_str().unwrap()
        ))
        .header("authorization", &other.auth)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "notes for mihai");

    // Sending as someone else is refused.
    let r = ana
        .call(json!([
            ["Email/set", {
                "accountId": ana.account,
                "create": { "x": {
                    "mailboxIds": { drafts.clone(): true },
                    "from": [{ "email": "mihai@example.com" }],
                    "to": [{ "email": "mihai@example.com" }],
                    "subject": "fals"
                } }
            }, "c"],
            ["EmailSubmission/set", {
                "accountId": ana.account,
                "create": { "s": { "identityId": identity, "emailId": "#x" } }
            }, "s"]
        ]))
        .await;
    assert_eq!(r[1][1]["notCreated"]["s"]["type"], "forbiddenFrom", "{r:?}");

    // Sending later: held as pending, listed, then called off.
    let at = rexmail_store::time::utc_date(rexmail_store::now() + 3600);
    let r = ana
        .call(json!([
            ["Email/set", {
                "accountId": ana.account,
                "create": { "l": {
                    "mailboxIds": { drafts.clone(): true },
                    "from": [{ "email": "ana@example.com" }],
                    "to": [{ "email": "mihai@example.com" }],
                    "subject": "Mai târziu",
                    "textBody": [{ "partId": "1", "type": "text/plain" }],
                    "bodyValues": { "1": { "value": "Peste o oră." } }
                } }
            }, "c"],
            ["EmailSubmission/set", {
                "accountId": ana.account,
                "create": { "s": { "identityId": identity, "emailId": "#l", "sendAt": at } }
            }, "s"]
        ]))
        .await;
    let held = &r[1][1]["created"]["s"];
    assert_eq!(held["undoStatus"], "pending", "{r:?}");
    assert_eq!(held["sendAt"], json!(at));
    let hid = held["id"].as_str().unwrap().to_owned();
    let got = ana.one("EmailSubmission/get", json!({})).await;
    assert_eq!(got["list"][0]["id"], json!(hid), "{got:?}");
    assert_eq!(
        got["list"][0]["envelope"]["rcptTo"][0]["email"],
        "mihai@example.com"
    );
    let q = other
        .call(json!([["Email/query", { "accountId": other.account, "filter": { "subject": "Mai târziu" } }, "q"]]))
        .await;
    assert_eq!(q[0][1]["ids"], json!([]), "nothing goes early");
    let r = ana
        .one(
            "EmailSubmission/set",
            json!({ "update": { hid.clone(): { "undoStatus": "canceled" } } }),
        )
        .await;
    assert!(r["updated"].get(&hid).is_some(), "{r:?}");
    assert_eq!(
        ana.one("EmailSubmission/get", json!({})).await["list"],
        json!([])
    );

    // A whole message imported from an upload.
    let raw = "From: x@example.org\r\nTo: ana@example.com\r\nSubject: importat\r\n\r\nvechi\r\n";
    let up: Value = ana
        .c
        .post(format!("{}/jmap/upload/{}", s.url, ana.account))
        .header("authorization", &ana.auth)
        .header("content-type", "message/rfc822")
        .body(raw)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let imp = ana
        .one(
            "Email/import",
            json!({ "emails": { "i": {
                "blobId": up["blobId"],
                "mailboxIds": { inbox_id.clone(): true },
                "keywords": { "$seen": true },
                "receivedAt": "2025-01-02T03:04:05Z"
            } } }),
        )
        .await;
    let iid = imp["created"]["i"]["id"].as_str().unwrap().to_owned();
    let got = ana
        .one(
            "Email/get",
            json!({ "ids": [iid], "properties": ["subject", "receivedAt"] }),
        )
        .await;
    assert_eq!(got["list"][0]["subject"], "importat");
    assert_eq!(got["list"][0]["receivedAt"], "2025-01-02T03:04:05Z");

    // Unknown methods and wrong accounts are method errors, not failures.
    let r = ana
        .call(json!([["Foo/bar", {}, "a"], ["Email/get", { "accountId": "a999", "ids": [] }, "b"]]))
        .await;
    assert_eq!(r[0][1]["type"], "unknownMethod");
    assert_eq!(r[1][1]["type"], "accountNotFound");
}

#[tokio::test]
async fn push_tells_about_new_mail() {
    let s = start().await;
    let ana = Jmap::new(&s, "ana@example.com").await;
    let mut res = ana
        .c
        .get(format!(
            "{}/jmap/eventsource?types=*&closeafter=no&ping=0",
            s.url
        ))
        .header("authorization", &ana.auth)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let first = String::from_utf8(res.chunk().await.unwrap().unwrap().to_vec()).unwrap();
    assert!(first.contains("StateChange"), "{first}");
    deliver(&s.store, "ana@example.com", "nou", "mesaj nou");
    let next = tokio::time::timeout(Duration::from_secs(10), res.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let next = String::from_utf8(next.to_vec()).unwrap();
    assert!(next.contains("\"Email\""), "{next}");
}

#[tokio::test]
async fn quotas() {
    let s = start().await;
    let ana = Jmap::new(&s, "ana@example.com").await;
    let id = s
        .store
        .account_by_address("ana@example.com")
        .unwrap()
        .unwrap()
        .id;
    let q = ana.one("Quota/get", json!({ "ids": null })).await;
    assert_eq!(q["list"], json!([]));
    s.store.set_quota(id, 100).unwrap();
    let q = ana.one("Quota/get", json!({ "ids": null })).await;
    assert_eq!(q["list"][0]["hardLimit"], 100);
    assert_eq!(q["list"][0]["resourceType"], "octets");
    let q = ana.one("Quota/query", json!({})).await;
    assert_eq!(q["ids"], json!(["account"]));

    let drafts = ana.mailbox("drafts").await;
    let set = ana
        .one(
            "Email/set",
            json!({ "create": { "d": {
                "mailboxIds": { drafts: true },
                "from": [{ "email": "ana@example.com" }],
                "subject": "A long draft",
                "textBody": [{ "partId": "1", "type": "text/plain" }],
                "bodyValues": { "1": { "value": "x".repeat(500) } },
            } } }),
        )
        .await;
    assert_eq!(set["notCreated"]["d"]["type"], "overQuota", "{set}");
}

impl Jmap {
    async fn on(&self, account: &str, name: &str, mut args: Value) -> Value {
        args["accountId"] = json!(account);
        let r = self.call(json!([[name, args, "0"]])).await;
        r[0].clone()
    }
}

#[tokio::test]
async fn folders_others_share_show_as_their_accounts() {
    let s = start().await;
    let st = &s.store;
    let mihai_id = st
        .account_by_address("mihai@example.com")
        .unwrap()
        .unwrap()
        .id;
    deliver(st, "mihai@example.com", "Shared hello", "for the team");
    deliver(st, "mihai@example.com", "Secret", "just mine");
    let inbox = st.mailbox(mihai_id, "INBOX").unwrap().unwrap();
    let private = st.create_mailbox(mihai_id, "Private").unwrap();
    let secret_uid = st
        .messages(inbox.id)
        .unwrap()
        .into_iter()
        .max_by_key(|m| m.uid)
        .unwrap()
        .uid;
    st.move_messages(inbox.id, &[secret_uid], private.id)
        .unwrap();
    st.share_mailbox(mihai_id, "INBOX", "ana@example.com", "lrs")
        .unwrap();

    let mihai = Jmap::new(&s, "mihai@example.com").await;
    let own = mihai
        .one(
            "Email/query",
            json!({ "filter": { "inMailbox": format!("m{}", private.id) } }),
        )
        .await;
    let secret = own["ids"][0].as_str().unwrap().to_owned();
    let secret_blob = mihai
        .one(
            "Email/get",
            json!({ "ids": [&secret], "properties": ["blobId"] }),
        )
        .await["list"][0]["blobId"]
        .as_str()
        .unwrap()
        .to_owned();

    let ana = Jmap::new(&s, "ana@example.com").await;
    let session: Value = ana
        .c
        .get(format!("{}/jmap/session", s.url))
        .header("authorization", &ana.auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let shared = format!("a{mihai_id}");
    let acc = &session["accounts"][&shared];
    assert_eq!(acc["name"], "mihai@example.com", "{session}");
    assert_eq!(acc["isPersonal"], false);
    assert!(acc["accountCapabilities"]["urn:ietf:params:jmap:submission"].is_null());

    // Only the shared folder shows, with the rights it was shared with.
    let mb = ana.on(&shared, "Mailbox/get", json!({ "ids": null })).await;
    let list = mb[1]["list"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{mb}");
    assert_eq!(list[0]["role"], "inbox");
    assert_eq!(list[0]["totalEmails"], 1);
    assert_eq!(list[0]["myRights"]["mayReadItems"], true);
    assert_eq!(list[0]["myRights"]["maySetSeen"], true);
    assert_eq!(list[0]["myRights"]["maySetKeywords"], false);
    assert_eq!(list[0]["myRights"]["mayRemoveItems"], false);

    let q = ana.on(&shared, "Email/query", json!({})).await;
    let ids = q[1]["ids"].as_array().unwrap().clone();
    assert_eq!(ids.len(), 1, "{q}");
    let id = ids[0].as_str().unwrap().to_owned();
    let got = ana
        .on(
            &shared,
            "Email/get",
            json!({ "ids": [&id, &secret], "properties": ["subject", "blobId"] }),
        )
        .await;
    assert_eq!(got[1]["list"][0]["subject"], "Shared hello");
    assert_eq!(got[1]["notFound"], json!([secret]));
    let blob = got[1]["list"][0]["blobId"].as_str().unwrap().to_owned();
    let dl = |b: String| {
        ana.c
            .get(format!("{}/jmap/download/{shared}/{b}/m.eml", s.url))
            .header("authorization", &ana.auth)
            .send()
    };
    assert_eq!(dl(blob).await.unwrap().status(), 200);
    assert_eq!(dl(secret_blob.clone()).await.unwrap().status(), 404);

    // Marking read is allowed; flagging, deleting and new folders aren't.
    let set = ana
        .on(
            &shared,
            "Email/set",
            json!({
                "update": { &id: { "keywords/$seen": true } },
                "destroy": [&id],
            }),
        )
        .await;
    assert!(set[1]["updated"].get(&id).is_some(), "{set}");
    assert_eq!(set[1]["notDestroyed"][&id]["type"], "forbidden");
    let set = ana
        .on(
            &shared,
            "Email/set",
            json!({ "update": { &id: { "keywords/$flagged": true } } }),
        )
        .await;
    assert_eq!(set[1]["notUpdated"][&id]["type"], "forbidden", "{set}");
    let set = ana
        .on(
            &shared,
            "Mailbox/set",
            json!({ "create": { "n": { "name": "Mine now" } } }),
        )
        .await;
    assert_eq!(set[1]["notCreated"]["n"]["type"], "forbidden", "{set}");

    let m = st.messages(inbox.id).unwrap();
    assert!(m[0].flags.iter().any(|f| f == "\\Seen"));
    assert!(!m[0].flags.iter().any(|f| f == "\\Flagged"));

    // New mail goes in through the owner's own account, even with the
    // right to add mail, so nobody can pull in the owner's other mail by
    // its blob id.
    st.share_mailbox(mihai_id, "INBOX", "ana@example.com", "lrsi")
        .unwrap();
    let set = ana
        .on(
            &shared,
            "Email/set",
            json!({ "create": { "n": {
                "mailboxIds": { list[0]["id"].as_str().unwrap(): true },
                "subject": "copy",
                "attachments": [{ "blobId": &secret_blob, "type": "message/rfc822" }],
            } } }),
        )
        .await;
    assert_eq!(set[1]["notCreated"]["n"]["type"], "forbidden", "{set}");
    st.share_mailbox(mihai_id, "INBOX", "ana@example.com", "lrs")
        .unwrap();

    // Sending, identities and changes since an old state stay with the owner.
    let r = ana.on(&shared, "Identity/get", json!({})).await;
    assert_eq!(r[1]["type"], "accountNotSupportedByMethod", "{r:?}");
    let r = ana
        .on(&shared, "Email/changes", json!({ "sinceState": "0" }))
        .await;
    assert_eq!(r[1]["type"], "cannotCalculateChanges", "{r:?}");

    // Once the folder isn't shared, the account is gone.
    st.share_mailbox(mihai_id, "INBOX", "ana@example.com", "")
        .unwrap();
    let r = ana.on(&shared, "Email/query", json!({})).await;
    assert_eq!(r[1]["type"], "accountNotFound", "{r:?}");
}

#[tokio::test]
async fn push_tells_about_changes_in_shared_folders() {
    let s = start().await;
    let mihai_id = s
        .store
        .account_by_address("mihai@example.com")
        .unwrap()
        .unwrap()
        .id;
    s.store
        .share_mailbox(mihai_id, "INBOX", "ana@example.com", "lr")
        .unwrap();
    let ana = Jmap::new(&s, "ana@example.com").await;
    let mut res = ana
        .c
        .get(format!(
            "{}/jmap/eventsource?types=Email&closeafter=no&ping=0",
            s.url
        ))
        .header("authorization", &ana.auth)
        .send()
        .await
        .unwrap();
    let first = String::from_utf8(res.chunk().await.unwrap().unwrap().to_vec()).unwrap();
    assert!(first.contains(&format!("\"a{mihai_id}\"")), "{first}");
    deliver(&s.store, "mihai@example.com", "pentru echipă", "salut");
    let next = tokio::time::timeout(Duration::from_secs(10), res.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let next = String::from_utf8(next.to_vec()).unwrap();
    let data: Value = serde_json::from_str(
        next.lines()
            .find_map(|l| l.strip_prefix("data:"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    let changed = data["changed"].as_object().unwrap();
    assert_eq!(changed.len(), 1, "{next}");
    assert!(
        changed[&format!("a{mihai_id}")]["Email"].is_string(),
        "{next}"
    );
}

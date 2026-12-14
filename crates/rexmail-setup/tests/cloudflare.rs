//! The Cloudflare client and the wizard against a small fake of the
//! Cloudflare API that keeps its records in memory.

use rexmail_setup::cloudflare::Cloudflare;
use rexmail_setup::plan::{self, ChangeKind};
use rexmail_setup::records::Record;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const TOKEN: &str = "good-token-123";
/// The fake answers with this many records per page, to exercise paging.
const PAGE: usize = 2;

#[derive(Default)]
struct State {
    records: Vec<Value>,
    next_id: u32,
    log: Vec<String>,
}

struct Fake {
    url: String,
    state: Arc<Mutex<State>>,
}

impl Fake {
    fn records(&self) -> Vec<Value> {
        self.state.lock().unwrap().records.clone()
    }

    fn find(&self, kind: &str, name: &str) -> Vec<Value> {
        self.records()
            .into_iter()
            .filter(|r| r["type"] == kind && r["name"] == name)
            .collect()
    }

    fn log(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }
}

async fn fake(records: Vec<Value>) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/client/v4", listener.local_addr().unwrap());
    let mut st = State::default();
    for mut r in records {
        st.next_id += 1;
        r["id"] = json!(format!("rec{}", st.next_id));
        st.records.push(r);
    }
    let state = Arc::new(Mutex::new(st));
    let s = state.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let s = s.clone();
            tokio::spawn(async move {
                let (rd, mut wr) = sock.into_split();
                let mut rd = BufReader::new(rd);
                let mut first = String::new();
                rd.read_line(&mut first).await.unwrap();
                let mut auth = String::new();
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    rd.read_line(&mut h).await.unwrap();
                    let h = h.trim_end();
                    if h.is_empty() {
                        break;
                    }
                    let (k, v) = h.split_once(':').unwrap();
                    match k.to_ascii_lowercase().as_str() {
                        "authorization" => auth = v.trim().to_owned(),
                        "content-length" => len = v.trim().parse().unwrap(),
                        _ => {}
                    }
                }
                let mut body = vec![0; len];
                rd.read_exact(&mut body).await.unwrap();
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap().to_owned();
                let target = parts.next().unwrap().to_owned();
                let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let (status, reply) = handle(&s, &method, &target, &auth, body);
                let text = reply.to_string();
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{text}",
                    text.len()
                );
                wr.write_all(resp.as_bytes()).await.unwrap();
                let _ = wr.shutdown().await;
            });
        }
    });
    Fake { url, state }
}

fn ok(result: Value) -> (u16, Value) {
    (
        200,
        json!({"success": true, "errors": [], "result": result}),
    )
}

/// Like the real API, refuses an alias next to other records and gives SRV
/// records, which are sent in parts, their text.
fn accept(st: &State, id: &str, mut r: Value) -> Result<Value, (u16, Value)> {
    let clash = st.records.iter().any(|o| {
        o["id"] != id && o["name"] == r["name"] && (o["type"] == "CNAME" || r["type"] == "CNAME")
    });
    let parts_missing = r["type"] == "SRV" && !r["data"].is_object();
    if clash || parts_missing {
        return Err((
            400,
            json!({"success": false, "errors": [{"code": 81053, "message": "bad record"}]}),
        ));
    }
    if r["type"] == "SRV" {
        let d = r["data"].clone();
        r["priority"] = d["priority"].clone();
        r["content"] = json!(format!(
            "{} {} {}",
            d["weight"],
            d["port"],
            d["target"].as_str().unwrap()
        ));
    }
    r["id"] = json!(id);
    Ok(r)
}

fn handle(s: &Mutex<State>, method: &str, target: &str, auth: &str, body: Value) -> (u16, Value) {
    let mut st = s.lock().unwrap();
    st.log.push(format!("{method} {target}"));
    if auth != format!("Bearer {TOKEN}") {
        return (
            403,
            json!({"success": false, "errors": [{"code": 9109, "message": "Invalid access token"}]}),
        );
    }
    let path = target.strip_prefix("/client/v4").unwrap();
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let q = |k: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(&format!("{k}=")))
            .map(str::to_owned)
    };
    let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, segs.as_slice()) {
        ("GET", ["zones"]) => {
            if q("name").as_deref() == Some("x.org") {
                ok(json!([{"id": "zone1", "name": "x.org"}]))
            } else {
                ok(json!([]))
            }
        }
        ("GET", ["zones", "zone1", "dns_records"]) => {
            let page: usize = q("page").and_then(|p| p.parse().ok()).unwrap_or(1);
            let total = st.records.len().div_ceil(PAGE).max(1);
            let items: Vec<Value> = st
                .records
                .iter()
                .skip((page - 1) * PAGE)
                .take(PAGE)
                .cloned()
                .collect();
            (
                200,
                json!({"success": true, "errors": [], "result": items,
                       "result_info": {"page": page, "total_pages": total}}),
            )
        }
        ("POST", ["zones", "zone1", "dns_records"]) => {
            st.next_id += 1;
            let r = match accept(&st, &format!("rec{}", st.next_id), body) {
                Ok(r) => r,
                Err(e) => return e,
            };
            st.records.push(r.clone());
            ok(r)
        }
        ("PUT", ["zones", "zone1", "dns_records", id]) => {
            let new = match accept(&st, id, body) {
                Ok(r) => r,
                Err(e) => return e,
            };
            let Some(r) = st.records.iter_mut().find(|r| r["id"] == *id) else {
                return (
                    404,
                    json!({"success": false, "errors": [{"code": 81044, "message": "not found"}]}),
                );
            };
            *r = new.clone();
            ok(new)
        }
        ("DELETE", ["zones", "zone1", "dns_records", id]) => {
            st.records.retain(|r| r["id"] != *id);
            ok(json!({"id": id}))
        }
        _ => (
            404,
            json!({"success": false, "errors": [{"code": 7003, "message": "no route"}]}),
        ),
    }
}

fn wanted() -> Vec<Record> {
    vec![
        Record::new("A", "mail.x.org", "203.0.113.5"),
        Record::new("MX", "x.org", "mail.x.org").with_priority(10),
        Record::new("TXT", "x.org", "v=spf1 mx -all"),
        Record::new(
            "TXT",
            "rsa202612._domainkey.x.org",
            &format!("v=DKIM1; k=rsa; p={}", "A".repeat(392)),
        ),
        Record::new("TXT", "_dmarc.x.org", "v=DMARC1; p=none; adkim=s; aspf=s"),
    ]
}

#[tokio::test]
async fn finds_zone_from_a_subdomain_and_reads_every_page() {
    let f = fake(vec![
        json!({"type": "TXT", "name": "x.org", "content": "\"hello\""}),
        json!({"type": "A", "name": "www.x.org", "content": "198.51.100.9", "proxied": true}),
        json!({"type": "MX", "name": "x.org", "content": "mx.other.net", "priority": 5}),
    ])
    .await;
    let cf = Cloudflare::new(TOKEN, Some(&f.url)).unwrap();
    let zone = cf.find_zone("mail.x.org").await.unwrap();
    assert_eq!((zone.id.as_str(), zone.name.as_str()), ("zone1", "x.org"));
    let recs = cf.records(&zone).await.unwrap();
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0].content, "hello");
    assert_eq!(recs[1].proxied, Some(true));
    assert_eq!(recs[2].priority, Some(5));
    assert!(f.log().iter().any(|l| l.contains("page=2")));
}

#[tokio::test]
async fn wrong_token_is_explained_and_not_shown() {
    let f = fake(vec![]).await;
    let cf = Cloudflare::new("wrong-token-xyz", Some(&f.url)).unwrap();
    let err = format!("{:#}", cf.find_zone("x.org").await.unwrap_err());
    assert!(err.contains("refused the token"), "{err}");
    assert!(!err.contains("wrong-token-xyz"));
    assert!(Cloudflare::new("has space", None).is_err());
}

#[tokio::test]
async fn applies_a_plan_and_leaves_foreign_records_alone() {
    let f = fake(vec![
        json!({"type": "MX", "name": "x.org", "content": "mx.other.net", "priority": 10}),
        json!({"type": "TXT", "name": "x.org", "content": "\"v=spf1 include:_spf.other.net ~all\""}),
        json!({"type": "TXT", "name": "x.org", "content": "\"site-verification=abc\""}),
        json!({"type": "A", "name": "mail.x.org", "content": "203.0.113.5", "proxied": true}),
    ])
    .await;
    let cf = Cloudflare::new(TOKEN, Some(&f.url)).unwrap();
    let zone = cf.find_zone("x.org").await.unwrap();
    let changes = plan::plan(&wanted(), &cf.records(&zone).await.unwrap());
    let kinds: Vec<_> = changes
        .iter()
        .map(|c| (c.kind, c.needs_confirmation))
        .collect();
    assert_eq!(
        kinds,
        [
            (ChangeKind::Update, false), // proxy off
            (ChangeKind::Update, true),  // MX elsewhere
            (ChangeKind::Update, false), // SPF merge
            (ChangeKind::Create, false), // DKIM
            (ChangeKind::Create, false), // DMARC
        ]
    );

    // Without a yes for the MX record, it stays.
    let done = cf.apply(&zone, &changes, |_| false).await.unwrap();
    assert_eq!((done.created, done.updated, done.removed), (2, 2, 0));
    assert_eq!(done.skipped.len(), 1);
    assert_eq!(f.find("MX", "x.org")[0]["content"], "mx.other.net");
    let a = &f.find("A", "mail.x.org")[0];
    assert_eq!(a["proxied"], false);
    let spf: Vec<_> = f
        .find("TXT", "x.org")
        .into_iter()
        .filter(|r| r["content"].as_str().unwrap().contains("spf1"))
        .collect();
    assert_eq!(spf.len(), 1);
    assert_eq!(
        spf[0]["content"],
        "\"v=spf1 mx include:_spf.other.net ~all\""
    );
    let dkim = &f.find("TXT", "rsa202612._domainkey.x.org")[0];
    let dkim = dkim["content"].as_str().unwrap();
    assert!(dkim.contains("\" \""), "long TXT is split: {dkim}");
    assert_eq!(
        f.find("TXT", "x.org").len(),
        2,
        "the verification record stays"
    );

    // Running the plan again finds nothing left but the MX record.
    let again = plan::plan(&wanted(), &cf.records(&zone).await.unwrap());
    let open: Vec<_> = again
        .iter()
        .filter(|c| c.kind != ChangeKind::Keep)
        .collect();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].new.kind, "MX");

    // With a yes, it moves here.
    let done = cf.apply(&zone, &again, |_| true).await.unwrap();
    assert_eq!(done.updated, 1);
    let mx = f.find("MX", "x.org");
    assert_eq!(mx.len(), 1);
    assert_eq!(mx[0]["content"], "mail.x.org");
}

#[tokio::test]
async fn bimi_and_dmarc_reports_are_published() {
    let f = fake(vec![
        json!({"type": "TXT", "name": "_dmarc.x.org", "content": "\"v=DMARC1; p=reject\""}),
    ])
    .await;
    let cf = Cloudflare::new(TOKEN, Some(&f.url)).unwrap();
    let zone = cf.find_zone("x.org").await.unwrap();
    let want = vec![
        Record::new(
            "TXT",
            "_dmarc.x.org",
            "v=DMARC1; p=none; adkim=s; aspf=s; rua=mailto:dmarc@x.org",
        ),
        rexmail_setup::records::bimi_record(
            "x.org",
            "https://mail.x.org/.well-known/bimi/x.org.svg",
            "",
        ),
    ];
    let changes = plan::plan(&want, &cf.records(&zone).await.unwrap());
    let done = cf.apply(&zone, &changes, |_| false).await.unwrap();
    assert_eq!((done.created, done.updated), (1, 1));
    assert_eq!(
        f.find("TXT", "_dmarc.x.org")[0]["content"],
        "\"v=DMARC1; p=reject; rua=mailto:dmarc@x.org\"",
        "the owner's policy stays"
    );
    assert_eq!(
        f.find("TXT", "default._bimi.x.org")[0]["content"],
        "\"v=BIMI1; l=https://mail.x.org/.well-known/bimi/x.org.svg; a=\""
    );
    let again = plan::plan(&want, &cf.records(&zone).await.unwrap());
    assert!(again.iter().all(|c| c.kind == ChangeKind::Keep));
}

#[tokio::test]
async fn alias_is_replaced_by_an_address() {
    let f = fake(vec![
        json!({"type": "CNAME", "name": "mail.x.org", "content": "ghs.other.net"}),
    ])
    .await;
    let cf = Cloudflare::new(TOKEN, Some(&f.url)).unwrap();
    let zone = cf.find_zone("x.org").await.unwrap();
    let want = vec![Record::new("A", "mail.x.org", "203.0.113.5")];
    let changes = plan::plan(&want, &cf.records(&zone).await.unwrap());
    cf.apply(&zone, &changes, |_| true).await.unwrap();
    assert!(f.find("CNAME", "mail.x.org").is_empty());
    assert_eq!(f.find("A", "mail.x.org")[0]["content"], "203.0.113.5");
}

#[tokio::test]
async fn alias_replaces_every_record_of_its_name() {
    let f = fake(vec![
        json!({"type": "A", "name": "autoconfig.x.org", "content": "198.51.100.9"}),
        json!({"type": "AAAA", "name": "autoconfig.x.org", "content": "2001:db8::9"}),
    ])
    .await;
    let cf = Cloudflare::new(TOKEN, Some(&f.url)).unwrap();
    let zone = cf.find_zone("x.org").await.unwrap();
    let want = vec![Record::new("CNAME", "autoconfig.x.org", "mail.x.org")];
    let changes = plan::plan(&want, &cf.records(&zone).await.unwrap());
    let done = cf.apply(&zone, &changes, |_| false).await.unwrap();
    assert_eq!(done.skipped.len(), 1, "not without a yes");
    let done = cf.apply(&zone, &changes, |_| true).await.unwrap();
    assert_eq!((done.created, done.removed), (1, 2));
    assert_eq!(f.records().len(), 1);
    assert_eq!(
        f.find("CNAME", "autoconfig.x.org")[0]["content"],
        "mail.x.org"
    );
}

#[tokio::test]
async fn srv_records_are_sent_in_parts_and_read_back() {
    let f = fake(vec![json!({
        "type": "SRV", "name": "_autodiscover._tcp.x.org", "content": "1 443 mail.other.net",
        "priority": 0, "data": {"priority": 0, "weight": 1, "port": 443, "target": "mail.other.net"},
    })])
    .await;
    let cf = Cloudflare::new(TOKEN, Some(&f.url)).unwrap();
    let zone = cf.find_zone("x.org").await.unwrap();
    let want = vec![
        Record::srv("_imaps._tcp.x.org", 0, 1, 993, "mail.x.org"),
        Record::srv("_autodiscover._tcp.x.org", 0, 1, 443, "mail.x.org"),
    ];
    let changes = plan::plan(&want, &cf.records(&zone).await.unwrap());
    let done = cf.apply(&zone, &changes, |_| false).await.unwrap();
    assert_eq!((done.created, done.skipped.len()), (1, 1));
    assert_eq!(
        f.find("SRV", "_imaps._tcp.x.org")[0]["data"],
        json!({"priority": 0, "weight": 1, "port": 993, "target": "mail.x.org"})
    );

    let again = plan::plan(&want, &cf.records(&zone).await.unwrap());
    assert_eq!(again[0].kind, ChangeKind::Keep);
    let done = cf.apply(&zone, &again, |_| true).await.unwrap();
    assert_eq!((done.created, done.updated), (0, 1));
    let left = plan::plan(&want, &cf.records(&zone).await.unwrap());
    assert!(left.iter().all(|c| c.kind == ChangeKind::Keep));
}

#[tokio::test(flavor = "multi_thread")]
async fn wizard_sets_up_a_server_without_questions() {
    let f = fake(vec![
        json!({"type": "TXT", "name": "x.org", "content": "\"v=spf1 -all\""}),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("etc/rexmail.toml");
    let args = rexmail_setup::SetupArgs {
        domain: Some("x.org".into()),
        hostname: None,
        admin: None,
        data_dir: Some(dir.path().join("data")),
        dns: rexmail_setup::DnsMode::Cloudflare,
        cloudflare_token: Some(TOKEN.into()),
        ipv4: Some("203.0.113.5".parse().unwrap()),
        ipv6: None,
        no_ipv6: true,
        skip_checks: true,
        yes: true,
        replace_existing: false,
        non_interactive: true,
        cloudflare_api: Some(f.url.clone()),
        // Without --agree-letsencrypt-terms no certificate is set up and
        // Let's Encrypt is never contacted.
        agree_letsencrypt_terms: false,
        no_certificate: false,
        acme_directory: None,
        acme_root: None,
        acme_challenge: None,
    };
    rexmail_setup::run(args.clone(), &config).await.unwrap();

    let cfg = rexmail_config::Config::load(&config).unwrap();
    assert_eq!(cfg.server.hostname, "mail.x.org");
    assert!(!cfg.tls.acme);
    let store = rexmail_store::Store::open(&cfg.server.data_dir).unwrap();
    assert!(store.account_by_address("admin@x.org").unwrap().is_some());
    assert_eq!(store.dkim_keys("x.org").unwrap().len(), 2);

    assert_eq!(f.find("A", "mail.x.org")[0]["content"], "203.0.113.5");
    assert_eq!(f.find("MX", "x.org")[0]["content"], "mail.x.org");
    let spf = &f.find("TXT", "x.org")[0]["content"];
    assert_eq!(spf, "\"v=spf1 mx -all\"");
    let dmarc = f.find("TXT", "_dmarc.x.org");
    assert!(
        dmarc[0]["content"]
            .as_str()
            .unwrap()
            .contains("rua=mailto:admin@x.org")
    );
    let dkim: Vec<_> = f
        .records()
        .into_iter()
        .filter(|r| r["name"].as_str().unwrap().ends_with("._domainkey.x.org"))
        .collect();
    assert_eq!(dkim.len(), 2);
    for (service, port) in [("imaps", 993), ("submissions", 465), ("autodiscover", 443)] {
        let srv = f.find("SRV", &format!("_{service}._tcp.x.org"));
        assert_eq!(srv[0]["data"]["port"], port, "{service}");
        assert_eq!(srv[0]["data"]["target"], "mail.x.org", "{service}");
    }
    assert_eq!(
        f.find("CNAME", "autoconfig.x.org")[0]["content"],
        "mail.x.org"
    );

    // A second run changes nothing and keeps the account.
    let before = f.log().len();
    rexmail_setup::run(args, &config).await.unwrap();
    let writes = f.log()[before..]
        .iter()
        .filter(|l| !l.starts_with("GET"))
        .count();
    assert_eq!(writes, 0);
}

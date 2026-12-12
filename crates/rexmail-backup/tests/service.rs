//! The backup service end to end: schedules with incremental chains and
//! retention, checks, restores, and S3 storage, against a small in-memory
//! S3 server on 127.0.0.1 that checks every request's signature.

use axum::{body::Body, extract::Request, http::StatusCode, response::Response};
use rexmail_backup::{
    BackupError, BackupScope, BackupService, TargetInput,
    catalog::ScheduleSettings,
    cli::{self, RestoreServerArgs, S3Args},
    export::{Mode, Scope},
    s3::{self, S3, S3Config},
};
use rexmail_store::Store;
use rexmail_vault::Secret;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};

const AK: &str = "test-access-key";
const SK: &str = "test-secret-key/with+symbols";

#[derive(Default)]
struct Bucket {
    objects: BTreeMap<String, Vec<u8>>,
    uploads: HashMap<String, BTreeMap<u32, Vec<u8>>>,
    requests: u64,
}

fn query_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k.to_owned(), v.to_owned()),
            None => (p.to_owned(), String::new()),
        })
        .collect()
}

fn decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

async fn fake_s3(state: Arc<Mutex<Bucket>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX)
        .await
        .unwrap()
        .to_vec();
    let h = |n: &str| {
        parts
            .headers
            .get(n)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    let path = parts.uri.path().to_owned();
    let raw_query = parts.uri.query().unwrap_or("").to_owned();
    let query = query_pairs(&raw_query);
    // The payload hash must be right, and the signature must match what
    // was really sent.
    let payload = h("x-amz-content-sha256");
    if payload != hex::encode(Sha256::digest(&body)) {
        return Response::builder()
            .status(400)
            .body(Body::from("<Error><Code>BadDigest</Code></Error>"))
            .unwrap();
    }
    let date = h("x-amz-date");
    let mut signed = vec![
        ("host", h("host")),
        ("x-amz-content-sha256", payload.clone()),
        ("x-amz-date", date.clone()),
    ];
    if !h("range").is_empty() {
        signed.push(("range", h("range")));
    }
    let want = s3::authorization(
        AK,
        SK,
        "us-east-1",
        &date,
        parts.method.as_str(),
        &path,
        &query,
        &signed,
        &payload,
    );
    if h("authorization") != want {
        return Response::builder()
            .status(403)
            .body(Body::from(
                "<Error><Code>SignatureDoesNotMatch</Code><Message>bad signature</Message></Error>",
            ))
            .unwrap();
    }
    let mut b = state.lock().unwrap();
    b.requests += 1;
    let Some(rest) = path.strip_prefix("/backups") else {
        return Response::builder()
            .status(404)
            .body(Body::from("<Error><Code>NoSuchBucket</Code></Error>"))
            .unwrap();
    };
    let key = decode(rest.trim_start_matches('/'));
    let q: HashMap<String, String> = query.iter().map(|(k, v)| (k.clone(), decode(v))).collect();
    let ok = |body: Vec<u8>| {
        Response::builder()
            .status(200)
            .body(Body::from(body))
            .unwrap()
    };
    match (parts.method.as_str(), key.is_empty()) {
        ("GET", true) => {
            let prefix = q.get("prefix").cloned().unwrap_or_default();
            let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
            for (k, v) in b.objects.iter().filter(|(k, _)| k.starts_with(&prefix)) {
                xml.push_str(&format!(
                    "<Contents><Key>{k}</Key><Size>{}</Size></Contents>",
                    v.len()
                ));
            }
            xml.push_str("</ListBucketResult>");
            ok(xml.into_bytes())
        }
        ("PUT", false) => {
            if let (Some(n), Some(id)) = (q.get("partNumber"), q.get("uploadId")) {
                let n: u32 = n.parse().unwrap();
                b.uploads.get_mut(id).unwrap().insert(n, body);
                return Response::builder()
                    .status(200)
                    .header("etag", format!("\"etag-{n}\""))
                    .body(Body::empty())
                    .unwrap();
            }
            b.objects.insert(key, body);
            ok(vec![])
        }
        ("POST", false) if q.contains_key("uploads") => {
            let id = format!("upload-{}", b.uploads.len() + 1);
            b.uploads.insert(id.clone(), BTreeMap::new());
            ok(format!("<InitiateMultipartUploadResult><UploadId>{id}</UploadId></InitiateMultipartUploadResult>").into_bytes())
        }
        ("POST", false) if q.contains_key("uploadId") => {
            let parts = b.uploads.remove(&q["uploadId"]).unwrap();
            let xml = String::from_utf8(body).unwrap();
            assert_eq!(xml.matches("<Part>").count(), parts.len());
            b.objects
                .insert(key, parts.into_values().flatten().collect());
            ok(b"<CompleteMultipartUploadResult/>".to_vec())
        }
        ("DELETE", false) if q.contains_key("uploadId") => {
            b.uploads.remove(&q["uploadId"]);
            Response::builder().status(204).body(Body::empty()).unwrap()
        }
        ("GET", false) => match b.objects.get(&key) {
            Some(v) => {
                let range = parts
                    .headers
                    .get("range")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|r| r.strip_prefix("bytes=0-"))
                    .and_then(|n| n.parse::<usize>().ok());
                match range {
                    Some(end) => Response::builder()
                        .status(206)
                        .body(Body::from(v[..(end + 1).min(v.len())].to_vec()))
                        .unwrap(),
                    None => ok(v.clone()),
                }
            }
            None => Response::builder()
                .status(404)
                .body(Body::from("<Error><Code>NoSuchKey</Code></Error>"))
                .unwrap(),
        },
        ("HEAD", false) => {
            let st = if b.objects.contains_key(&key) {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            Response::builder().status(st).body(Body::empty()).unwrap()
        }
        ("DELETE", false) => {
            b.objects.remove(&key);
            Response::builder().status(204).body(Body::empty()).unwrap()
        }
        _ => Response::builder().status(400).body(Body::empty()).unwrap(),
    }
}

async fn start_s3() -> (String, Arc<Mutex<Bucket>>) {
    let state = Arc::new(Mutex::new(Bucket::default()));
    let s2 = state.clone();
    let app = axum::Router::new().fallback(move |req: Request| fake_s3(s2.clone(), req));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}"), state)
}

fn s3_cfg(endpoint: &str) -> S3Config {
    S3Config {
        endpoint: endpoint.into(),
        region: "us-east-1".into(),
        bucket: "backups".into(),
        prefix: "mail/server one".into(),
        access_key: AK.into(),
        secret_key: Secret::new(SK),
        path_style: true,
    }
}

fn server() -> (tempfile::TempDir, Store, Arc<BackupService>) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("example.com").unwrap();
    for who in ["alice", "bob"] {
        let a = store
            .create_account(&format!("{who}@example.com"), "h")
            .unwrap();
        for i in 0..3 {
            let raw = format!("Subject: {who} {i}\r\n\r\nhello {i}\r\n");
            let b = store.put_blob(raw.as_bytes()).unwrap();
            store.deliver_to_inbox(a.id, &b, raw.len() as u32).unwrap();
        }
    }
    let svc = BackupService::open(store.clone(), dir.path(), None, "mail.example.com")
        .unwrap()
        .with_kdf(cli::test_kdf());
    (dir, store, svc)
}

fn local(path: &std::path::Path) -> TargetInput {
    TargetInput {
        name: "disk".into(),
        kind: "local".into(),
        path: path.to_string_lossy().into_owned(),
        endpoint: String::new(),
        region: String::new(),
        bucket: String::new(),
        prefix: String::new(),
        access_key: String::new(),
        secret_key: Secret::default(),
        path_style: true,
    }
}

fn add_mail(store: &Store, who: &str, subject: &str) {
    let a = store.account_by_address(who).unwrap().unwrap();
    let raw = format!("Subject: {subject}\r\n\r\n{subject}\r\n");
    let b = store.put_blob(raw.as_bytes()).unwrap();
    store.deliver_to_inbox(a.id, &b, raw.len() as u32).unwrap();
}

fn inbox_len(store: &Store, who: &str) -> usize {
    let a = store.account_by_address(who).unwrap().unwrap();
    let m = store.mailbox(a.id, "INBOX").unwrap().unwrap();
    store.messages(m.id).unwrap().len()
}

#[tokio::test]
async fn schedules_chains_retention_and_restore() {
    let (dir, store, svc) = server();
    let backups = tempfile::tempdir().unwrap();
    let t = svc.add_target(&local(backups.path())).unwrap();

    // No passphrase, no backup.
    assert!(matches!(
        svc.backup(t.id, &BackupScope::Server, None, "test").await,
        Err(BackupError::NoPassphrase)
    ));
    let pass = svc.new_passphrase(false).unwrap();
    assert!(
        svc.new_passphrase(false).is_err(),
        "not replaced by accident"
    );
    assert!(svc.set_passphrase(&Secret::new("short"), true).is_err());
    // It is kept sealed, never in the clear.
    let raw = std::fs::read(dir.path().join("backup.db")).unwrap();
    assert!(
        !raw.windows(pass.expose().len())
            .any(|w| w == pass.expose().as_bytes())
    );

    let s = svc
        .add_schedule(&ScheduleSettings {
            name: "nightly".into(),
            target_id: t.id,
            scope: "server".into(),
            every: "daily".into(),
            at_minute: 120,
            weekday: 0,
            full_every: 2,
            keep: 1,
            enabled: true,
        })
        .unwrap();
    let mut kinds = Vec::new();
    let mut ids = Vec::new();
    for round in 0..4 {
        add_mail(&store, "alice@example.com", &format!("round {round}"));
        let s = svc.catalog().schedule(s.id).unwrap().unwrap();
        let a = svc
            .backup(t.id, &BackupScope::Server, Some(&s), "test")
            .await
            .unwrap();
        kinds.push(a.kind.clone());
        ids.push(a.clone());
    }
    assert_eq!(kinds, vec!["full", "incremental", "incremental", "full"]);
    // Incrementals only carry the new message.
    assert_eq!((ids[0].blobs, ids[1].blobs, ids[2].blobs), (7, 1, 1));
    // Keep 1: the first chain was removed when the second full one came.
    for a in &ids[..3] {
        assert!(!backups.path().join(&a.name).exists());
        assert_eq!(
            svc.catalog().archive(&a.id).unwrap().unwrap().status,
            "deleted"
        );
    }
    assert!(backups.path().join(&ids[3].name).exists());

    // Another chain to restore from: full + incremental.
    add_mail(&store, "bob@example.com", "after");
    let s = svc.catalog().schedule(s.id).unwrap().unwrap();
    let inc = svc
        .backup(t.id, &BackupScope::Server, Some(&s), "test")
        .await
        .unwrap();
    assert_eq!(inc.kind, "incremental");
    let rep = svc.verify(&inc.id, None, "test").await.unwrap();
    assert_eq!(rep.blobs, 1);
    assert!(svc.catalog().archive(&inc.id).unwrap().unwrap().verified_at > 0);
    // The full one can't go while the incremental builds on it.
    assert!(matches!(
        svc.delete_archive(&ids[3].id).await,
        Err(BackupError::Conflict(_))
    ));

    // Lose bob, get him back from the incremental chain.
    store.delete_account("bob@example.com").unwrap();
    let r = svc
        .restore(
            &inc.id,
            Some(Scope::Accounts(vec!["bob@example.com".into()])),
            Mode::New,
            None,
            "test",
        )
        .await
        .unwrap();
    assert_eq!(r.accounts_restored, vec!["bob@example.com"]);
    assert_eq!(inbox_len(&store, "bob@example.com"), 4);

    // A mailbox backup, then a merge after mail was lost.
    let one = svc
        .backup(
            t.id,
            &BackupScope::Account("alice@example.com".into()),
            None,
            "test",
        )
        .await
        .unwrap();
    assert_eq!(one.kind, "account");
    let a = store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let ib = store.mailbox(a.id, "INBOX").unwrap().unwrap();
    store.set_flags(ib.id, 1, &["\\Deleted".into()]).unwrap();
    store.expunge(ib.id, None).unwrap();
    let r = svc
        .restore(&one.id, None, Mode::Merge, None, "test")
        .await
        .unwrap();
    assert_eq!(r.messages_merged, 1);
    assert_eq!(inbox_len(&store, "alice@example.com"), 7);

    // A file that disappears from the storage is noticed.
    std::fs::remove_file(backups.path().join(&one.name)).unwrap();
    let scan = svc.scan(t.id).await.unwrap();
    assert_eq!(scan.missing, 1);
    assert!(svc.verify(&one.id, None, "test").await.is_err());
    // Another passphrase can't read the archives.
    svc.set_passphrase(&Secret::new("a different passphrase"), true)
        .unwrap();
    assert!(matches!(
        svc.verify(&inc.id, None, "test").await,
        Err(BackupError::Passphrase)
    ));
    // Unless the old one is given.
    svc.verify(&inc.id, Some(&pass), "test").await.unwrap();
    let runs = svc.runs(100).unwrap();
    assert!(
        runs.iter()
            .any(|r| r.action == "restore" && r.status == "ok")
    );
    assert!(
        runs.iter()
            .all(|r| !r.detail.contains(pass.expose()) && !r.error.contains(pass.expose()))
    );
}

#[tokio::test]
async fn s3_storage_and_a_new_machine() {
    let (endpoint, bucket) = start_s3().await;
    let (dir, store, svc) = server();
    svc.set_passphrase(&Secret::new("correct horse battery staple"), false)
        .unwrap();
    let mut input = local(dir.path());
    input.kind = "s3".into();
    let c = s3_cfg(&endpoint);
    input.endpoint = c.endpoint;
    input.region = c.region;
    input.bucket = c.bucket;
    input.prefix = c.prefix;
    input.access_key = c.access_key;
    input.secret_key = c.secret_key;
    let t = svc.add_target(&input).unwrap();
    // The secret key is sealed in the catalog.
    let raw = std::fs::read(dir.path().join("backup.db")).unwrap();
    assert!(!raw.windows(SK.len()).any(|w| w == SK.as_bytes()));
    svc.test_target(t.id).await.unwrap();

    let full = svc
        .backup(t.id, &BackupScope::Server, None, "test")
        .await
        .unwrap();
    let dom = svc
        .backup(
            t.id,
            &BackupScope::Domain("example.com".into()),
            None,
            "test",
        )
        .await
        .unwrap();
    {
        let b = bucket.lock().unwrap();
        let keys: Vec<&String> = b.objects.keys().collect();
        assert!(
            keys.iter()
                .any(|k| **k == format!("mail/server one/{}", full.name)),
            "{keys:?}"
        );
        // Nothing readable in the bucket.
        let obj = &b.objects[&format!("mail/server one/{}", full.name)];
        assert!(!obj.windows(9).any(|w| w == b"Subject: "));
    }
    svc.verify(&full.id, None, "test").await.unwrap();

    // Restore the domain's mail after both accounts went.
    store.delete_account("alice@example.com").unwrap();
    store.delete_account("bob@example.com").unwrap();
    let r = svc
        .restore(&dom.id, None, Mode::New, None, "test")
        .await
        .unwrap();
    assert_eq!(r.accounts_restored.len(), 2);
    assert_eq!(inbox_len(&store, "alice@example.com"), 3);

    // A list made elsewhere: a second server finds the archives.
    let (_d2, _s2, svc2) = server();
    let t2 = svc2
        .add_target(&{
            let mut i = input.clone();
            i.name = "old bucket".into();
            i
        })
        .unwrap();
    let scan = svc2.scan(t2.id).await.unwrap();
    assert_eq!((scan.found, scan.added), (2, 2));

    // A new machine: restore the whole server straight from the bucket.
    let fresh = tempfile::tempdir().unwrap();
    cli::restore_server_with(
        RestoreServerArgs {
            archive: full.name.clone(),
            data_dir: fresh.path().join("data"),
            config_out: None,
            force: false,
            passphrase_stdin: false,
            s3: S3Args {
                s3_endpoint: Some(endpoint.clone()),
                s3_region: "us-east-1".into(),
                s3_bucket: Some("backups".into()),
                s3_prefix: "mail/server one".into(),
                s3_access_key: Some(AK.into()),
                s3_virtual_host: false,
            },
        },
        Secret::new("correct horse battery staple"),
        Some(Secret::new(SK)),
    )
    .await
    .unwrap();
    let restored = Store::open(&fresh.path().join("data")).unwrap();
    assert_eq!(inbox_len(&restored, "alice@example.com"), 3);
    // The vault key came along, so stored secrets still open there.
    let svc3 = BackupService::open(restored, &fresh.path().join("data"), None, "x").unwrap();
    assert!(svc3.has_passphrase());

    svc.delete_archive(&dom.id).await.unwrap();
    assert!(
        !bucket
            .lock()
            .unwrap()
            .objects
            .keys()
            .any(|k| k.ends_with(&dom.name))
    );
}

#[tokio::test]
async fn s3_multipart_and_wrong_keys() {
    let (endpoint, bucket) = start_s3().await;
    let mut s3 = S3::new(s3_cfg(&endpoint)).unwrap();
    s3.multipart_over = 1000;
    s3.part_size = 700;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("big.rxb");
    let data: Vec<u8> = (0..2500u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(&file, &data).unwrap();
    s3.put_file("big.rxb", &file).await.unwrap();
    assert_eq!(
        bucket.lock().unwrap().objects["mail/server one/big.rxb"],
        data
    );
    let back = dir.path().join("back.rxb");
    assert_eq!(s3.get_file("big.rxb", &back).await.unwrap(), 2500);
    assert_eq!(std::fs::read(&back).unwrap(), data);
    assert_eq!(s3.list().await.unwrap().len(), 1);
    assert!(s3.exists("big.rxb").await.unwrap());
    assert!(!s3.exists("nope.rxb").await.unwrap());
    // A wrong secret is refused, and the error doesn't echo it.
    let mut bad = s3_cfg(&endpoint);
    bad.secret_key = Secret::new("wrong-secret");
    let err = S3::new(bad)
        .unwrap()
        .put_file("x.rxb", &file)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("SignatureDoesNotMatch"), "{err}");
    assert!(!err.to_string().contains("wrong-secret"));
}

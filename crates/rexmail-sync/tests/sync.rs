//! Sync jobs against a real IMAP server on this machine: a second rexmail
//! store with its own IMAP listener plays the "other provider".

use rexmail_auth::{Authenticator, hash_password};
use rexmail_imap::{ImapContext, serve};
use rexmail_store::Store;
use rexmail_sync::{
    Actor, FolderRules, JobSettings, SyncError, SyncService, client::tls::format_fingerprint,
};
use rexmail_vault::Secret;
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;

const PASSWORD: &str = "remote password 1";

fn msg(n: u32, subject: &str) -> String {
    format!(
        "From: Bob <bob@example.org>\r\nTo: alice@example.net\r\nSubject: {subject}\r\nDate: Sat, 12 Dec 2026 10:00:00 +0000\r\nMessage-ID: <{n}.{subject}@example.org>\r\n\r\nBody of message {n}\r\n"
    )
}

/// The other server: a store with one account and an IMAP listener.
struct Remote {
    _dir: tempfile::TempDir,
    store: Store,
    account: i64,
    addr: std::net::SocketAddr,
    fingerprint: String,
}

impl Remote {
    async fn start(implicit_tls: bool) -> Remote {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.add_domain("example.net").unwrap();
        let acc = store
            .create_account("alice@example.net", &hash_password(PASSWORD).unwrap())
            .unwrap();
        let (tls, cert) = rexmail_tls::self_signed("imap.example.net").unwrap();
        let ctx = Arc::new(ImapContext {
            auth: Arc::new(Authenticator::new(
                store.clone(),
                50,
                Duration::from_secs(60),
            )),
            store: store.clone(),
            hostname: "imap.example.net".into(),
            tls: Some(tls),
            timeout: Duration::from_secs(30),
            max_message_size: 10 << 20,
            max_connections: 20,
        });
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, implicit_tls, ctx));
        Remote {
            _dir: dir,
            store,
            account: acc.id,
            addr,
            fingerprint: format_fingerprint(&Sha256::digest(cert.as_ref())),
        }
    }

    fn mailbox(&self, name: &str) -> i64 {
        match self.store.mailbox(self.account, name).unwrap() {
            Some(m) => m.id,
            None => self.store.create_mailbox(self.account, name).unwrap().id,
        }
    }

    fn add(&self, folder: &str, raw: &str, flags: &[&str]) -> u32 {
        let blob = self.store.put_blob(raw.as_bytes()).unwrap();
        let flags: Vec<String> = flags.iter().map(|s| s.to_string()).collect();
        self.store
            .append(
                self.mailbox(folder),
                &blob,
                raw.len() as u32,
                1_800_000_000,
                &flags,
            )
            .unwrap()
    }
}

/// This server: the store mail is copied into, and its sync jobs.
struct Local {
    _dir: tempfile::TempDir,
    store: Store,
    svc: Arc<SyncService>,
    account: i64,
}

impl Local {
    fn new() -> Local {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.add_domain("example.com").unwrap();
        let acc = store.create_account("alice@example.com", "x").unwrap();
        let svc = SyncService::open(store.clone(), dir.path(), "test").unwrap();
        Local {
            _dir: dir,
            store,
            svc,
            account: acc.id,
        }
    }

    fn admin(&self) -> Actor {
        Actor {
            address: "admin@example.com".into(),
            account_id: 0,
            admin: true,
        }
    }

    fn folder(&self, name: &str) -> Vec<rexmail_store::MessageMeta> {
        match self.store.mailbox(self.account, name).unwrap() {
            Some(m) => self.store.messages(m.id).unwrap(),
            None => Vec::new(),
        }
    }
}

fn settings(r: &Remote, security: &str) -> JobSettings {
    JobSettings {
        name: "old provider".into(),
        host: "127.0.0.1".into(),
        port: r.addr.port(),
        security: security.into(),
        fingerprint: r.fingerprint.clone(),
        username: "alice@example.net".into(),
        folders: FolderRules::default(),
        mode: "sync".into(),
        interval_minutes: 60,
        enabled: true,
        sync_flags: true,
        mirror_deletes: true,
        max_age_days: 0,
        max_message_mb: 0,
        rate_messages: 0,
        rate_kbps: 0,
    }
}

#[tokio::test]
async fn imports_then_keeps_in_sync() {
    let remote = Remote::start(true).await;
    remote.add("INBOX", &msg(1, "one"), &["\\Seen"]);
    remote.add("INBOX", &msg(2, "two"), &[]);
    remote.add("Sent", &msg(3, "sent"), &["\\Seen"]);
    remote.add(
        "Work/Clients",
        &msg(4, "client"),
        &["\\Flagged", "$Important"],
    );
    remote.add("Work/Clients", &msg(5, "gone"), &["\\Deleted"]);
    let local = Local::new();
    let job = local
        .svc
        .create_job(
            &local.admin(),
            "alice@example.com",
            &settings(&remote, "tls"),
            &Secret::new(PASSWORD),
        )
        .unwrap();
    // The password is only kept sealed.
    assert!(!job.password_sealed.contains(PASSWORD));

    let run = local.svc.run_job(job.id, "test").await.unwrap();
    assert_eq!(
        run.status,
        "ok",
        "{run:?} {:?}",
        local.svc.db().run_log(run.id)
    );
    assert_eq!(run.counts.copied, 4);
    assert_eq!(run.counts.skipped, 1, "the \\Deleted one is skipped");
    let inbox = local.folder("INBOX");
    assert_eq!(inbox.len(), 2);
    assert_eq!(inbox[0].flags, vec!["\\Seen"]);
    assert_eq!(inbox[0].internal_date, 1_800_000_000);
    assert_eq!(local.folder("Sent").len(), 1);
    let work = local.folder("Work/Clients");
    assert_eq!(work.len(), 1);
    assert_eq!(work[0].flags, vec!["$Important", "\\Flagged"]);
    let raw = local.store.read_blob(&work[0].blob).unwrap();
    assert_eq!(raw, msg(4, "client").as_bytes());
    // The other mailbox was only read: the unread message is still unread.
    let rin = remote.store.messages(remote.mailbox("INBOX")).unwrap();
    assert!(rin[1].flags.is_empty());

    // Nothing new: nothing copied twice.
    let run = local.svc.run_job(job.id, "test").await.unwrap();
    assert_eq!((run.status.as_str(), run.counts.copied), ("ok", 0));
    assert_eq!(local.folder("INBOX").len(), 2);

    // New mail, a flag change and a deletion on the other side.
    remote.add("INBOX", &msg(6, "three"), &[]);
    let rinbox = remote.mailbox("INBOX");
    remote
        .store
        .set_flags(rinbox, 2, &["\\Seen".into(), "\\Answered".into()])
        .unwrap();
    remote
        .store
        .set_flags(rinbox, 1, &["\\Deleted".into()])
        .unwrap();
    remote.store.expunge(rinbox, None).unwrap();
    let run = local.svc.run_job(job.id, "test").await.unwrap();
    assert_eq!(run.status, "ok");
    assert_eq!(run.counts.copied, 1);
    assert_eq!(run.counts.flags_updated, 1);
    assert_eq!(run.counts.deleted, 1);
    let inbox = local.folder("INBOX");
    let subjects: Vec<String> = inbox
        .iter()
        .map(|m| String::from_utf8(local.store.read_blob(&m.blob).unwrap()).unwrap())
        .collect();
    assert_eq!(inbox.len(), 2);
    assert!(subjects[0].contains("Subject: two"));
    assert_eq!(inbox[0].flags, vec!["\\Answered", "\\Seen"]);
    assert!(subjects[1].contains("Subject: three"));

    // The other server renumbers a folder: everything is recognized.
    remote
        .store
        .delete_mailbox(remote.account, "Work/Clients")
        .unwrap();
    // A second later, so the new folder gets a new UIDVALIDITY.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    remote
        .store
        .create_mailbox(remote.account, "Work/Clients")
        .unwrap();
    remote.add("Work/Clients", &msg(4, "client"), &["\\Flagged"]);
    let run = local.svc.run_job(job.id, "test").await.unwrap();
    assert_eq!(run.status, "ok");
    assert_eq!(run.counts.copied, 0);
    assert_eq!(run.counts.duplicates, 1);
    assert_eq!(local.folder("Work/Clients").len(), 1);

    let log = local.svc.db().run_log(run.id).unwrap();
    assert!(log.iter().any(|l| l.message.contains("renumbered")));
    assert!(log.iter().all(|l| !l.message.contains(PASSWORD)));
}

#[tokio::test]
async fn starttls_mapping_and_once() {
    let remote = Remote::start(false).await;
    remote.add("INBOX", &msg(1, "a"), &[]);
    remote.add("Archive/2019", &msg(2, "b"), &[]);
    remote.add("Spam", &msg(3, "c"), &[]);
    let local = Local::new();
    let mut s = settings(&remote, "starttls");
    s.mode = "once".into();
    s.folders = FolderRules {
        exclude: vec!["spam".into()],
        map: FolderRules::parse_map("Archive/* => Old/*").unwrap(),
        prefix: "Imported".into(),
        ..Default::default()
    };
    let job = local
        .svc
        .create_job(
            &local.admin(),
            "alice@example.com",
            &s,
            &Secret::new(PASSWORD),
        )
        .unwrap();
    let report = local.svc.test_saved(&local.admin(), job.id).await.unwrap();
    assert!(report.capabilities.iter().any(|c| c == "IMAP4REV1"));
    let spam = report.folders.iter().find(|f| f.remote == "Spam").unwrap();
    assert_eq!(spam.local, None);
    let run = local.svc.run_job(job.id, "test").await.unwrap();
    assert_eq!(run.status, "ok", "{:?}", local.svc.db().run_log(run.id));
    assert_eq!(local.folder("Imported/INBOX").len(), 1);
    assert_eq!(local.folder("Imported/Old/2019").len(), 1);
    assert!(local.folder("Spam").is_empty() && local.folder("Imported/Spam").is_empty());
    // A finished one-time import switches itself off.
    assert!(!local.svc.db().get(job.id).unwrap().unwrap().enabled);
}

#[tokio::test]
async fn certificates_passwords_and_policy() {
    let remote = Remote::start(true).await;
    let local = Local::new();
    let admin = local.admin();

    // Self-signed without a pin: refused, and the fingerprint is offered.
    let mut s = settings(&remote, "tls");
    s.fingerprint.clear();
    match local.svc.test(&admin, &s, &Secret::new(PASSWORD)).await {
        Err(SyncError::Tls {
            fingerprint: Some(fp),
            ..
        }) => assert_eq!(fp, remote.fingerprint),
        other => panic!("{other:?}"),
    }
    // A wrong pin: refused.
    s.fingerprint = format_fingerprint(&[1u8; 32]);
    assert!(matches!(
        local.svc.test(&admin, &s, &Secret::new(PASSWORD)).await,
        Err(SyncError::Tls { .. })
    ));
    // Wrong password.
    let s = settings(&remote, "tls");
    let err = local
        .svc
        .test(&admin, &s, &Secret::new("wrong"))
        .await
        .unwrap_err();
    assert!(matches!(err, SyncError::Auth(_)), "{err:?}");
    assert!(!err.to_string().contains("wrong"));

    // People may not reach this machine or other ports.
    let user = Actor {
        address: "alice@example.com".into(),
        account_id: local.account,
        admin: false,
    };
    assert!(matches!(
        local
            .svc
            .create_job(&user, "alice@example.com", &s, &Secret::new(PASSWORD)),
        Err(SyncError::Invalid(_))
    ));
    let mut s993 = s.clone();
    s993.port = 993;
    // A literal private address is refused right away...
    assert!(matches!(
        local
            .svc
            .create_job(&user, "alice@example.com", &s993, &Secret::new(PASSWORD)),
        Err(SyncError::Invalid(_))
    ));
    // ...and a name pointing at one when the job connects.
    s993.host = "localhost".into();
    let job = local
        .svc
        .create_job(&user, "alice@example.com", &s993, &Secret::new(PASSWORD))
        .unwrap();
    let run = local.svc.run_job(job.id, "test").await.unwrap();
    assert_eq!(run.status, "error");
    assert!(run.error.contains("private or local"), "{}", run.error);
    // Nor make jobs for someone else, or see theirs.
    local.store.create_account("bob@example.com", "x").unwrap();
    assert!(matches!(
        local
            .svc
            .create_job(&user, "bob@example.com", &s993, &Secret::new(PASSWORD)),
        Err(SyncError::Policy(_))
    ));
    let bobs = local
        .svc
        .create_job(&admin, "bob@example.com", &s, &Secret::new(PASSWORD))
        .unwrap();
    assert!(local.svc.job_for(&user, bobs.id).is_err());
    // Plain IMAP is for admins, and to this machine only.
    let mut plain = s993.clone();
    plain.security = "plain".into();
    assert!(
        local
            .svc
            .create_job(&user, "alice@example.com", &plain, &Secret::new(PASSWORD))
            .is_err()
    );
    // An admin can turn jobs off for people.
    local.svc.set_settings(false, 2).unwrap();
    assert!(matches!(
        local
            .svc
            .create_job(&user, "alice@example.com", &s993, &Secret::new(PASSWORD)),
        Err(SyncError::Policy(_))
    ));
}

#[tokio::test]
async fn stops_and_resumes_without_duplicates() {
    let remote = Remote::start(true).await;
    for i in 0..12 {
        remote.add("INBOX", &msg(i, "bulk"), &[]);
    }
    let local = Local::new();
    let mut s = settings(&remote, "tls");
    // One message a second after a burst of five.
    s.rate_messages = 60;
    let job = local
        .svc
        .create_job(
            &local.admin(),
            "alice@example.com",
            &s,
            &Secret::new(PASSWORD),
        )
        .unwrap();
    let svc = local.svc.clone();
    let id = job.id;
    let task = tokio::spawn(async move { svc.run_job(id, "test").await });
    // Stop it partway.
    for i in 0.. {
        assert!(i < 400, "the run never got halfway");
        tokio::time::sleep(Duration::from_millis(50)).await;
        if local.svc.live(id).is_some_and(|l| l.counts.copied >= 6) {
            assert!(local.svc.cancel(id));
            break;
        }
        assert!(
            !task.is_finished(),
            "the run ended before it could be stopped"
        );
    }
    let run = task.await.unwrap().unwrap();
    assert_eq!(run.status, "stopped");
    let first = local.folder("INBOX").len();
    assert!((6..12).contains(&first), "{first}");

    // Without limits, the next run finishes the rest.
    let mut s = rexmail_sync::cli::settings_of(&local.svc.db().get(id).unwrap().unwrap());
    s.rate_messages = 0;
    local.svc.update_job(&local.admin(), id, &s, None).unwrap();
    let run = local.svc.run_job(id, "test").await.unwrap();
    assert_eq!(run.status, "ok");
    assert_eq!(run.counts.copied as usize, 12 - first);
    assert_eq!(local.folder("INBOX").len(), 12);
}

#[tokio::test]
async fn quota_stops_the_job() {
    let remote = Remote::start(true).await;
    for i in 0..5 {
        remote.add("INBOX", &msg(i, "big"), &[]);
    }
    let local = Local::new();
    local.store.set_quota(local.account, 300).unwrap();
    let job = local
        .svc
        .create_job(
            &local.admin(),
            "alice@example.com",
            &settings(&remote, "tls"),
            &Secret::new(PASSWORD),
        )
        .unwrap();
    let run = local.svc.run_job(job.id, "test").await.unwrap();
    assert_eq!(run.status, "error");
    assert!(run.error.contains("quota"), "{}", run.error);
    assert!(local.folder("INBOX").len() < 5);
}

#[tokio::test]
async fn deleted_account_disables_job() {
    let remote = Remote::start(true).await;
    let local = Local::new();
    let job = local
        .svc
        .create_job(
            &local.admin(),
            "alice@example.com",
            &settings(&remote, "tls"),
            &Secret::new(PASSWORD),
        )
        .unwrap();
    local.store.delete_account("alice@example.com").unwrap();
    let run = local.svc.run_job(job.id, "test").await.unwrap();
    assert_eq!(run.status, "error");
    assert!(!local.svc.db().get(job.id).unwrap().unwrap().enabled);
}

#[tokio::test]
async fn scheduler_runs_due_jobs() {
    let remote = Remote::start(true).await;
    remote.add("INBOX", &msg(1, "scheduled"), &[]);
    let local = Local::new();
    let job = local
        .svc
        .create_job(
            &local.admin(),
            "alice@example.com",
            &settings(&remote, "tls"),
            &Secret::new(PASSWORD),
        )
        .unwrap();
    local.svc.start();
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if local.svc.db().get(job.id).unwrap().unwrap().last_status == "ok" {
            break;
        }
    }
    let j = local.svc.db().get(job.id).unwrap().unwrap();
    assert_eq!(j.last_status, "ok");
    assert!(j.next_run_at > rexmail_store::now() + 3000);
    assert_eq!(local.folder("INBOX").len(), 1);
}

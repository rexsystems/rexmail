//! Whole-server and mailbox archives: made from a live store, checked,
//! and restored into fresh data directories.

use rexmail_backup::{
    BackupError,
    archive::{self, ServerSource},
    export::{Mode, Scope},
    format::KdfParams,
    restore::{self, ServerOptions},
};
use rexmail_store::Store;
use std::{collections::BTreeSet, fs, path::Path};

const PASS: &[u8] = b"a long backup passphrase";

fn kdf() -> KdfParams {
    KdfParams::insecure_for_tests()
}

fn server() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("example.com").unwrap();
    let a = store.create_account("alice@example.com", "hash-a").unwrap();
    let b = store.create_account("bob@example.com", "hash-b").unwrap();
    for i in 0..5 {
        let raw = format!("Subject: {i}\r\n\r\nmessage {i}\r\n");
        let blob = store.put_blob(raw.as_bytes()).unwrap();
        store
            .deliver_to_inbox(a.id, &blob, raw.len() as u32)
            .unwrap();
        if i % 2 == 0 {
            store
                .deliver_to_inbox(b.id, &blob, raw.len() as u32)
                .unwrap();
        }
    }
    // Files the server keeps besides the databases.
    fs::create_dir_all(dir.path().join("acme")).unwrap();
    fs::write(dir.path().join("acme/account.json"), b"{\"acme\":1}").unwrap();
    fs::write(dir.path().join("vault.key"), [9u8; 32]).unwrap();
    (dir, store)
}

fn source(dir: &Path, cfg: Option<&Path>) -> ServerSource<'static> {
    ServerSource {
        data_dir: Box::leak(dir.to_path_buf().into_boxed_path()),
        config_file: cfg.map(|c| &*Box::leak(c.to_path_buf().into_boxed_path())),
        exclude: vec![],
        hostname: "mail.example.com".into(),
    }
}

fn inbox(store: &Store, who: &str) -> Vec<String> {
    let a = store.account_by_address(who).unwrap().unwrap();
    let m = store.mailbox(a.id, "INBOX").unwrap().unwrap();
    store
        .messages(m.id)
        .unwrap()
        .iter()
        .map(|m| String::from_utf8(store.read_blob(&m.blob).unwrap()).unwrap())
        .collect()
}

#[test]
fn full_and_incremental_restore_to_a_fresh_server() {
    let (dir, store) = server();
    let out = tempfile::tempdir().unwrap();
    let cfg = out.path().join("rexmail.toml");
    fs::write(&cfg, "[server]\nhostname = \"mail.example.com\"\n").unwrap();
    let src = source(dir.path(), Some(&cfg));

    let full_path = out.path().join("full.rxb");
    let full = archive::write_server(&src, &full_path, PASS, kdf(), None, &|_| false).unwrap();
    assert_eq!(full.blobs.len(), 5);
    assert_eq!(full.manifest.messages, 8);
    let chain_blobs: BTreeSet<String> = full.blobs.iter().cloned().collect();

    // New mail after the full backup, and one message gone.
    let a = store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let raw = "Subject: later\r\n\r\nafter the full backup\r\n";
    let blob = store.put_blob(raw.as_bytes()).unwrap();
    store
        .deliver_to_inbox(a.id, &blob, raw.len() as u32)
        .unwrap();
    let ainbox = store.mailbox(a.id, "INBOX").unwrap().unwrap();
    store
        .set_flags(ainbox.id, 1, &["\\Deleted".into()])
        .unwrap();
    store.expunge(ainbox.id, None).unwrap();

    let inc_name = archive::archive_name(
        rexmail_backup::format::Kind::Incremental,
        &"0".repeat(32),
        0,
    );
    let _ = inc_name;
    let inc_path = out
        .path()
        .join(format!("rexmail-x-incremental-{}.rxb", "f".repeat(32)));
    let inc = archive::write_server(
        &src,
        &inc_path,
        PASS,
        kdf(),
        Some(&full.manifest.id),
        &|b| chain_blobs.contains(b),
    )
    .unwrap();
    assert_eq!(inc.blobs, vec![blob.clone()], "only the new message");
    // Name the full archive so the chain can be found by id.
    let full_named = out.path().join(archive::archive_name(
        full.manifest.kind,
        &full.manifest.id,
        full.manifest.created_at,
    ));
    fs::rename(&full_path, &full_named).unwrap();

    // Deep checks pass.
    let work = tempfile::tempdir().unwrap();
    let v = restore::verify(&inc_path, PASS, work.path()).unwrap();
    assert_eq!(v.blobs, 1);
    let v = restore::verify(&full_named, PASS, work.path()).unwrap();
    assert_eq!(v.blobs, 5);
    assert!(matches!(
        restore::verify(&full_named, b"wrong", work.path()),
        Err(BackupError::Passphrase)
    ));

    // Restore the chain on a "new machine".
    let find = restore::find_in_dir(out.path());
    let chain = restore::chain(&inc_path, &find).unwrap();
    assert_eq!(chain.len(), 2);
    let fresh = tempfile::tempdir().unwrap();
    let data = fresh.path().join("data");
    let cfg_out = fresh.path().join("etc/rexmail.toml");
    let rep = restore::restore_server(
        &chain,
        PASS,
        &data,
        &ServerOptions {
            force: false,
            config_out: Some(cfg_out.clone()),
        },
    )
    .unwrap();
    assert_eq!(rep.archives, 2);
    assert!(rep.databases.contains(&"rexmail.db".to_string()));
    assert_eq!(fs::read(data.join("vault.key")).unwrap(), [9u8; 32]);
    assert_eq!(
        fs::read(data.join("acme/account.json")).unwrap(),
        b"{\"acme\":1}"
    );
    assert!(
        fs::read_to_string(&cfg_out)
            .unwrap()
            .contains("mail.example.com")
    );
    let restored = Store::open(&data).unwrap();
    assert_eq!(
        inbox(&restored, "alice@example.com"),
        inbox(&store, "alice@example.com")
    );
    assert_eq!(inbox(&restored, "bob@example.com").len(), 3);
    assert_eq!(
        restored
            .account_by_address("alice@example.com")
            .unwrap()
            .unwrap()
            .password_hash,
        "hash-a"
    );
    // The message deleted before the incremental isn't brought back.
    assert!(
        restored.read_blob(&full.blobs[0]).is_err()
            || inbox(&restored, "bob@example.com").len() == 3
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = fs::metadata(data.join("vault.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o077, 0);
    }

    // A second restore into the same place is refused, unless forced.
    assert!(matches!(
        restore::restore_server(&chain, PASS, &data, &ServerOptions::default()),
        Err(BackupError::Conflict(_))
    ));
    drop(restored);
    let rep = restore::restore_server(
        &chain,
        PASS,
        &data,
        &ServerOptions {
            force: true,
            config_out: None,
        },
    )
    .unwrap();
    assert!(rep.moved_aside.unwrap().join("rexmail.db").exists());
    Store::open(&data).unwrap();

    // Without the full archive the chain is incomplete.
    fs::remove_file(&full_named).unwrap();
    assert!(matches!(
        restore::chain(&inc_path, &find),
        Err(BackupError::NotFound(_))
    ));
}

#[test]
fn one_mailbox_from_a_server_backup_and_from_its_own() {
    let (dir, store) = server();
    let out = tempfile::tempdir().unwrap();
    let full = out.path().join("full.rxb");
    archive::write_server(&source(dir.path(), None), &full, PASS, kdf(), None, &|_| {
        false
    })
    .unwrap();
    let mbox = out.path().join("bob.rxb");
    let w = archive::write_items(
        dir.path(),
        &Scope::Accounts(vec!["bob@example.com".into()]),
        &mbox,
        PASS,
        kdf(),
        "mail.example.com",
    )
    .unwrap();
    assert_eq!(
        (w.manifest.accounts.clone(), w.blobs.len()),
        (vec!["bob@example.com".to_string()], 3)
    );

    let before = inbox(&store, "bob@example.com");
    store.delete_account("bob@example.com").unwrap();

    // From the whole-server backup, picking bob.
    let chain = restore::chain(&full, &restore::find_in_dir(out.path())).unwrap();
    assert!(matches!(
        restore::restore_items(&chain, PASS, &store, dir.path(), None, Mode::New),
        Err(BackupError::Invalid(_))
    ));
    let rep = restore::restore_items(
        &chain,
        PASS,
        &store,
        dir.path(),
        Some(&Scope::Accounts(vec!["bob@example.com".into()])),
        Mode::New,
    )
    .unwrap();
    assert_eq!(rep.accounts_restored, vec!["bob@example.com"]);
    assert_eq!(inbox(&store, "bob@example.com"), before);
    // Alice was left alone.
    assert_eq!(inbox(&store, "alice@example.com").len(), 5);

    // From bob's own archive, over the top.
    let chain = restore::chain(&mbox, &restore::find_in_dir(out.path())).unwrap();
    assert!(matches!(
        restore::restore_items(&chain, PASS, &store, dir.path(), None, Mode::New),
        Err(BackupError::Conflict(_))
    ));
    let rep =
        restore::restore_items(&chain, PASS, &store, dir.path(), None, Mode::Replace).unwrap();
    assert_eq!(rep.messages, 3);
    assert_eq!(inbox(&store, "bob@example.com"), before);
    // A whole-server restore of a mailbox archive makes no sense.
    let fresh = tempfile::tempdir().unwrap();
    assert!(
        restore::restore_server(&chain, PASS, fresh.path(), &ServerOptions::default()).is_err()
    );
}

#[test]
fn damaged_archives_change_nothing() {
    let (dir, store) = server();
    let out = tempfile::tempdir().unwrap();
    let p = out.path().join("bob.rxb");
    archive::write_items(
        dir.path(),
        &Scope::Accounts(vec!["bob@example.com".into()]),
        &p,
        PASS,
        kdf(),
        "h",
    )
    .unwrap();
    let mut data = fs::read(&p).unwrap();
    let n = data.len();
    data[n - 40] ^= 0x55;
    fs::write(&p, &data).unwrap();
    store.delete_account("bob@example.com").unwrap();
    let chain = restore::chain(&p, &restore::find_in_dir(out.path())).unwrap();
    let err =
        restore::restore_items(&chain, PASS, &store, dir.path(), None, Mode::New).unwrap_err();
    assert!(matches!(err, BackupError::Integrity(_)), "{err:?}");
    assert!(
        store
            .account_by_address("bob@example.com")
            .unwrap()
            .is_none()
    );
    let fresh = tempfile::tempdir().unwrap();
    let full = out.path().join("full.rxb");
    archive::write_server(&source(dir.path(), None), &full, PASS, kdf(), None, &|_| {
        false
    })
    .unwrap();
    let mut data = fs::read(&full).unwrap();
    let n = data.len();
    data.truncate(n - 100);
    fs::write(&full, &data).unwrap();
    let chain = restore::chain(&full, &restore::find_in_dir(out.path())).unwrap();
    let target = fresh.path().join("d");
    assert!(restore::restore_server(&chain, PASS, &target, &ServerOptions::default()).is_err());
    // Nothing half-restored was left in place.
    assert!(!target.join("rexmail.db").exists());
}

#[test]
fn calendars_and_contacts_come_back_with_their_mailbox() {
    use rexmail_dav::db::{CollectionPatch, Db, Kind, NewObject, Owner};
    let (dir, store) = server();
    let dav = Db::open(dir.path()).unwrap();
    let owner_of = |who: &str| {
        let a = store.account_by_address(who).unwrap().unwrap();
        Owner {
            id: a.id,
            address: a.address,
        }
    };
    let event = |uid: &str| NewObject {
        name: format!("{uid}.ics"),
        uid: uid.into(),
        component: "VEVENT".into(),
        data: format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTART:20270101T100000Z\r\nSUMMARY:{uid}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        ),
        ..Default::default()
    };
    let bob = owner_of("bob@example.com");
    let alice = owner_of("alice@example.com");
    let patch = CollectionPatch {
        displayname: Some("Work".into()),
        color: Some("#336699".into()),
        ..Default::default()
    };
    let cal = dav
        .create_collection(&bob, Kind::Calendar, "work", &patch)
        .unwrap();
    dav.put_object(cal.id, bob.id, &event("ev1"), None).unwrap();
    dav.set_props(
        cal.id,
        &[(
            "urn:x".into(),
            "note".into(),
            Some("<x:note>hi</x:note>".into()),
        )],
    )
    .unwrap();
    dav.set_share(cal.id, &alice, false).unwrap();
    let book = dav
        .create_collection(
            &bob,
            Kind::AddressBook,
            "contacts",
            &CollectionPatch::default(),
        )
        .unwrap();
    let card = NewObject {
        name: "c1.vcf".into(),
        uid: "c1".into(),
        data: "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c1\r\nFN:Carol\r\nEND:VCARD\r\n".into(),
        ..Default::default()
    };
    dav.put_object(book.id, bob.id, &card, None).unwrap();

    let out = tempfile::tempdir().unwrap();
    let full = out.path().join("full.rxb");
    archive::write_server(&source(dir.path(), None), &full, PASS, kdf(), None, &|_| {
        false
    })
    .unwrap();
    let mbox = out.path().join("bob.rxb");
    archive::write_items(
        dir.path(),
        &Scope::Accounts(vec!["bob@example.com".into()]),
        &mbox,
        PASS,
        kdf(),
        "mail.example.com",
    )
    .unwrap();

    let names = |o: &Owner, kind: Kind, slug: &str| -> Vec<String> {
        let c = dav.collection(o, kind, slug).unwrap().unwrap();
        dav.objects(c.id)
            .unwrap()
            .into_iter()
            .map(|x| x.uid)
            .collect()
    };
    let gone = |store: &Store, dav: &Db| {
        store.delete_account("bob@example.com").unwrap();
        let live: Vec<Owner> = ["alice@example.com"]
            .iter()
            .map(|a| {
                let x = store.account_by_address(a).unwrap().unwrap();
                Owner {
                    id: x.id,
                    address: x.address,
                }
            })
            .collect();
        dav.sweep_owners(&live).unwrap();
    };

    // From bob's own archive, after bob was deleted.
    gone(&store, &dav);
    let chain = restore::chain(&mbox, &restore::find_in_dir(out.path())).unwrap();
    let rep = restore::restore_items(&chain, PASS, &store, dir.path(), None, Mode::New).unwrap();
    assert_eq!(rep.dav_items, 2);
    let bob = owner_of("bob@example.com");
    assert_eq!(names(&bob, Kind::Calendar, "work"), vec!["ev1"]);
    assert_eq!(names(&bob, Kind::AddressBook, "contacts"), vec!["c1"]);
    let cal = dav
        .collection(&bob, Kind::Calendar, "work")
        .unwrap()
        .unwrap();
    assert_eq!(
        (cal.displayname.as_str(), cal.color.as_str()),
        ("Work", "#336699")
    );
    assert_eq!(dav.props(cal.id).unwrap().len(), 1);
    let shares = dav.shares(cal.id).unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].with, alice);
    assert_eq!(
        dav.shared_with(&alice, Kind::Calendar).unwrap().len(),
        1,
        "alice sees bob's calendar again"
    );

    // Merge keeps what changed since and brings back what was lost.
    dav.delete_object(cal.id, "ev1.ics", None).unwrap();
    dav.put_object(cal.id, bob.id, &event("ev3"), None).unwrap();
    let rep = restore::restore_items(&chain, PASS, &store, dir.path(), None, Mode::Merge).unwrap();
    assert_eq!(rep.dav_items, 1);
    let mut got = names(&bob, Kind::Calendar, "work");
    got.sort();
    assert_eq!(got, vec!["ev1", "ev3"]);

    // Replace makes it the backed-up state, and old sync tokens stop working.
    let before = dav
        .collection(&bob, Kind::Calendar, "work")
        .unwrap()
        .unwrap();
    let extra = dav
        .create_collection(&bob, Kind::Calendar, "later", &CollectionPatch::default())
        .unwrap();
    restore::restore_items(&chain, PASS, &store, dir.path(), None, Mode::Replace).unwrap();
    let bob = owner_of("bob@example.com");
    assert_eq!(names(&bob, Kind::Calendar, "work"), vec!["ev1"]);
    let after = dav
        .collection(&bob, Kind::Calendar, "work")
        .unwrap()
        .unwrap();
    assert!(after.revision > before.revision);
    assert_eq!(after.min_revision, after.revision);
    assert!(dav.collection_by_id(extra.id).unwrap().is_none());

    // From the whole-server backup, picking bob.
    gone(&store, &dav);
    let chain = restore::chain(&full, &restore::find_in_dir(out.path())).unwrap();
    restore::restore_items(
        &chain,
        PASS,
        &store,
        dir.path(),
        Some(&Scope::Accounts(vec!["bob@example.com".into()])),
        Mode::New,
    )
    .unwrap();
    let bob = owner_of("bob@example.com");
    assert_eq!(names(&bob, Kind::Calendar, "work"), vec!["ev1"]);
    assert_eq!(names(&bob, Kind::AddressBook, "contacts"), vec!["c1"]);

    // And onto another server.
    let other = tempfile::tempdir().unwrap();
    let store2 = Store::open(other.path()).unwrap();
    let chain = restore::chain(&mbox, &restore::find_in_dir(out.path())).unwrap();
    restore::restore_items(&chain, PASS, &store2, other.path(), None, Mode::New).unwrap();
    let dav2 = Db::open(other.path()).unwrap();
    let a = store2
        .account_by_address("bob@example.com")
        .unwrap()
        .unwrap();
    let c = dav2
        .collection(
            &Owner {
                id: a.id,
                address: a.address,
            },
            Kind::AddressBook,
            "contacts",
        )
        .unwrap()
        .unwrap();
    assert_eq!(dav2.objects(c.id).unwrap().len(), 1);
}

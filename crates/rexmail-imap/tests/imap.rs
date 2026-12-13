use base64::{Engine as _, engine::general_purpose::STANDARD};
use rexmail_auth::{Authenticator, hash_password};
use rexmail_imap::{ImapContext, serve};
use rexmail_store::Store;
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const PASSWORD: &str = "correct horse battery";

const MESSAGE: &str = "From: Bob Pop <bob@example.org>\r\nTo: alice@example.com\r\nSubject: Salut\r\nDate: Sat, 12 Dec 2026 10:00:00 +0000\r\nMessage-ID: <1@example.org>\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nhello from bob\r\n--b1\r\nContent-Type: application/pdf; name=f.pdf\r\nContent-Disposition: attachment; filename=f.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--b1--\r\n";

struct Env {
    _dir: tempfile::TempDir,
    store: Store,
    cert: rustls::pki_types::CertificateDer<'static>,
    ctx: Arc<ImapContext>,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("example.com").unwrap();
    store
        .create_account("alice@example.com", &hash_password(PASSWORD).unwrap())
        .unwrap();
    let (tls, cert) = rexmail_tls::self_signed("mail.example.com").unwrap();
    let ctx = Arc::new(ImapContext {
        auth: Arc::new(Authenticator::new(
            store.clone(),
            3,
            Duration::from_secs(60),
        )),
        store: store.clone(),
        hostname: "mail.example.com".into(),
        tls: Some(tls),
        timeout: Duration::from_secs(30),
        max_message_size: 100_000,
        max_connections: 10,
    });
    Env {
        _dir: dir,
        store,
        cert,
        ctx,
    }
}

fn deliver(store: &Store, raw: &str) -> u32 {
    let acc = store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let blob = store.put_blob(raw.as_bytes()).unwrap();
    store
        .deliver_to_inbox(acc.id, &blob, raw.len() as u32)
        .unwrap()
}

async fn start(ctx: Arc<ImapContext>, implicit_tls: bool) -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(serve(l, implicit_tls, ctx));
    addr
}

fn tls_connector(cert: &rustls::pki_types::CertificateDer<'static>) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

struct Client<S> {
    io: BufReader<S>,
    n: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    fn new(s: S) -> Self {
        Client {
            io: BufReader::new(s),
            n: 0,
        }
    }

    /// Reads one response line, with any literals it carries.
    async fn line(&mut self) -> String {
        let mut out = Vec::new();
        loop {
            let mut l = Vec::new();
            let n =
                tokio::time::timeout(Duration::from_secs(10), self.io.read_until(b'\n', &mut l))
                    .await
                    .expect("server answered in time")
                    .unwrap();
            assert!(
                n > 0,
                "connection closed; got so far: {}",
                String::from_utf8_lossy(&out)
            );
            out.extend_from_slice(&l);
            let s = String::from_utf8_lossy(&l);
            let t = s.trim_end();
            if let Some(open) = t.rfind('{')
                && t.ends_with('}')
                && let Ok(len) = t[open + 1..t.len() - 1].parse::<usize>()
            {
                let mut data = vec![0; len];
                self.io.read_exact(&mut data).await.unwrap();
                out.extend_from_slice(&data);
                continue;
            }
            return String::from_utf8_lossy(&out).into_owned();
        }
    }

    async fn send(&mut self, raw: &str) {
        self.io.get_mut().write_all(raw.as_bytes()).await.unwrap();
        self.io.get_mut().flush().await.unwrap();
    }

    /// Sends a tagged command and returns everything up to its tagged reply.
    async fn cmd(&mut self, c: &str) -> String {
        self.n += 1;
        let tag = format!("t{}", self.n);
        self.send(&format!("{tag} {c}\r\n")).await;
        self.until(&tag).await
    }

    async fn until(&mut self, tag: &str) -> String {
        let mut all = String::new();
        loop {
            let l = self.line().await;
            all.push_str(&l);
            if l.starts_with(&format!("{tag} ")) {
                return all;
            }
        }
    }
}

fn last_line(s: &str) -> &str {
    s.trim_end().lines().last().unwrap_or("")
}

#[tokio::test]
async fn starttls_then_login() {
    let e = env();
    let addr = start(e.ctx.clone(), false).await;
    let mut c = Client::new(TcpStream::connect(addr).await.unwrap());
    let greeting = c.line().await;
    assert!(
        greeting.contains("STARTTLS") && greeting.contains("LOGINDISABLED"),
        "{greeting}"
    );
    let r = c
        .cmd(&format!("LOGIN alice@example.com \"{PASSWORD}\""))
        .await;
    assert!(last_line(&r).contains("NO [PRIVACYREQUIRED]"), "{r}");
    assert!(last_line(&c.cmd("SELECT INBOX").await).contains("BAD"));
    assert!(last_line(&c.cmd("STARTTLS").await).contains("OK"));
    let tcp = c.io.into_inner();
    let tls = tls_connector(&e.cert)
        .connect("mail.example.com".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let mut c = Client::new(tls);
    let caps = c.cmd("CAPABILITY").await;
    assert!(
        caps.contains("AUTH=PLAIN") && !caps.contains("STARTTLS"),
        "{caps}"
    );
    let r = c.cmd("LOGIN alice@example.com wrong").await;
    assert!(last_line(&r).contains("NO [AUTHENTICATIONFAILED]"), "{r}");
    let r = c
        .cmd(&format!("LOGIN alice@example.com \"{PASSWORD}\""))
        .await;
    assert!(
        last_line(&r).contains("OK [CAPABILITY") && r.contains("MOVE"),
        "{r}"
    );
    assert!(last_line(&c.cmd("LOGOUT").await).contains("OK"));
}

async fn logged_in(e: &Env) -> Client<tokio_rustls::client::TlsStream<TcpStream>> {
    logged_in_as(e, "alice@example.com").await
}

async fn logged_in_as(e: &Env, who: &str) -> Client<tokio_rustls::client::TlsStream<TcpStream>> {
    let addr = start(e.ctx.clone(), true).await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tls_connector(&e.cert)
        .connect("mail.example.com".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let mut c = Client::new(tls);
    assert!(c.line().await.contains("AUTH=PLAIN"));
    let ir = STANDARD.encode(format!("\0{who}\0{PASSWORD}"));
    let r = c.cmd(&format!("AUTHENTICATE PLAIN {ir}")).await;
    assert!(last_line(&r).contains("OK"), "{r}");
    c
}

#[tokio::test]
async fn mailbox_and_messages() {
    let e = env();
    deliver(&e.store, MESSAGE);
    let mut c = logged_in(&e).await;

    let list = c.cmd("LIST \"\" \"*\"").await;
    assert!(
        list.contains("* LIST (\\HasNoChildren) \"/\" INBOX"),
        "{list}"
    );
    assert!(
        list.contains("(\\HasNoChildren \\Sent) \"/\" Sent"),
        "{list}"
    );
    let r = c.cmd("CREATE Work/2026").await;
    assert!(last_line(&r).contains("OK"), "{r}");
    let list = c.cmd("LIST \"\" %").await;
    assert!(
        list.contains("(\\HasChildren) \"/\" Work") && !list.contains("Work/2026"),
        "{list}"
    );
    let st = c.cmd("STATUS INBOX (MESSAGES UNSEEN UIDNEXT)").await;
    assert!(
        st.contains("* STATUS INBOX (MESSAGES 1 UNSEEN 1 UIDNEXT 2)"),
        "{st}"
    );

    let sel = c.cmd("SELECT INBOX").await;
    assert!(
        sel.contains("* 1 EXISTS") && sel.contains("[UIDNEXT 2]"),
        "{sel}"
    );
    assert!(last_line(&sel).contains("[READ-WRITE]"));

    let f = c
        .cmd("FETCH 1 (FLAGS ENVELOPE BODYSTRUCTURE RFC822.SIZE)")
        .await;
    assert!(f.contains("FLAGS ()"), "{f}");
    assert!(
        f.contains("((\"Bob Pop\" NIL \"bob\" \"example.org\"))"),
        "{f}"
    );
    assert!(f.contains("\"MIXED\" (\"BOUNDARY\" \"b1\")"), "{f}");
    assert!(
        f.contains("(\"attachment\" (\"FILENAME\" \"f.pdf\"))"),
        "{f}"
    );
    assert!(f.contains(&format!("RFC822.SIZE {}", MESSAGE.len())), "{f}");

    let f = c
        .cmd("UID FETCH 1 (BODY.PEEK[1] BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        .await;
    assert!(f.contains("BODY[1] {14}\r\nhello from bob"), "{f}");
    assert!(f.contains("Subject: Salut\r\n\r\n"), "{f}");
    assert!(!f.contains("\\Seen"));
    let f = c.cmd("UID FETCH 1 BODY[]").await;
    assert!(
        f.contains(MESSAGE) && f.contains("FLAGS (\\Seen)") && f.contains("UID 1"),
        "{f}"
    );

    let s = c.cmd("STORE 1 +FLAGS (\\Flagged)").await;
    assert!(s.contains("* 1 FETCH (FLAGS (\\Flagged \\Seen))"), "{s}");
    assert!(c.cmd("SEARCH FLAGGED").await.contains("* SEARCH 1\r\n"));
    assert!(c.cmd("SEARCH UNSEEN").await.contains("* SEARCH\r\n"));
    assert!(
        c.cmd("UID SEARCH BODY bob SUBJECT salut")
            .await
            .contains("* SEARCH 1\r\n")
    );

    // APPEND with a synchronizing literal.
    c.send("a1 APPEND Drafts (\\Draft) {23}\r\n").await;
    assert!(c.line().await.starts_with("+ "));
    c.send("Subject: draft\r\n\r\nbody!\r\n").await;
    let r = c.until("a1").await;
    assert!(
        last_line(&r).contains("[APPENDUID") && last_line(&r).ends_with("1] APPEND completed"),
        "{r}"
    );
    // And a non-synchronizing one (LITERAL+).
    c.send("a2 APPEND INBOX {20+}\r\nSubject: two\r\n\r\nhi\r\n\r\n")
        .await;
    let r = c.until("a2").await;
    assert!(
        r.contains("* 2 EXISTS") && last_line(&r).contains("2] APPEND"),
        "{r}"
    );

    let r = c.cmd("UID COPY 1:2 Archive").await;
    assert!(
        last_line(&r).contains("[COPYUID") && last_line(&r).contains(" 1:2 1:2]"),
        "{r}"
    );
    let r = c.cmd("UID MOVE 2 Trash").await;
    assert!(
        r.contains("* OK [COPYUID") && r.contains("* 2 EXPUNGE"),
        "{r}"
    );
    let r = c.cmd("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    assert!(!r.contains("FETCH"), "{r}");
    let r = c.cmd("EXPUNGE").await;
    assert!(r.contains("* 1 EXPUNGE"), "{r}");
    let st = c.cmd("STATUS Archive (MESSAGES)").await;
    assert!(st.contains("MESSAGES 2"), "{st}");
    assert!(last_line(&c.cmd("COPY 1 Nope").await).contains("NO [TRYCREATE]"));
    assert!(last_line(&c.cmd("FETCH 1 (BOGUS)").await).contains("BAD"));
    assert!(last_line(&c.cmd("CLOSE").await).contains("OK"));
}

#[tokio::test]
async fn changes_from_elsewhere() {
    let e = env();
    deliver(&e.store, MESSAGE);
    deliver(&e.store, "Subject: second\r\n\r\nx\r\n");
    let mut a = logged_in(&e).await;
    let mut b = logged_in(&e).await;
    assert!(a.cmd("SELECT INBOX").await.contains("* 2 EXISTS"));
    assert!(b.cmd("SELECT INBOX").await.contains("* 2 EXISTS"));

    b.cmd("STORE 1 +FLAGS (\\Deleted)").await;
    let r = a.cmd("NOOP").await;
    assert!(r.contains("* 1 FETCH (UID 1 FLAGS (\\Deleted))"), "{r}");
    b.cmd("EXPUNGE").await;
    // No EXPUNGE while answering a FETCH by sequence number...
    let r = a.cmd("FETCH 1:* (UID)").await;
    assert!(
        !r.contains("EXPUNGE") && r.contains("* 2 FETCH (UID 2)"),
        "{r}"
    );
    // ...but on NOOP.
    let r = a.cmd("NOOP").await;
    assert!(r.contains("* 1 EXPUNGE"), "{r}");

    // IDLE learns of new mail.
    a.send("i1 IDLE\r\n").await;
    assert!(a.line().await.starts_with("+ "));
    deliver(&e.store, "Subject: third\r\n\r\ny\r\n");
    let l = a.line().await;
    assert_eq!(l, "* 2 EXISTS\r\n");
    a.send("DONE\r\n").await;
    assert!(last_line(&a.until("i1").await).contains("OK IDLE"));
    let r = a
        .cmd("FETCH 2 (UID BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        .await;
    assert!(r.contains("UID 3") && r.contains("Subject: third"), "{r}");
}

#[tokio::test]
async fn limits() {
    let e = env();
    let mut c = logged_in(&e).await;
    c.send("big APPEND INBOX {200000}\r\n").await;
    let r = c.until("big").await;
    assert!(last_line(&r).contains("NO [TOOBIG]"), "{r}");
    assert!(last_line(&c.cmd("EXAMINE Nope").await).contains("NO"));
    let r = c.cmd("EXAMINE INBOX").await;
    assert!(last_line(&r).contains("[READ-ONLY]"), "{r}");
    assert!(last_line(&c.cmd("STORE 1:* +FLAGS (\\Seen)").await).contains("NO"));
    assert!(last_line(&c.cmd("SEARCH CHARSET KOI8-R ALL").await).contains("BADCHARSET"));
}

#[tokio::test]
async fn quotas() {
    let e = env();
    let acc = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let mut c = logged_in(&e).await;
    // Without a quota there is no quota root.
    let r = c.cmd("GETQUOTAROOT INBOX").await;
    assert!(
        r.contains("* QUOTAROOT INBOX\r\n") && !r.contains("* QUOTA "),
        "{r}"
    );
    assert!(last_line(&c.cmd("GETQUOTA \"\"").await).contains("NO [NONEXISTENT]"));

    e.store.set_quota(acc.id, 4096).unwrap();
    deliver(&e.store, "Subject: one\r\n\r\nhello\r\n");
    let r = c.cmd("GETQUOTAROOT INBOX").await;
    assert!(
        r.contains("* QUOTAROOT INBOX \"\"\r\n") && r.contains("* QUOTA \"\" (STORAGE 1 4)"),
        "{r}"
    );
    assert!(c.cmd("CAPABILITY").await.contains("QUOTA=RES-STORAGE"));
    assert!(last_line(&c.cmd("SETQUOTA \"\" (STORAGE 9)").await).contains("NO"));

    // APPEND and COPY stop at the quota; MOVE still works.
    let big = "x".repeat(5000);
    c.send(&format!("a1 APPEND INBOX {{{}+}}\r\n{big}\r\n", big.len()))
        .await;
    let r = c.until("a1").await;
    assert!(last_line(&r).contains("NO [OVERQUOTA]"), "{r}");
    let inbox = e.store.mailbox(acc.id, "INBOX").unwrap().unwrap();
    let blob = e.store.put_blob(b"x").unwrap();
    e.store.append(inbox.id, &blob, 3000, 0, &[]).unwrap();
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("COPY 1:* Archive").await;
    assert!(last_line(&r).contains("NO [OVERQUOTA]"), "{r}");
    let r = c.cmd("MOVE 1 Archive").await;
    assert!(last_line(&r).contains("OK"), "{r}");
}

#[tokio::test]
async fn shared_folders_follow_their_rights() {
    let e = env();
    e.store
        .create_account("bob@example.com", &hash_password(PASSWORD).unwrap())
        .unwrap();
    deliver(&e.store, MESSAGE);
    let mut alice = logged_in(&e).await;
    let mut bob = logged_in_as(&e, "bob@example.com").await;

    // Nothing is shared at first.
    let caps = bob.cmd("CAPABILITY").await;
    assert!(
        caps.contains(" ACL ") && caps.contains("RIGHTS=texk"),
        "{caps}"
    );
    assert!(bob.cmd("NAMESPACE").await.contains("((\"Shared/\" \"/\"))"));
    assert!(!bob.cmd("LIST \"\" \"*\"").await.contains("Shared"));
    let r = bob.cmd("SELECT \"Shared/alice@example.com/INBOX\"").await;
    assert!(last_line(&r).contains("NO [NONEXISTENT]"), "{r}");

    // Alice shares her inbox to read and keep seen state.
    let r = alice.cmd("SETACL INBOX bob@example.com rls").await;
    assert!(last_line(&r).contains("OK"), "{r}");
    let r = alice.cmd("GETACL INBOX").await;
    assert!(
        r.contains("* ACL INBOX alice@example.com lrswipkxtea bob@example.com lrs"),
        "{r}"
    );
    assert!(
        alice
            .cmd("LISTRIGHTS INBOX bob@example.com")
            .await
            .contains("\"\" l r s w i p t e")
    );
    assert!(last_line(&alice.cmd("SETACL INBOX bob@example.com lra").await).contains("NO"));
    assert!(last_line(&alice.cmd("SETACL INBOX alice@example.com lr").await).contains("NO"));

    let r = bob.cmd("LIST \"\" \"*\"").await;
    assert!(
        r.contains("(\\Noselect \\HasChildren) \"/\" Shared\r\n"),
        "{r}"
    );
    assert!(r.contains("\"/\" Shared/alice@example.com/INBOX"), "{r}");
    let r = bob.cmd("LIST \"\" \"Shared/%\"").await;
    assert!(
        r.contains("Shared/alice@example.com\r\n") && !r.contains("INBOX"),
        "{r}"
    );
    let r = bob
        .cmd("STATUS \"Shared/alice@example.com/INBOX\" (MESSAGES UNSEEN)")
        .await;
    assert!(r.contains("(MESSAGES 1 UNSEEN 1)"), "{r}");
    let r = bob.cmd("MYRIGHTS \"Shared/alice@example.com/INBOX\"").await;
    assert!(
        r.contains("MYRIGHTS Shared/alice@example.com/INBOX lrs"),
        "{r}"
    );
    assert!(
        last_line(&bob.cmd("GETACL \"Shared/alice@example.com/INBOX\"").await)
            .contains("NO [NOPERM]")
    );

    let r = bob.cmd("SELECT \"Shared/alice@example.com/INBOX\"").await;
    assert!(
        r.contains("PERMANENTFLAGS (\\Seen)") && last_line(&r).contains("READ-WRITE"),
        "{r}"
    );
    let r = bob.cmd("FETCH 1 BODY[TEXT]").await;
    assert!(r.contains("hello from bob") && r.contains("\\Seen"), "{r}");
    assert!(last_line(&bob.cmd("STORE 1 +FLAGS (\\Flagged)").await).contains("NO [NOPERM]"));
    assert!(last_line(&bob.cmd("STORE 1 FLAGS (\\Seen)").await).contains("NO [NOPERM]"));
    assert!(last_line(&bob.cmd("STORE 1 -FLAGS (\\Seen)").await).contains("OK"));
    assert!(last_line(&bob.cmd("EXPUNGE").await).contains("NO [NOPERM]"));
    assert!(last_line(&bob.cmd("MOVE 1 INBOX").await).contains("NO [NOPERM]"));
    // Copying out is reading; it lands in Bob's own inbox.
    assert!(last_line(&bob.cmd("COPY 1 INBOX").await).contains("OK"));
    let r = bob
        .cmd("APPEND \"Shared/alice@example.com/INBOX\" {5+}\r\nhello")
        .await;
    assert!(last_line(&r).contains("NO [NOPERM]"), "{r}");
    assert!(
        last_line(&bob.cmd("CREATE \"Shared/alice@example.com/New\"").await)
            .contains("NO [NOPERM]")
    );
    assert!(
        last_line(&bob.cmd("DELETE \"Shared/alice@example.com/INBOX\"").await)
            .contains("NO [NOPERM]")
    );
    assert!(last_line(&bob.cmd("CREATE Shared").await).contains("NO [NOPERM]"));

    // With i, Bob can file mail into it.
    assert!(last_line(&alice.cmd("SETACL INBOX bob@example.com +i").await).contains("OK"));
    bob.cmd("SELECT INBOX").await;
    let r = bob.cmd("COPY 1 \"Shared/alice@example.com/INBOX\"").await;
    assert!(last_line(&r).contains("OK [COPYUID"), "{r}");
    let r = alice.cmd("STATUS INBOX (MESSAGES)").await;
    assert!(r.contains("MESSAGES 2"), "{r}");

    // Taking the share away hides the folder again.
    assert!(last_line(&alice.cmd("DELETEACL INBOX bob@example.com").await).contains("OK"));
    let r = bob.cmd("SELECT \"Shared/alice@example.com/INBOX\"").await;
    assert!(last_line(&r).contains("NO [NONEXISTENT]"), "{r}");
    assert!(!bob.cmd("LIST \"\" \"*\"").await.contains("Shared"));
}

#[tokio::test]
async fn an_own_folder_called_shared_stays_reachable() {
    let e = env();
    let bob_acc = e
        .store
        .create_account("bob@example.com", &hash_password(PASSWORD).unwrap())
        .unwrap();
    // Made before, or through the webmail.
    e.store.create_mailbox(bob_acc.id, "Shared").unwrap();
    deliver(&e.store, MESSAGE);
    let mut alice = logged_in(&e).await;
    let mut bob = logged_in_as(&e, "bob@example.com").await;
    let r = bob.cmd("SELECT Shared").await;
    assert!(last_line(&r).contains("OK"), "{r}");

    assert!(last_line(&alice.cmd("SETACL INBOX bob@example.com lr").await).contains("OK"));
    let r = bob.cmd("LIST \"\" \"*\"").await;
    assert_eq!(r.matches("\"/\" Shared\r\n").count(), 1, "{r}");
    assert!(r.contains("(\\HasChildren) \"/\" Shared\r\n"), "{r}");
    let r = bob.cmd("SELECT Shared").await;
    assert!(last_line(&r).contains("OK"), "{r}");
    let r = bob.cmd("SELECT \"Shared/alice@example.com/INBOX\"").await;
    assert!(
        r.contains("1 EXISTS") && last_line(&r).contains("OK"),
        "{r}"
    );

    // No new folders go there, but the old one can move away.
    let r = bob.cmd("CREATE \"Shared/new\"").await;
    assert!(last_line(&r).contains("NO [NOPERM]"), "{r}");
    let r = bob.cmd("RENAME Shared \"Shared/again\"").await;
    assert!(last_line(&r).contains("NO [NOPERM]"), "{r}");
    let r = bob.cmd("SUBSCRIBE Shared").await;
    assert!(last_line(&r).contains("OK"), "{r}");
    let r = bob.cmd("RENAME Shared \"Old shared\"").await;
    assert!(last_line(&r).contains("OK"), "{r}");
    let r = bob.cmd("LIST \"\" \"*\"").await;
    assert!(
        r.contains("\"/\" \"Old shared\"")
            && r.contains("(\\Noselect \\HasChildren) \"/\" Shared\r\n"),
        "{r}"
    );
}

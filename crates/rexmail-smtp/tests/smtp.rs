use rexmail_auth::{Authenticator, hash_password};
use rexmail_smtp::{Mode, SmtpContext, serve};
use rexmail_store::Store;
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const PASSWORD: &str = "correct horse battery";

struct Env {
    _dir: tempfile::TempDir,
    store: Store,
    cert: rustls::pki_types::CertificateDer<'static>,
    ctx: Arc<SmtpContext>,
}

fn env() -> Env {
    env_with(None)
}

fn env_with(filter: Option<Arc<rexmail_filter::Filter>>) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("example.com").unwrap();
    store
        .create_account("alice@example.com", &hash_password(PASSWORD).unwrap())
        .unwrap();
    store
        .create_account("bob@example.com", &hash_password(PASSWORD).unwrap())
        .unwrap();
    store
        .add_alias("hello@example.com", "alice@example.com")
        .unwrap();
    rexmail_mailauth::ensure_keys(&store, "example.com", 1_797_086_400).unwrap();
    let (tls, cert) = rexmail_tls::self_signed("mail.example.com").unwrap();
    let ctx = Arc::new(SmtpContext {
        auth: Arc::new(Authenticator::new(
            store.clone(),
            3,
            Duration::from_secs(60),
        )),
        store: store.clone(),
        hostname: "mail.example.com".into(),
        tls: Some(tls),
        max_message_size: 10_000,
        max_recipients: 5,
        timeout: Duration::from_secs(10),
        max_connections: 10,
        delivery: Arc::new(rexmail_delivery::Delivery::new(
            store.clone(),
            "mail.example.com",
        )),
        filter,
        greylist: None,
        antivirus: None,
    });
    Env {
        _dir: dir,
        store,
        cert,
        ctx,
    }
}

/// The delivery log, newest first: direction, status, recipient, detail.
fn logged(store: &Store) -> Vec<(String, String, String, String)> {
    let all = store.deliveries(&Default::default()).unwrap();
    all.into_iter()
        .map(|e| (e.direction, e.status, e.recipient, e.detail))
        .collect()
}

fn entry(d: &str, s: &str, to: &str, why: &str) -> (String, String, String, String) {
    (d.into(), s.into(), to.into(), why.into())
}

async fn start(ctx: Arc<SmtpContext>, mode: Mode) -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(serve(l, mode, ctx));
    addr
}

struct Client<S> {
    io: BufReader<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// Reads a full (possibly multi-line) reply and returns its last line.
    async fn reply(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            self.io.read_line(&mut line).await.unwrap();
            all.push_str(&line);
            if line.len() < 4 || line.as_bytes()[3] == b' ' {
                return all;
            }
        }
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.io
            .get_mut()
            .write_all(format!("{c}\r\n").as_bytes())
            .await
            .unwrap();
        self.reply().await
    }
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

#[tokio::test]
async fn inbound_delivers_to_local_users_only() {
    let e = env();
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    assert!(c.reply().await.starts_with("220 mail.example.com"));
    let ehlo = c.cmd("EHLO sender.example.org").await;
    assert!(ehlo.contains("STARTTLS"));
    assert!(!ehlo.contains("AUTH"), "inbound must never offer AUTH");
    assert!(
        c.cmd("MAIL FROM:<x@sender.example.org> SIZE=100")
            .await
            .starts_with("250")
    );
    assert!(
        c.cmd("RCPT TO:<someone@elsewhere.net>")
            .await
            .starts_with("554")
    );
    assert!(
        c.cmd("RCPT TO:<ghost@example.com>")
            .await
            .starts_with("550")
    );
    assert!(
        c.cmd("RCPT TO:<Alice@EXAMPLE.com>")
            .await
            .starts_with("250")
    );
    assert!(
        c.cmd("RCPT TO:<hello@example.com>")
            .await
            .starts_with("250")
    );
    assert!(c.cmd("RCPT TO:<bob@example.com>").await.starts_with("250"));
    assert!(c.cmd("DATA").await.starts_with("354"));
    let r = c.cmd("Subject: test\r\n\r\nHello\r\n..dot line\r\n.").await;
    assert!(r.starts_with("250"), "{r}");
    assert!(c.cmd("QUIT").await.starts_with("221"));

    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let inbox = e.store.mailbox(alice.id, "INBOX").unwrap().unwrap();
    let msgs = e.store.messages(inbox.id).unwrap();
    assert_eq!(msgs.len(), 1, "alias and address count once");
    let raw = String::from_utf8(e.store.read_blob(&msgs[0].blob).unwrap()).unwrap();
    assert!(
        raw.starts_with("Return-Path: <x@sender.example.org>\r\nReceived: from sender.example.org")
    );
    assert!(raw.ends_with("Hello\r\n.dot line\r\n"));
    let bob = e
        .store
        .account_by_address("bob@example.com")
        .unwrap()
        .unwrap();
    let bob_inbox = e.store.mailbox(bob.id, "INBOX").unwrap().unwrap();
    assert_eq!(e.store.messages(bob_inbox.id).unwrap().len(), 1);
}

#[tokio::test]
async fn inbound_checks_senders() {
    let dns = rexmail_filter::testdns::FakeDns::start().await.unwrap();
    dns.records
        .txt("example.org", "v=spf1 ip4:192.0.2.1 -all")
        .txt("_dmarc.example.org", "v=DMARC1; p=reject");
    let filter = rexmail_filter::Filter::new(
        dns.authenticator(),
        rexmail_filter::FilterConfig::new("mail.example.com"),
    );
    let e = env_with(Some(Arc::new(filter)));
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO sender.example.org").await;

    // Someone pretending to be example.org, which asks for refusal.
    c.cmd("MAIL FROM:<boss@example.org>").await;
    c.cmd("RCPT TO:<alice@example.com>").await;
    c.cmd("DATA").await;
    let r = c
        .cmd("From: boss@example.org\r\nSubject: pay now\r\n\r\nPay.\r\n.")
        .await;
    assert!(r.starts_with("550 5.7.1"), "{r}");

    // A domain with no records gets in, with the results and without the
    // results header the sender made up.
    c.cmd("MAIL FROM:<friend@example.net>").await;
    c.cmd("RCPT TO:<alice@example.com>").await;
    c.cmd("DATA").await;
    let r = c
        .cmd(
            "Authentication-Results: mail.example.com; dmarc=pass\r\n\
             From: friend@example.net\r\nSubject: hi\r\n\r\nHi.\r\n.",
        )
        .await;
    assert!(r.starts_with("250"), "{r}");
    c.cmd("QUIT").await;

    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let inbox = e.store.mailbox(alice.id, "INBOX").unwrap().unwrap();
    let msgs = e.store.messages(inbox.id).unwrap();
    assert_eq!(msgs.len(), 1);
    let raw = String::from_utf8(e.store.read_blob(&msgs[0].blob).unwrap()).unwrap();
    assert_eq!(raw.matches("Authentication-Results:").count(), 1, "{raw}");
    assert!(raw.contains("spf=none"), "{raw}");
    assert!(!raw.contains("dmarc=pass"), "{raw}");
    assert!(raw.contains("X-Spam-Status: No"), "{raw}");
}

#[tokio::test]
async fn forwarding_hosts_skip_the_sender_checks() {
    let dns = rexmail_filter::testdns::FakeDns::start().await.unwrap();
    dns.records
        .txt("example.org", "v=spf1 ip4:192.0.2.1 -all")
        .txt("_dmarc.example.org", "v=DMARC1; p=reject");
    let filter = rexmail_filter::Filter::new(
        dns.authenticator(),
        rexmail_filter::FilterConfig::new("mail.example.com"),
    );
    let e = env_with(Some(Arc::new(filter)));
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let forwarded = "From: boss@example.org\r\nSubject: forwarded\r\n\r\nHi.";

    // Straight from an unknown server, DMARC asks for refusal.
    let r = send_inbound(addr, "boss@example.org", forwarded).await;
    assert!(r.starts_with("550 5.7.1"), "{r}");

    // The same message through a forwarding host gets in, still scored.
    let host = rexmail_store::HostPattern::parse("127.0.0.0/24").unwrap();
    let fh = e.store.add_forwarding_host(&host, true, "").unwrap();
    let r = send_inbound(addr, "boss@example.org", forwarded).await;
    assert!(r.starts_with("250"), "{r}");

    // Without spam scoring, no verdict header is added.
    e.store.set_forwarding_host(fh.id, false, "").unwrap();
    let r = send_inbound(addr, "boss@example.org", forwarded).await;
    assert!(r.starts_with("250"), "{r}");

    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let inbox = e.store.mailbox(alice.id, "INBOX").unwrap().unwrap();
    let msgs = e.store.messages(inbox.id).unwrap();
    assert_eq!(msgs.len(), 2);
    let read = |i: usize| String::from_utf8(e.store.read_blob(&msgs[i].blob).unwrap()).unwrap();
    let (first, second) = (read(0), read(1));
    assert!(first.contains("X-Spam-Status"), "{first}");
    assert!(!second.contains("X-Spam-Status"), "{second}");
    assert!(second.contains("spf=fail"), "{second}");
}

/// Sends one message on a fresh inbound connection; returns the reply.
async fn send_inbound(addr: std::net::SocketAddr, from: &str, message: &str) -> String {
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO sender.example.net").await;
    c.cmd(&format!("MAIL FROM:<{from}>")).await;
    c.cmd("RCPT TO:<alice@example.com>").await;
    c.cmd("DATA").await;
    let r = c.cmd(&format!("{message}\r\n.")).await;
    c.cmd("QUIT").await;
    r
}

const SPAMMY: &str = "From: win@example.net\r\nSubject: AI CASTIGAT UN PREMIU\r\n\
    X-Spam-Status: No, score=-100\r\nContent-Type: text/html\r\n\r\n\
    <a href=\"http://192.0.2.4/premiu\">aici</a>";
const VIRUS_LIKE: &str = "From: win@example.net\r\nSubject: Factura\r\n\
    Content-Type: multipart/mixed; boundary=b\r\n\r\n\
    --b\r\nContent-Type: text/plain\r\n\r\nVezi factura.\r\n\
    --b\r\nContent-Type: application/octet-stream\r\n\
    Content-Disposition: attachment; filename=factura.pdf.exe\r\n\r\nTVqQ\r\n--b--";

#[tokio::test]
async fn spam_goes_to_junk_or_quarantine_by_score() {
    let dns = rexmail_filter::testdns::FakeDns::start().await.unwrap();
    let e = env_with(None);
    let filter = rexmail_filter::Filter::new(
        dns.authenticator(),
        rexmail_filter::FilterConfig::new("mail.example.com"),
    )
    .with_store(e.store.clone());
    let e = Env {
        ctx: Arc::new(SmtpContext {
            filter: Some(Arc::new(filter)),
            greylist: None,
            antivirus: None,
            ..clone_ctx(&e.ctx)
        }),
        ..e
    };
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();

    assert!(
        send_inbound(addr, "win@example.net", SPAMMY)
            .await
            .starts_with("250")
    );
    let junk = e.store.mailbox(alice.id, "Junk").unwrap().unwrap();
    let msgs = e.store.messages(junk.id).unwrap();
    assert_eq!(msgs.len(), 1, "spam lands in Junk");
    let raw = String::from_utf8(e.store.read_blob(&msgs[0].blob).unwrap()).unwrap();
    assert!(raw.contains("X-Spam-Status: Yes"), "{raw}");
    assert!(
        !raw.contains("score=-100"),
        "the sender's verdict is removed"
    );
    assert!(raw.contains("LINK_TO_IP_ADDRESS"), "{raw}");

    assert!(
        send_inbound(addr, "win@example.net", VIRUS_LIKE)
            .await
            .starts_with("250")
    );
    let held = e.store.quarantine(Some(alice.id), 10).unwrap();
    assert_eq!(held.len(), 1, "a dangerous attachment is held back");
    assert_eq!(held[0].header_from, "win@example.net");
    assert_eq!(held[0].subject, "Factura");

    // Alice trusts the sender: everything from it reaches the inbox.
    e.store
        .add_spam_list(
            Some(alice.id),
            rexmail_store::ListKind::Allow,
            "example.net",
        )
        .unwrap();
    assert!(
        send_inbound(addr, "win@example.net", VIRUS_LIKE)
            .await
            .starts_with("250")
    );
    let inbox = e.store.mailbox(alice.id, "INBOX").unwrap().unwrap();
    assert_eq!(e.store.messages(inbox.id).unwrap().len(), 1);

    let log = logged(&e.store);
    let to = "alice@example.com";
    assert_eq!(log[0], entry("in", "delivered", to, "filed in INBOX"));
    assert_eq!((log[1].1.as_str(), log[1].2.as_str()), ("held", to));
    assert!(log[1].3.starts_with("spam score"), "{log:?}");
    assert_eq!(log[2], entry("in", "delivered", to, "filed in Junk"));
    assert!(rexmail_metrics::SPAM.get(["junk"]) >= 1);
    assert!(rexmail_metrics::SPAM.get(["quarantine"]) >= 1);
}

#[tokio::test]
async fn very_spammy_mail_is_refused_unless_allowed() {
    let dns = rexmail_filter::testdns::FakeDns::start().await.unwrap();
    let e = env_with(None);
    let mut config = rexmail_filter::FilterConfig::new("mail.example.com");
    config.reject_score = 10.0;
    let filter = rexmail_filter::Filter::new(dns.authenticator(), config);
    let e = Env {
        ctx: Arc::new(SmtpContext {
            filter: Some(Arc::new(filter)),
            greylist: None,
            antivirus: None,
            ..clone_ctx(&e.ctx)
        }),
        ..e
    };
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let r = send_inbound(addr, "win@example.net", VIRUS_LIKE).await;
    assert!(r.starts_with("550 5.7.1"), "{r}");
    let e1 = &e.store.deliveries(&Default::default()).unwrap()[0];
    assert_eq!(
        (e1.status.as_str(), e1.direction.as_str()),
        ("rejected", "in")
    );
    assert_eq!(
        (e1.sender.as_str(), e1.server.as_str()),
        ("win@example.net", "127.0.0.1")
    );
    assert!(e1.detail.contains("looks like spam"), "{e1:?}");
    assert!(rexmail_metrics::SPAM.get(["refused"]) >= 1);

    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    e.store
        .add_spam_list(
            Some(alice.id),
            rexmail_store::ListKind::Allow,
            "win@example.net",
        )
        .unwrap();
    let r = send_inbound(addr, "win@example.net", VIRUS_LIKE).await;
    assert!(r.starts_with("250"), "{r}");
}

fn clone_ctx(c: &SmtpContext) -> SmtpContext {
    SmtpContext {
        store: c.store.clone(),
        auth: c.auth.clone(),
        hostname: c.hostname.clone(),
        tls: c.tls.clone(),
        max_message_size: c.max_message_size,
        max_recipients: c.max_recipients,
        timeout: c.timeout,
        max_connections: c.max_connections,
        delivery: c.delivery.clone(),
        filter: c.filter.clone(),
        greylist: c.greylist,
        antivirus: c.antivirus.clone(),
    }
}

#[tokio::test]
async fn inbound_rejects_big_messages() {
    let e = env();
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO a.example").await;
    assert!(
        c.cmd("MAIL FROM:<x@a.example> SIZE=999999")
            .await
            .starts_with("552")
    );
    c.cmd("MAIL FROM:<x@a.example>").await;
    c.cmd("RCPT TO:<alice@example.com>").await;
    c.cmd("DATA").await;
    let big = "x".repeat(900);
    let mut body = String::new();
    for _ in 0..20 {
        body.push_str(&big);
        body.push_str("\r\n");
    }
    body.push('.');
    assert!(c.cmd(&body).await.starts_with("552"));
    // The session still works after a rejected message.
    assert!(c.cmd("NOOP").await.starts_with("250"));
}

#[tokio::test]
async fn submission_requires_tls_and_auth() {
    let e = env();
    let addr = start(e.ctx.clone(), Mode::Submission).await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut c = Client {
        io: BufReader::new(tcp),
    };
    c.reply().await;
    let ehlo = c.cmd("EHLO client").await;
    assert!(!ehlo.contains("AUTH"), "no AUTH before TLS");
    assert!(
        c.cmd("AUTH PLAIN AGFsaWNlQGV4YW1wbGUuY29tAHg=")
            .await
            .starts_with("530")
    );
    assert!(
        c.cmd("MAIL FROM:<alice@example.com>")
            .await
            .starts_with("530")
    );
    assert!(c.cmd("STARTTLS").await.starts_with("220"));

    let tcp = c.io.into_inner();
    let tls = tls_connector(&e.cert)
        .connect("mail.example.com".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let mut c = Client {
        io: BufReader::new(tls),
    };
    assert!(c.cmd("EHLO client").await.contains("AUTH PLAIN LOGIN"));

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let bad = STANDARD.encode(b"\0alice@example.com\0wrong password");
    assert!(c.cmd(&format!("AUTH PLAIN {bad}")).await.starts_with("535"));
    // AUTH LOGIN with challenges.
    assert!(c.cmd("AUTH LOGIN").await.starts_with("334"));
    assert!(
        c.cmd(&STANDARD.encode("alice@example.com"))
            .await
            .starts_with("334")
    );
    assert!(c.cmd(&STANDARD.encode(PASSWORD)).await.starts_with("235"));

    assert!(
        c.cmd("MAIL FROM:<bob@example.com>")
            .await
            .starts_with("553")
    );
    // The From header must also be an address alice may send as.
    for (data, code) in [
        ("Subject: no from\r\n\r\nbody\r\n.", "550"),
        (
            "From: bob@example.com\r\nSubject: hi\r\n\r\nbody\r\n.",
            "550",
        ),
        (
            "From: Alice <hello@example.com>\r\nTo: friend@remote.example\r\nSubject: hi\r\n\r\nbody\r\n.",
            "250",
        ),
    ] {
        assert!(
            c.cmd("MAIL FROM:<hello@example.com>")
                .await
                .starts_with("250")
        );
        assert!(
            c.cmd("RCPT TO:<friend@remote.example>")
                .await
                .starts_with("250")
        );
        assert!(c.cmd("RCPT TO:<bob@example.com>").await.starts_with("250"));
        assert!(c.cmd("DATA").await.starts_with("354"));
        let r = c.cmd(data).await;
        assert!(r.starts_with(code), "{data:?}: {r}");
    }

    let due = e.store.due(10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].recipient, "friend@remote.example");
    assert_eq!(due[0].sender, "hello@example.com");
    let raw = String::from_utf8(e.store.read_blob(&due[0].blob).unwrap()).unwrap();
    assert!(raw.starts_with("Received: ") && raw.contains("with ESMTPSA"));
    assert!(!raw.contains("Return-Path"));
    // Signed with both keys of example.com, after the missing headers were
    // added, so they are covered by the signature.
    assert_eq!(raw.matches("DKIM-Signature: ").count(), 2);
    assert!(raw.contains("d=example.com") && raw.contains("s=rsa202612"));
    let sig_end = raw.rfind("DKIM-Signature: ").unwrap();
    let date = raw.find("\r\nDate: ").unwrap();
    let mid = raw.find("\r\nMessage-ID: <").unwrap();
    assert!(date > sig_end && mid > sig_end);
}

#[tokio::test]
async fn starttls_rejects_pipelined_plaintext() {
    let e = env();
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO a.example").await;
    let r = c.cmd("STARTTLS\r\nMAIL FROM:<evil@a.example>").await;
    assert!(r.starts_with("554"), "{r}");
}

#[tokio::test]
async fn implicit_tls_port() {
    let e = env();
    let addr = start(e.ctx.clone(), Mode::SubmissionTls).await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tls_connector(&e.cert)
        .connect("mail.example.com".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let mut c = Client {
        io: BufReader::new(tls),
    };
    assert!(c.reply().await.starts_with("220"));
    let ehlo = c.cmd("EHLO client").await;
    assert!(ehlo.contains("AUTH PLAIN LOGIN") && !ehlo.contains("STARTTLS"));
}

#[tokio::test]
async fn mailboxes_that_ask_for_tls_refuse_plain_mail() {
    let e = env();
    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    e.store
        .set_account_tls(
            alice.id,
            rexmail_store::AccountTls {
                require_in: true,
                require_out: false,
            },
        )
        .unwrap();
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO sender.example.org").await;
    assert!(
        c.cmd("MAIL FROM:<x@sender.example.org>")
            .await
            .starts_with("250")
    );
    let r = c.cmd("RCPT TO:<hello@example.com>").await;
    assert!(r.starts_with("530 5.7.0"), "{r}");
    assert!(c.cmd("RCPT TO:<bob@example.com>").await.starts_with("250"));
    c.cmd("RSET").await;

    // Over TLS the same mailbox takes it.
    assert!(c.cmd("STARTTLS").await.starts_with("220"));
    let tls = tls_connector(&e.cert)
        .connect("mail.example.com".try_into().unwrap(), c.io.into_inner())
        .await
        .unwrap();
    let mut c = Client {
        io: BufReader::new(tls),
    };
    c.cmd("EHLO sender.example.org").await;
    assert!(
        c.cmd("MAIL FROM:<x@sender.example.org>")
            .await
            .starts_with("250")
    );
    assert!(
        c.cmd("RCPT TO:<alice@example.com>")
            .await
            .starts_with("250")
    );
}

#[tokio::test]
async fn full_mailboxes_refuse_new_mail() {
    let e = env();
    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    e.store.set_quota(alice.id, 1000).unwrap();
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO sender.example.org").await;
    // A message bigger than the room left is refused when its size is known.
    assert!(
        c.cmd("MAIL FROM:<x@sender.example.org> SIZE=5000")
            .await
            .starts_with("250")
    );
    let r = c.cmd("RCPT TO:<alice@example.com>").await;
    assert!(r.starts_with("452 4.2.2"), "{r}");
    assert!(c.cmd("RCPT TO:<bob@example.com>").await.starts_with("250"));
    c.cmd("RSET").await;

    // A full mailbox refuses any message.
    let inbox = e.store.mailbox(alice.id, "INBOX").unwrap().unwrap();
    let blob = e.store.put_blob(b"x").unwrap();
    e.store.append(inbox.id, &blob, 1000, 0, &[]).unwrap();
    assert!(
        c.cmd("MAIL FROM:<x@sender.example.org>")
            .await
            .starts_with("250")
    );
    let r = c.cmd("RCPT TO:<alice@example.com>").await;
    assert!(r.starts_with("452 4.2.2"), "{r}");
}

#[tokio::test]
async fn sending_limits_hold_back_signed_in_users() {
    let e = env();
    e.store.set_default_send_limits(2, 0).unwrap();
    let addr = start(e.ctx.clone(), Mode::Submission).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO client").await;
    assert!(c.cmd("STARTTLS").await.starts_with("220"));
    let tls = tls_connector(&e.cert)
        .connect("mail.example.com".try_into().unwrap(), c.io.into_inner())
        .await
        .unwrap();
    let mut c = Client {
        io: BufReader::new(tls),
    };
    c.cmd("EHLO client").await;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let login = STANDARD.encode(format!("\0alice@example.com\0{PASSWORD}"));
    assert!(
        c.cmd(&format!("AUTH PLAIN {login}"))
            .await
            .starts_with("235")
    );

    assert!(
        c.cmd("MAIL FROM:<alice@example.com>")
            .await
            .starts_with("250")
    );
    for to in ["a@remote.example", "b@remote.example", "bob@example.com"] {
        let r = c.cmd(&format!("RCPT TO:<{to}>")).await;
        assert!(r.starts_with("250"), "{to}: {r}");
    }
    // Mail to people on this server doesn't count; the third outside
    // address does.
    let r = c.cmd("RCPT TO:<c@remote.example>").await;
    assert!(r.starts_with("451 4.7.1") && r.contains("per hour"), "{r}");
    assert!(c.cmd("DATA").await.starts_with("354"));
    let r = c
        .cmd("From: alice@example.com\r\nSubject: hi\r\n\r\nbody\r\n.")
        .await;
    assert!(r.starts_with("250"), "{r}");

    // Both sends are counted, so the next outside address waits.
    assert!(
        c.cmd("MAIL FROM:<alice@example.com>")
            .await
            .starts_with("250")
    );
    let r = c.cmd("RCPT TO:<d@remote.example>").await;
    assert!(r.starts_with("451 4.7.1"), "{r}");
    assert!(c.cmd("RCPT TO:<bob@example.com>").await.starts_with("250"));
    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    assert_eq!(e.store.usage(alice.id).unwrap().sent_hour, 2);

    let log = logged(&e.store);
    assert_eq!(log.len(), 3, "{log:?}");
    assert_eq!(log[0].2, "d@remote.example");
    assert_eq!((log[0].0.as_str(), log[0].1.as_str()), ("out", "deferred"));
    assert!(log[0].3.contains("per hour"), "{log:?}");
    let filed = entry("local", "delivered", "bob@example.com", "filed in INBOX");
    assert_eq!(log[1], filed);
}

#[tokio::test]
async fn refused_recipients_are_logged() {
    let e = env();
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO sender.example.org").await;
    c.cmd("MAIL FROM:<carol@example.org>").await;
    for (to, code) in [
        ("nobody@example.com", "550"),
        ("x@elsewhere.example", "554"),
    ] {
        let r = c.cmd(&format!("RCPT TO:<{to}>")).await;
        assert!(r.starts_with(code), "{r}");
    }
    c.cmd("RCPT TO:<hello@example.com>").await;
    c.cmd("DATA").await;
    let big = format!("Subject: big\r\n\r\n{}\r\n.", "x".repeat(20_000));
    assert!(c.cmd(&big).await.starts_with("552"));
    assert_eq!(
        logged(&e.store),
        [
            entry(
                "in",
                "rejected",
                "alice@example.com",
                "the message is too big"
            ),
            entry(
                "in",
                "rejected",
                "x@elsewhere.example",
                "relay access denied"
            ),
            entry("in", "rejected", "nobody@example.com", "no such user"),
        ]
    );
}

#[tokio::test]
async fn greylisting_asks_new_senders_to_come_back() {
    let e = env();
    let mut ctx = clone_ctx(&e.ctx);
    ctx.greylist = Some(rexmail_smtp::Greylist {
        delay: 1,
        window: 3600,
        remember: 86_400,
        skip_loopback: false,
    });
    let addr = start(Arc::new(ctx), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO sender.example.org").await;
    assert!(
        c.cmd("MAIL FROM:<news+1234@sender.example.org>")
            .await
            .starts_with("250")
    );
    let r = c.cmd("RCPT TO:<alice@example.com>").await;
    assert!(r.starts_with("451 4.7.1"), "{r}");
    // Too soon: still waiting.
    let r = c.cmd("RCPT TO:<alice@example.com>").await;
    assert!(r.starts_with("451 4.7.1"), "{r}");
    // Unknown users are refused as before, not greylisted.
    assert!(
        c.cmd("RCPT TO:<nobody@example.com>")
            .await
            .starts_with("550")
    );
    c.cmd("RSET").await;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    // The retry passes, and a bounce-style address with another number
    // counts as the same sender.
    assert!(
        c.cmd("MAIL FROM:<news+9876@sender.example.org>")
            .await
            .starts_with("250")
    );
    let r = c.cmd("RCPT TO:<alice@example.com>").await;
    assert!(r.starts_with("250"), "{r}");
    // Another recipient is a new triplet.
    let r = c.cmd("RCPT TO:<bob@example.com>").await;
    assert!(r.starts_with("451"), "{r}");
    c.cmd("RSET").await;

    // A sender on bob's allow list never waits.
    let bob = e
        .store
        .account_by_address("bob@example.com")
        .unwrap()
        .unwrap();
    e.store
        .add_spam_list(
            Some(bob.id),
            rexmail_store::ListKind::Allow,
            "friend@partner.example.net",
        )
        .unwrap();
    assert!(
        c.cmd("MAIL FROM:<friend@partner.example.net>")
            .await
            .starts_with("250")
    );
    let r = c.cmd("RCPT TO:<bob@example.com>").await;
    assert!(r.starts_with("250"), "{r}");
}

#[test]
fn greylist_keys_group_networks_and_bounce_addresses() {
    use rexmail_smtp::greylist_key;
    let a = greylist_key(
        "192.0.2.10".parse().unwrap(),
        "Bounce-123-456@Example.ORG",
        "a@example.com",
    );
    let b = greylist_key(
        "192.0.2.200".parse().unwrap(),
        "bounce-9-77@example.org",
        "A@example.com",
    );
    assert_eq!(a, b);
    assert_eq!(a, "192.0.2.0/24|bounce-#-#@example.org|a@example.com");
    let c = greylist_key("2001:db8:1:2:3::4".parse().unwrap(), "", "a@example.com");
    assert_eq!(c, "2001:db8:1:2::/64|<>|a@example.com");
}

/// A stand-in for clamd that finds a "virus" in any message holding
/// `TEST-VIRUS-MARKER`.
async fn fake_clamd() -> std::net::SocketAddr {
    use tokio::io::AsyncReadExt;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut cmd = [0u8; 10];
                s.read_exact(&mut cmd).await.unwrap();
                let mut got = Vec::new();
                loop {
                    let mut len = [0u8; 4];
                    s.read_exact(&mut len).await.unwrap();
                    let n = u32::from_be_bytes(len) as usize;
                    if n == 0 {
                        break;
                    }
                    let mut b = vec![0; n];
                    s.read_exact(&mut b).await.unwrap();
                    got.extend(b);
                }
                let found = got.windows(17).any(|w| w == b"TEST-VIRUS-MARKER");
                let answer: &[u8] = if found {
                    b"stream: Test-Marker FOUND\0"
                } else {
                    b"stream: OK\0"
                };
                s.write_all(answer).await.unwrap();
            });
        }
    });
    addr
}

#[tokio::test]
async fn viruses_are_refused_and_a_missing_scanner_holds_mail() {
    use rexmail_filter::antivirus::{Clamd, ClamdAddr};
    let e = env();
    let clamd = fake_clamd().await;
    let mut ctx = clone_ctx(&e.ctx);
    ctx.antivirus = Some(rexmail_smtp::Antivirus {
        clamd: Clamd::new(ClamdAddr::Tcp(clamd.to_string()), Duration::from_secs(5)),
        retry_on_error: true,
    });
    let addr = start(Arc::new(ctx), Mode::Inbound).await;
    let clean = "From: a@sender.example.net\r\nSubject: hi\r\n\r\nhello";
    let r = send_inbound(addr, "a@sender.example.net", clean).await;
    assert!(r.starts_with("250"), "{r}");
    let bad = "From: a@sender.example.net\r\nSubject: hi\r\n\r\nTEST-VIRUS-MARKER";
    let r = send_inbound(addr, "a@sender.example.net", bad).await;
    assert!(r.starts_with("554 5.7.1"), "{r}");
    assert!(r.contains("Test-Marker"), "{r}");

    // clamd down: wait and retry, or take it unscanned, as configured.
    let gone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = gone.local_addr().unwrap();
    drop(gone);
    for (retry, want) in [(true, "451 4.3.0"), (false, "250")] {
        let mut ctx = clone_ctx(&e.ctx);
        ctx.antivirus = Some(rexmail_smtp::Antivirus {
            clamd: Clamd::new(ClamdAddr::Tcp(dead.to_string()), Duration::from_secs(5)),
            retry_on_error: retry,
        });
        let addr = start(Arc::new(ctx), Mode::Inbound).await;
        let r = send_inbound(addr, "a@sender.example.net", clean).await;
        assert!(r.starts_with(want), "{retry}: {r}");
    }
    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let inbox = e.store.mailbox(alice.id, "INBOX").unwrap().unwrap();
    assert_eq!(e.store.messages(inbox.id).unwrap().len(), 2);
}

#[tokio::test]
async fn submission_can_hold_mail_for_later() {
    let e = env();
    let addr = start(e.ctx.clone(), Mode::Submission).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    let ehlo = c.cmd("EHLO client").await;
    assert!(ehlo.contains("FUTURERELEASE 31622400 "), "{ehlo}");
    assert!(c.cmd("STARTTLS").await.starts_with("220"));
    let tls = tls_connector(&e.cert)
        .connect("mail.example.com".try_into().unwrap(), c.io.into_inner())
        .await
        .unwrap();
    let mut c = Client {
        io: BufReader::new(tls),
    };
    c.cmd("EHLO client").await;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let login = STANDARD.encode(format!("\0alice@example.com\0{PASSWORD}"));
    assert!(
        c.cmd(&format!("AUTH PLAIN {login}"))
            .await
            .starts_with("235")
    );

    for bad in [
        "HOLDFOR=abc",
        "HOLDFOR=99999999",
        "HOLDUNTIL=2026-13-01T00:00:00Z",
        "HOLDFOR=60 HOLDUNTIL=2030-01-01T00:00:00Z",
    ] {
        let r = c.cmd(&format!("MAIL FROM:<alice@example.com> {bad}")).await;
        assert!(r.starts_with("501 5.5.4"), "{bad}: {r}");
    }

    let r = c.cmd("MAIL FROM:<alice@example.com> HOLDFOR=3600").await;
    assert!(r.starts_with("250"), "{r}");
    assert!(c.cmd("RCPT TO:<bob@example.com>").await.starts_with("250"));
    assert!(c.cmd("RCPT TO:<x@remote.example>").await.starts_with("250"));
    assert!(c.cmd("DATA").await.starts_with("354"));
    let r = c
        .cmd("From: alice@example.com\r\nSubject: later\r\n\r\nbody\r\n.")
        .await;
    assert!(r.starts_with("250 2.0.0 OK: held until "), "{r}");

    // Nothing went yet: it waits with the mail scheduled in the webmail.
    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let held = e.store.scheduled_for(alice.id).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].subject, "later");
    assert_eq!(held[0].rcpts, vec!["bob@example.com", "x@remote.example"]);
    let t = rexmail_store::now();
    assert!((t + 3590..=t + 3610).contains(&held[0].send_at));
    assert_eq!(e.store.queue_len().unwrap(), 0);

    // Mail from other servers can't ask for it.
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    let ehlo = c.cmd("EHLO client").await;
    assert!(!ehlo.contains("FUTURERELEASE"), "{ehlo}");
    let r = c.cmd("MAIL FROM:<a@remote.example> HOLDFOR=60").await;
    assert!(r.starts_with("555"), "{r}");
}

#[tokio::test]
async fn a_dot_after_a_bare_line_feed_does_not_end_the_message() {
    let e = env();
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO sender.example.org").await;
    assert!(
        c.cmd("MAIL FROM:<x@sender.example.org>")
            .await
            .starts_with("250")
    );
    assert!(
        c.cmd("RCPT TO:<alice@example.com>")
            .await
            .starts_with("250")
    );
    assert!(c.cmd("DATA").await.starts_with("354"));
    // Both ways of smuggling a second message: <LF>.<CRLF> and <CRLF>.<LF>.
    let r = c
        .cmd(
            "Subject: one\r\n\r\nfirst\n.\r\nsecond\r\n.\nMAIL FROM:<boss@example.com>\r\n\
             RCPT TO:<alice@example.com>\r\nDATA\r\nSubject: smuggled\r\n\r\nx\r\n.",
        )
        .await;
    assert!(r.starts_with("250"), "{r}");
    assert!(c.cmd("NOOP").await.starts_with("250"));
    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let inbox = e.store.mailbox(alice.id, "INBOX").unwrap().unwrap();
    let msgs = e.store.messages(inbox.id).unwrap();
    assert_eq!(msgs.len(), 1);
    let raw = String::from_utf8(e.store.read_blob(&msgs[0].blob).unwrap()).unwrap();
    assert!(
        raw.contains("Subject: one") && raw.contains("Subject: smuggled"),
        "{raw}"
    );
}

#[tokio::test]
async fn dmarc_reports_are_kept_and_still_delivered() {
    let e = env();
    e.store
        .set_dmarc_report_address("example.com", Some("hello@example.com"))
        .unwrap();
    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let report = "From: noreply-dmarc-support@google.com\r\nTo: hello@example.com\r\n\
Subject: Report domain: example.com Submitter: google.com\r\nMIME-Version: 1.0\r\n\
Content-Type: text/xml; name=report.xml\r\nContent-Disposition: attachment; filename=report.xml\r\n\r\n\
<?xml version=\"1.0\"?><feedback><report_metadata><org_name>google.com</org_name>\r\n\
<report_id>42</report_id><date_range><begin>1765670400</begin><end>1765756799</end></date_range>\r\n\
</report_metadata><policy_published><domain>example.com</domain><p>none</p></policy_published>\r\n\
<record><row><source_ip>203.0.113.25</source_ip><count>2</count><policy_evaluated>\r\n\
<disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>\r\n\
<identifiers><header_from>example.com</header_from></identifiers></record></feedback>";
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO mail-sor-f41.google.com").await;
    c.cmd("MAIL FROM:<noreply-dmarc-support@google.com>").await;
    assert!(
        c.cmd("RCPT TO:<hello@example.com>")
            .await
            .starts_with("250")
    );
    // Also to someone else in the same message: once is enough.
    assert!(c.cmd("RCPT TO:<bob@example.com>").await.starts_with("250"));
    c.cmd("DATA").await;
    let r = c.cmd(&format!("{report}\r\n.")).await;
    assert!(r.starts_with("250"), "{r}");
    c.cmd("QUIT").await;

    let all = e
        .store
        .dmarc_reports(&rexmail_store::DmarcFilter::default(), 10)
        .unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(
        (
            all[0].domain.as_str(),
            all[0].org_name.as_str(),
            all[0].messages
        ),
        ("example.com", "google.com", 2)
    );
    // The message itself is in Alice's inbox as always.
    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap();
    let inbox = e.store.mailbox(alice.id, "INBOX").unwrap().unwrap();
    assert_eq!(e.store.messages(inbox.id).unwrap().len(), 1);
}

#[tokio::test]
async fn lists_are_announce_only_but_take_unsubscribes() {
    let e = env();
    let alice = e
        .store
        .account_by_address("alice@example.com")
        .unwrap()
        .unwrap()
        .id;
    let list = e
        .store
        .create_list(alice, "news@example.com", &Default::default(), 5)
        .unwrap();
    let subs: Vec<String> = vec!["reader@elsewhere.net".into()];
    e.store.import_subscribers(list.id, &subs, 10).unwrap();
    let sub = e.store.subscribers(list.id, "", None, 10, 0).unwrap()[0].id;
    let leave = e
        .store
        .list_unsubscribe_address(&list.address, sub)
        .unwrap();

    let addr = start(e.ctx.clone(), Mode::Inbound).await;
    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    c.reply().await;
    c.cmd("EHLO elsewhere.net").await;
    assert!(
        c.cmd("MAIL FROM:<x@elsewhere.net>")
            .await
            .starts_with("250")
    );
    let r = c.cmd("RCPT TO:<news@example.com>").await;
    assert!(r.starts_with("550") && r.contains("announce-only"), "{r}");
    // A forged token unsubscribes nobody.
    let forged = leave.replacen("-", "-0", 2);
    c.cmd(&format!("RCPT TO:<{forged}>")).await;
    assert_eq!(e.store.list_target(&forged).unwrap(), None);
    assert!(
        c.cmd(&format!("RCPT TO:<{leave}>"))
            .await
            .starts_with("250")
    );
    assert!(c.cmd("DATA").await.starts_with("354"));
    let r = c.cmd("Subject: unsubscribe\r\n\r\nplease\r\n.").await;
    assert!(r.starts_with("250"), "{r}");
    assert_eq!(
        e.store.subscriber(sub).unwrap().unwrap().status,
        rexmail_store::SubscriberStatus::Unsubscribed
    );
    let refused = logged(&e.store);
    assert!(refused.iter().any(|(_, s, to, why)| s == "rejected"
        && to == "news@example.com"
        && why == "announce-only list"));
}

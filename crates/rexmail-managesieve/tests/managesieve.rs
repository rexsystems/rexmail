//! A ManageSieve session the way a mail app runs one: STARTTLS, PLAIN
//! login, then scripts put, listed, switched on, fetched and removed.

use rexmail_auth::{Authenticator, hash_password};
use rexmail_managesieve::SieveContext;
use rexmail_store::Store;
use rustls::pki_types::ServerName;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const PASSWORD: &str = "a long password 1";

struct Client<S> {
    io: BufReader<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// Lines up to and including the one starting OK, NO or BYE.
    async fn response(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        loop {
            let mut l = String::new();
            assert!(
                self.io.read_line(&mut l).await.unwrap() > 0,
                "closed: {out:?}"
            );
            // A literal: read its bytes as one entry.
            if let Some(n) = l
                .trim_end()
                .strip_prefix('{')
                .and_then(|r| r.strip_suffix('}'))
            {
                let mut buf = vec![0; n.parse().unwrap()];
                self.io.read_exact(&mut buf).await.unwrap();
                out.push(String::from_utf8(buf).unwrap());
                continue;
            }
            let done = l.starts_with("OK") || l.starts_with("NO") || l.starts_with("BYE");
            out.push(l.trim_end().to_owned());
            if done {
                return out;
            }
        }
    }

    async fn send(&mut self, s: &str) -> Vec<String> {
        self.io.get_mut().write_all(s.as_bytes()).await.unwrap();
        self.response().await
    }
}

fn plain(user: &str, pass: &str) -> String {
    let raw = format!("\0{user}\0{pass}");
    // Base64 without pulling in a crate for the test.
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = raw.as_bytes();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[tokio::test]
async fn a_mail_app_manages_scripts() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("example.com").unwrap();
    let alice = store
        .create_account("alice@example.com", &hash_password(PASSWORD).unwrap())
        .unwrap();
    let (tls, cert) = rexmail_tls::self_signed("mail.example.com").unwrap();
    let ctx = Arc::new(SieveContext {
        auth: Arc::new(Authenticator::new(
            store.clone(),
            3,
            Duration::from_secs(60),
        )),
        store: store.clone(),
        hostname: "mail.example.com".into(),
        tls: Some(tls),
        timeout: Duration::from_secs(60),
        max_connections: 10,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(rexmail_managesieve::serve(listener, ctx));

    let mut c = Client {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
    };
    let hello = c.response().await;
    assert!(hello.iter().any(|l| l == "\"STARTTLS\""), "{hello:?}");
    assert!(hello.iter().any(|l| l == "\"SASL\" \"\""), "{hello:?}");
    // No login before TLS.
    let r = c
        .send(&format!(
            "AUTHENTICATE \"PLAIN\" \"{}\"\r\n",
            plain("alice@example.com", PASSWORD)
        ))
        .await;
    assert!(r[0].starts_with("NO (ENCRYPT-NEEDED)"), "{r:?}");
    let r = c.send("STARTTLS\r\n").await;
    assert!(r[0].starts_with("OK"), "{r:?}");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = c.io.into_inner();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("mail.example.com").unwrap(), tcp)
        .await
        .unwrap();
    let mut c = Client {
        io: BufReader::new(tls),
    };
    let caps = c.response().await;
    assert!(caps.iter().any(|l| l == "\"SASL\" \"PLAIN\""), "{caps:?}");
    assert!(
        caps.iter()
            .any(|l| l.starts_with("\"SIEVE\"") && l.contains("vacation")),
        "{caps:?}"
    );

    let r = c
        .send(&format!(
            "AUTHENTICATE \"PLAIN\" \"{}\"\r\n",
            plain("alice@example.com", "wrong")
        ))
        .await;
    assert!(r[0].starts_with("NO"), "{r:?}");
    let r = c
        .send(&format!(
            "AUTHENTICATE \"PLAIN\" \"{}\"\r\n",
            plain("alice@example.com", PASSWORD)
        ))
        .await;
    assert!(r[0].starts_with("OK"), "{r:?}");

    let script = "require \"fileinto\";\r\nif header :contains \"subject\" \"[list]\" {\r\n  fileinto \"Lists\";\r\n}\r\n";
    let r = c
        .send(&format!("HAVESPACE \"main\" {}\r\n", script.len()))
        .await;
    assert!(r[0].starts_with("OK"), "{r:?}");
    let r = c
        .send(&format!(
            "CHECKSCRIPT {{{}+}}\r\n{script}\r\n",
            script.len()
        ))
        .await;
    assert!(r[0].starts_with("OK"), "{r:?}");
    let r = c.send("CHECKSCRIPT {14+}\r\nfileinto \"x\";\r\n").await;
    assert!(r[0].starts_with("NO"), "{r:?}");
    let r = c
        .send(&format!(
            "PUTSCRIPT \"main\" {{{}+}}\r\n{script}\r\n",
            script.len()
        ))
        .await;
    assert!(r[0].starts_with("OK"), "{r:?}");
    let r = c.send("SETACTIVE \"main\"\r\n").await;
    assert!(r[0].starts_with("OK"), "{r:?}");
    let r = c.send("LISTSCRIPTS\r\n").await;
    assert_eq!(r[0], "\"main\" ACTIVE", "{r:?}");
    let r = c.send("GETSCRIPT \"main\"\r\n").await;
    assert_eq!(r[0], script);
    assert!(r[1].is_empty() && r[2].starts_with("OK"), "{r:?}");
    assert!(store.active_sieve(alice.id).unwrap().is_some());

    let r = c.send("DELETESCRIPT \"main\"\r\n").await;
    assert!(r[0].starts_with("NO (ACTIVE)"), "{r:?}");
    let r = c.send("RENAMESCRIPT \"main\" \"filters\"\r\n").await;
    assert!(r[0].starts_with("OK"), "{r:?}");
    let r = c.send("SETACTIVE \"\"\r\n").await;
    assert!(r[0].starts_with("OK"), "{r:?}");
    let r = c.send("DELETESCRIPT \"filters\"\r\n").await;
    assert!(r[0].starts_with("OK"), "{r:?}");
    let r = c.send("GETSCRIPT \"filters\"\r\n").await;
    assert!(r[0].starts_with("NO (NONEXISTENT)"), "{r:?}");
    let r = c.send("LOGOUT\r\n").await;
    assert!(r[0].starts_with("OK"), "{r:?}");
}

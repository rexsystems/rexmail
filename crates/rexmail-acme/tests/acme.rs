//! Gets a real certificate from a small ACME server written for this test.
//! The fake CA really checks the TLS-ALPN-01 answer: it connects to the
//! challenge port, asks for acme-tls/1 and compares the certificate's
//! acmeIdentifier extension with sha256(token "." thumbprint).
//! JWS signatures are not checked; instant-acme is trusted to make them.

use aws_lc_rs::digest::{SHA256, digest};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use rcgen::{CertificateParams, CertificateSigningRequestParams, IsCa, Issuer, KeyPair};
use rexmail_acme::Acme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const HOST: &str = "mail.rexmail.test";
const TOKEN: &str = "tok-0123456789abcdefghij";

struct Ca {
    cert_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn make_ca() -> Ca {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "rexmail test CA");
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let issuer = Issuer::from_ca_cert_der(cert.der(), key).unwrap();
    Ca { cert_pem, issuer }
}

#[derive(Default)]
struct State {
    base: String,
    challenge_addr: Option<SocketAddr>,
    thumbprint: Option<String>,
    contact: Option<Value>,
    identifier: Option<String>,
    authz_valid: bool,
    cert_pem: Option<String>,
    checks: Vec<String>,
}

struct Server {
    ca: Ca,
    state: Mutex<State>,
}

impl Server {
    fn order(&self) -> Value {
        let s = self.state.lock().unwrap();
        let status = if s.cert_pem.is_some() {
            "valid"
        } else if s.authz_valid {
            "ready"
        } else {
            "pending"
        };
        let mut o = json!({
            "status": status,
            "identifiers": [{"type": "dns", "value": s.identifier.clone().unwrap_or_default()}],
            "authorizations": [format!("{}/authz/1", s.base)],
            "finalize": format!("{}/finalize/1", s.base),
        });
        if s.cert_pem.is_some() {
            o["certificate"] = json!(format!("{}/cert/1", s.base));
        }
        o
    }

    fn challenge(&self) -> Value {
        let s = self.state.lock().unwrap();
        json!({
            "type": "tls-alpn-01",
            "url": format!("{}/chall/1", s.base),
            "token": TOKEN,
            "status": if s.authz_valid { "valid" } else { "pending" },
        })
    }

    fn authz(&self) -> Value {
        let ident = self.state.lock().unwrap().identifier.clone();
        let valid = self.state.lock().unwrap().authz_valid;
        json!({
            "status": if valid { "valid" } else { "pending" },
            "identifier": {"type": "dns", "value": ident.unwrap_or_default()},
            "challenges": [
                {"type": "http-01", "url": "https://x.invalid/c", "token": "other", "status": "pending"},
                self.challenge(),
            ],
        })
    }

    /// Does what Let's Encrypt does: connects to the challenge address and
    /// checks the answer.
    async fn validate(&self) -> Result<(), String> {
        let (addr, thumb, host) = {
            let s = self.state.lock().unwrap();
            (
                s.challenge_addr.ok_or("no challenge address")?,
                s.thumbprint.clone().ok_or("no account")?,
                s.identifier.clone().ok_or("no order")?,
            )
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let conn = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let name = ServerName::try_from(host.clone()).unwrap();
        let tls = conn.connect(name, tcp).await.map_err(|e| e.to_string())?;
        let (_, session) = tls.get_ref();
        if session.alpn_protocol() != Some(b"acme-tls/1") {
            return Err("acme-tls/1 not negotiated".into());
        }
        let cert = session.peer_certificates().ok_or("no certificate")?[0].clone();
        let (_, x509) = x509_parser::parse_x509_certificate(cert.as_ref()).unwrap();
        let ext = x509
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .ok_or("no acmeIdentifier")?;
        let want = digest(&SHA256, format!("{TOKEN}.{thumb}").as_bytes());
        if !ext.critical || ext.value.get(2..) != Some(want.as_ref()) {
            return Err("wrong key authorization".into());
        }
        let san_ok = x509
            .subject_alternative_name()
            .ok()
            .flatten()
            .is_some_and(|san| {
                san.value.general_names.iter().any(
                    |n| matches!(n, x509_parser::extensions::GeneralName::DNSName(d) if *d == host),
                )
            });
        if !san_ok {
            return Err("host name missing".into());
        }
        Ok(())
    }

    async fn handle(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let base = self.state.lock().unwrap().base.clone();
        let j = |v: Value| v.to_string().into_bytes();
        if method == "GET" && path == "/dir" {
            let d = json!({
                "newNonce": format!("{base}/nonce"),
                "newAccount": format!("{base}/acct"),
                "newOrder": format!("{base}/order"),
                "meta": {"termsOfService": "https://ca.test/terms-v1.pdf"},
            });
            return (200, vec![], j(d));
        }
        if path == "/nonce" {
            return (200, vec![], vec![]);
        }
        let jws: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let protected: Value = jws["protected"]
            .as_str()
            .and_then(|p| B64.decode(p).ok())
            .and_then(|p| serde_json::from_slice(&p).ok())
            .unwrap_or(Value::Null);
        let payload: Value = jws["payload"]
            .as_str()
            .filter(|p| !p.is_empty())
            .and_then(|p| B64.decode(p).ok())
            .and_then(|p| serde_json::from_slice(&p).ok())
            .unwrap_or(Value::Null);
        match path {
            "/acct" => {
                assert_eq!(payload["termsOfServiceAgreed"], json!(true));
                let jwk = &protected["jwk"];
                let canon = format!(
                    r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
                    jwk["crv"].as_str().unwrap(),
                    jwk["kty"].as_str().unwrap(),
                    jwk["x"].as_str().unwrap(),
                    jwk["y"].as_str().unwrap()
                );
                let thumb = B64.encode(digest(&SHA256, canon.as_bytes()));
                let mut s = self.state.lock().unwrap();
                s.thumbprint = Some(thumb);
                s.contact = Some(payload["contact"].clone());
                let loc = vec![("Location".into(), format!("{base}/acct/1"))];
                (201, loc, j(json!({"status": "valid"})))
            }
            "/order" => {
                let ident = payload["identifiers"][0]["value"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let mut s = self.state.lock().unwrap();
                s.identifier = Some(ident);
                // A new order; an already checked name stays valid, as at
                // Let's Encrypt.
                s.cert_pem = None;
                drop(s);
                let loc = vec![("Location".into(), format!("{base}/order/1"))];
                (201, loc, j(self.order()))
            }
            "/order/1" => (200, vec![], j(self.order())),
            "/authz/1" => (200, vec![], j(self.authz())),
            "/chall/1" => {
                let result = self.validate().await;
                let mut s = self.state.lock().unwrap();
                match result {
                    Ok(()) => s.authz_valid = true,
                    Err(e) => s.checks.push(e),
                }
                drop(s);
                (200, vec![], j(self.challenge()))
            }
            "/finalize/1" => {
                let der = B64.decode(payload["csr"].as_str().unwrap()).unwrap();
                let csr = CertificateSigningRequestParams::from_der(&der.into()).unwrap();
                let cert = csr.signed_by(&self.ca.issuer).unwrap();
                let chain = format!("{}{}", cert.pem(), self.ca.cert_pem);
                self.state.lock().unwrap().cert_pem = Some(chain);
                (200, vec![], j(self.order()))
            }
            "/cert/1" => {
                let pem = self.state.lock().unwrap().cert_pem.clone().unwrap();
                let ct = vec![(
                    "Content-Type".into(),
                    "application/pem-certificate-chain".into(),
                )];
                (200, ct, pem.into_bytes())
            }
            _ => (404, vec![], vec![]),
        }
    }
}

#[derive(Debug)]
struct Fixed(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // webpki refuses the critical acmeIdentifier extension, and the
        // handshake's signature is not what this test is about.
        let _ = (m, c, d);
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // webpki refuses the critical acmeIdentifier extension, and the
        // handshake's signature is not what this test is about.
        let _ = (m, c, d);
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Starts the fake CA over HTTPS. Returns it, its directory URL and the
/// path of its root certificate.
async fn start(dir: &std::path::Path) -> (Arc<Server>, String, std::path::PathBuf) {
    let ca = make_ca();
    let root = dir.join("ca.pem");
    std::fs::write(&root, &ca.cert_pem).unwrap();

    let params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let server = Arc::new(Server {
        ca,
        state: Mutex::new(State {
            base: base.clone(),
            ..State::default()
        }),
    });
    let srv = server.clone();
    tokio::spawn(async move {
        let mut nonce = 0u64;
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let srv = srv.clone();
            nonce += 1000;
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut n = nonce;
                loop {
                    let Some((method, path, body)) = read_request(&mut tls).await else {
                        return;
                    };
                    let (code, headers, body) = srv.handle(&method, &path, &body).await;
                    n += 1;
                    let mut head = format!(
                        "HTTP/1.1 {code} X\r\nReplay-Nonce: nonce-{n}\r\nContent-Length: {}\r\n",
                        body.len()
                    );
                    if !headers.iter().any(|(k, _)| k == "Content-Type") {
                        head.push_str("Content-Type: application/json\r\n");
                    }
                    for (k, v) in headers {
                        head.push_str(&format!("{k}: {v}\r\n"));
                    }
                    head.push_str("\r\n");
                    if tls.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    if method != "HEAD" && tls.write_all(&body).await.is_err() {
                        return;
                    }
                    let _ = tls.flush().await;
                }
            });
        }
    });
    (server, format!("{base}/dir"), root)
}

async fn read_request<S: AsyncReadExt + Unpin>(s: &mut S) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        buf.push(byte[0]);
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    let mut lines = head.lines();
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let len = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await.ok()?;
    Some((method, path, body))
}

async fn free_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

#[tokio::test]
async fn gets_a_certificate_with_tls_alpn() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, directory, root) = start(tmp.path()).await;
    let challenge = free_port().await;
    server.state.lock().unwrap().challenge_addr = Some(challenge);

    let mut acme = Acme::new(&tmp.path().join("data"), &directory, challenge);
    acme.extra_root = Some(root);

    // The wizard shows these terms to the owner before anything else.
    let terms = acme.terms_of_service().await.unwrap();
    assert_eq!(terms.as_deref(), Some("https://ca.test/terms-v1.pdf"));
    assert!(!acme.has_account());

    acme.create_account_after_owner_agreed(Some("admin@rexmail.test"))
        .await
        .unwrap();
    assert!(acme.has_account());
    assert_eq!(
        server.state.lock().unwrap().contact,
        Some(json!(["mailto:admin@rexmail.test"]))
    );
    assert!(acme.needs_renewal(rexmail_acme::now_unix()));

    let issued = acme.issue(HOST).await;
    let checks = server.state.lock().unwrap().checks.clone();
    assert!(checks.is_empty(), "challenge checks failed: {checks:?}");
    issued.unwrap();

    // The saved chain is ours: issued by the CA for the host.
    let pem = std::fs::read(acme.cert_path()).unwrap();
    let (_, first) = x509_parser::pem::parse_x509_pem(&pem).unwrap();
    let cert = first.parse_x509().unwrap();
    assert_eq!(cert.issuer().to_string(), "CN=rexmail test CA");
    assert!(
        std::fs::read_to_string(acme.key_path())
            .unwrap()
            .contains("PRIVATE KEY")
    );
    assert!(!acme.needs_renewal(rexmail_acme::now_unix()));
    // The challenge port is free again afterwards.
    TcpListener::bind(challenge).await.unwrap();

    // A renewal reuses the saved account and the checked name.
    acme.issue(HOST).await.unwrap();
    assert!(!acme.needs_renewal(rexmail_acme::now_unix()));
}

#[tokio::test]
async fn busy_port_is_explained() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, directory, root) = start(tmp.path()).await;
    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = busy.local_addr().unwrap();
    server.state.lock().unwrap().challenge_addr = Some(addr);
    let mut acme = Acme::new(tmp.path(), &directory, addr);
    acme.extra_root = Some(root);
    acme.create_account_after_owner_agreed(None).await.unwrap();
    let err = acme.issue(HOST).await.unwrap_err().to_string();
    assert!(err.contains("port 443 has to be free"), "{err}");
}

#[tokio::test]
async fn wrong_answer_is_not_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, directory, root) = start(tmp.path()).await;
    // The CA connects somewhere that answers with a different certificate.
    let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy.local_addr().unwrap();
    let cert = rexmail_acme::challenge_cert(HOST, &[0u8; 32]).unwrap();
    tokio::spawn(async move {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(cert)));
        cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let acc = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        while let Ok((s, _)) = decoy.accept().await {
            let _ = acc.accept(s).await;
        }
    });
    server.state.lock().unwrap().challenge_addr = Some(decoy_addr);
    let mut acme = Acme::new(tmp.path(), &directory, free_port().await);
    acme.extra_root = Some(root);
    acme.create_account_after_owner_agreed(None).await.unwrap();
    // The fake CA never marks the order ready, so issuing gives up.
    let res = tokio::time::timeout(std::time::Duration::from_secs(60), acme.issue(HOST)).await;
    assert!(matches!(res, Ok(Err(_))), "issue should fail: {res:?}");
    assert!(!acme.has_certificate());
}

#[tokio::test(flavor = "multi_thread")]
async fn setup_gets_the_certificate_when_the_owner_agrees() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, directory, root) = start(tmp.path()).await;
    let challenge = free_port().await;
    server.state.lock().unwrap().challenge_addr = Some(challenge);
    let config = tmp.path().join("rexmail.toml");
    let args = |agree: bool| rexmail_setup::SetupArgs {
        domain: Some("rexmail.test".into()),
        hostname: None,
        admin: None,
        data_dir: Some(tmp.path().join("data")),
        dns: rexmail_setup::DnsMode::Manual,
        cloudflare_token: None,
        ipv4: Some("203.0.113.5".parse().unwrap()),
        ipv6: None,
        no_ipv6: true,
        skip_checks: true,
        yes: true,
        replace_existing: false,
        non_interactive: true,
        cloudflare_api: None,
        agree_letsencrypt_terms: agree,
        no_certificate: false,
        acme_directory: Some(directory.clone()),
        acme_root: Some(root.clone()),
        acme_challenge: Some(challenge),
    };

    // Without the owner's agreement nothing is sent to the CA.
    rexmail_setup::run(args(false), &config).await.unwrap();
    assert!(server.state.lock().unwrap().thumbprint.is_none());
    assert!(!rexmail_config::Config::load(&config).unwrap().tls.acme);

    rexmail_setup::run(args(true), &config).await.unwrap();
    let cfg = rexmail_config::Config::load(&config).unwrap();
    assert!(cfg.tls.acme);
    assert_eq!(cfg.tls.acme_directory.as_deref(), Some(directory.as_str()));
    let acme = rexmail_acme::from_config(&cfg).unwrap();
    assert!(acme.has_certificate());
    assert_eq!(
        server.state.lock().unwrap().contact,
        Some(json!(["mailto:admin@rexmail.test"]))
    );
    // serve starts with the saved certificate, not a self-signed one.
    let ck = rexmail_acme::initial_cert(&acme, &cfg.server.hostname).unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(ck.cert[0].as_ref()).unwrap();
    assert_eq!(cert.issuer().to_string(), "CN=rexmail test CA");
}

#[tokio::test]
async fn panel_answers_the_check_on_its_own_port() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, directory, root) = start(tmp.path()).await;

    // The web panel owns the port the CA checks.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap();
    server.state.lock().unwrap().challenge_addr = Some(port);
    let store = rexmail_store::Store::open(&tmp.path().join("web")).unwrap();
    let auth = Arc::new(rexmail_auth::Authenticator::new(
        store.clone(),
        10,
        std::time::Duration::from_secs(60),
    ));
    let live = rexmail_tls::LiveCert::new(rexmail_tls::self_signed_key(HOST).unwrap());
    let challenges = rexmail_acme::Challenges::default();
    let ctx = rexmail_web::WebContext::new(store, auth, HOST, &format!("https://{HOST}"));
    let tls = rexmail_web::https_config(rexmail_acme::HttpsCerts {
        live: live.clone(),
        challenges: Some(challenges.clone()),
    })
    .unwrap();
    tokio::spawn(rexmail_web::serve_https(
        listener,
        tls,
        rexmail_web::router(Arc::new(ctx)),
    ));

    let mut acme = Acme::new(&tmp.path().join("data"), &directory, port);
    acme.extra_root = Some(root);
    acme.shared = Some(challenges);
    acme.create_account_after_owner_agreed(None).await.unwrap();
    let issued = acme.issue(HOST).await;
    let checks = server.state.lock().unwrap().checks.clone();
    assert!(checks.is_empty(), "challenge checks failed: {checks:?}");
    issued.unwrap();

    // Browsers still get the panel, with its own certificate.
    let res = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("https://{port}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
}

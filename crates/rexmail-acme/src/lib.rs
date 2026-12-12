//! Automatic TLS certificates from Let's Encrypt (or any ACME server).
//!
//! rexmail proves it controls its host name with the TLS-ALPN-01 challenge
//! (RFC 8737): for a moment it answers TLS on port 443 with a special
//! certificate. Nothing else has to run on the machine, no web server and
//! no DNS token.
//!
//! The account key, the certificate and its private key live in
//! `<data_dir>/acme/`, readable only by the owner.

use anyhow::{Context, Result, anyhow, bail};
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

/// Let's Encrypt's production directory.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// The ALPN protocol name of TLS-ALPN-01.
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// Where certificates come from and where they are kept.
#[derive(Debug, Clone)]
pub struct Acme {
    /// ACME directory URL.
    pub directory: String,
    /// Where the account and certificate files are kept.
    pub dir: PathBuf,
    /// Where to answer the TLS-ALPN-01 challenge. The CA connects to port
    /// 443 of the host name.
    pub challenge_listen: SocketAddr,
    /// An extra root certificate to trust for the ACME server (tests).
    pub extra_root: Option<PathBuf>,
    /// When the web panel already listens on the challenge address, the
    /// answers go to it instead of a listener of our own.
    pub shared: Option<Challenges>,
}

impl Acme {
    pub fn new(data_dir: &Path, directory: &str, challenge_listen: SocketAddr) -> Self {
        Acme {
            directory: directory.to_owned(),
            dir: data_dir.join("acme"),
            challenge_listen,
            extra_root: None,
            shared: None,
        }
    }

    pub fn cert_path(&self) -> PathBuf {
        self.dir.join("cert.pem")
    }

    pub fn key_path(&self) -> PathBuf {
        self.dir.join("key.pem")
    }

    fn account_path(&self) -> PathBuf {
        self.dir.join("account.json")
    }

    pub fn has_account(&self) -> bool {
        self.account_path().exists()
    }

    pub fn has_certificate(&self) -> bool {
        self.cert_path().exists() && self.key_path().exists()
    }

    fn builder(&self) -> Result<AccountBuilder> {
        Ok(match &self.extra_root {
            Some(root) => Account::builder_with_root(root)?,
            None => Account::builder()?,
        })
    }

    /// The address of the CA's terms of service, which the server's owner
    /// has to agree to before an account can be made.
    pub async fn terms_of_service(&self) -> Result<Option<String>> {
        let mut b = reqwest::Client::builder().timeout(Duration::from_secs(20));
        if let Some(root) = &self.extra_root {
            let pem = std::fs::read(root)?;
            b = b.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        let dir: serde_json::Value = b
            .build()?
            .get(&self.directory)
            .send()
            .await
            .context("cannot reach the certificate authority")?
            .error_for_status()?
            .json()
            .await
            .context("the certificate authority sent an unreadable directory")?;
        Ok(dir["meta"]["termsOfService"].as_str().map(str::to_owned))
    }

    /// Registers an account. Call this only after the server's owner has
    /// agreed to the CA's terms of service, because it tells the CA they did.
    pub async fn create_account_after_owner_agreed(&self, contact: Option<&str>) -> Result<()> {
        if self.has_account() {
            return Ok(());
        }
        let mailto = contact.map(|c| format!("mailto:{c}"));
        let contacts: Vec<&str> = mailto.iter().map(String::as_str).collect();
        let (_, credentials) = self
            .builder()?
            .create(
                &NewAccount {
                    contact: &contacts,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.directory.clone(),
                None,
            )
            .await
            .context("the certificate authority did not create the account")?;
        write_private(
            &self.account_path(),
            &serde_json::to_vec_pretty(&credentials)?,
        )?;
        Ok(())
    }

    async fn account(&self) -> Result<Account> {
        let raw = std::fs::read(self.account_path()).map_err(|_| {
            anyhow!("no certificate account yet; run `rexmail setup` and agree to the terms")
        })?;
        let credentials: AccountCredentials =
            serde_json::from_slice(&raw).context("the certificate account file is damaged")?;
        Ok(self.builder()?.from_credentials(credentials).await?)
    }

    /// Gets a new certificate for `hostname` and saves it. The challenge
    /// address (port 443 by default) must be free for the moment it takes.
    pub async fn issue(&self, hostname: &str) -> Result<()> {
        let account = self.account().await?;
        let ids = [Identifier::Dns(hostname.to_owned())];
        let mut order = account
            .new_order(&NewOrder::new(&ids))
            .await
            .context("the certificate authority refused the order")?;

        let (answers, responder) = match &self.shared {
            Some(shared) => (shared.clone(), None),
            None => {
                let listener = TcpListener::bind(self.challenge_listen)
                    .await
                    .with_context(|| {
                        format!(
                            "cannot listen on {} to prove the name is ours; port 443 has to \
                             be free (is a web server running?)",
                            self.challenge_listen
                        )
                    })?;
                let answers = Challenges::default();
                let responder = tokio::spawn(respond(listener, answers.clone()));
                (answers, Some(responder))
            }
        };
        let result = async {
            let mut auths = order.authorizations();
            while let Some(auth) = auths.next().await {
                let mut auth = auth?;
                match auth.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    s => bail!("the certificate authority says the name is {s:?}"),
                }
                let mut challenge = auth.challenge(ChallengeType::TlsAlpn01).ok_or_else(|| {
                    anyhow!("the certificate authority doesn't offer TLS-ALPN-01")
                })?;
                let digest = challenge.key_authorization().digest();
                answers.set(hostname, challenge_cert(hostname, digest.as_ref())?);
                challenge.set_ready().await?;
            }
            let status = order.poll_ready(&RetryPolicy::default()).await?;
            if status != OrderStatus::Ready {
                bail!(
                    "the certificate authority could not check {hostname} on port 443 \
                     ({status:?}); check that the name points at this server and that \
                     port 443 is open"
                );
            }
            let key_pem = order.finalize().await?;
            let chain_pem = order.poll_certificate(&RetryPolicy::default()).await?;
            Ok((key_pem, chain_pem))
        }
        .await;
        answers.remove(hostname);
        if let Some(responder) = responder {
            responder.abort();
            // Wait for the listener to close, so port 443 is free on return.
            let _ = responder.await;
        }
        let (key_pem, chain_pem) = result?;
        // Both files are replaced in one step each. The key goes first, so a
        // reader never pairs a new certificate with the old key for long.
        write_private(&self.key_path(), key_pem.as_bytes())?;
        write_private(&self.cert_path(), chain_pem.as_bytes())?;
        Ok(())
    }

    /// True when there is no certificate yet, or the one there has used up
    /// two thirds of its lifetime.
    pub fn needs_renewal(&self, now_unix: i64) -> bool {
        match std::fs::read(self.cert_path()) {
            Ok(pem) => renewal_due(&pem, now_unix).unwrap_or(true),
            Err(_) => true,
        }
    }
}

/// Default address for the TLS-ALPN-01 challenge.
pub const CHALLENGE_PORT_443: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 443);

/// The ACME settings from the config file, when `tls.acme` is on.
pub fn from_config(config: &rexmail_config::Config) -> Option<Acme> {
    let tls = &config.tls;
    tls.acme.then(|| {
        Acme::new(
            &config.server.data_dir,
            tls.acme_directory.as_deref().unwrap_or(LETS_ENCRYPT),
            tls.acme_challenge.unwrap_or(CHALLENGE_PORT_443),
        )
    })
}

/// The certificate the server starts with: the saved ACME certificate if
/// there is one, otherwise a self-signed one until the first is issued.
pub fn initial_cert(acme: &Acme, hostname: &str) -> Result<Arc<CertifiedKey>> {
    if acme.has_certificate() {
        match rexmail_tls::load_certified_key(&acme.cert_path(), &acme.key_path()) {
            Ok(ck) => return Ok(ck),
            Err(e) => tracing::warn!("saved certificate unusable, getting a new one: {e}"),
        }
    }
    Ok(rexmail_tls::self_signed_key(hostname)?)
}

/// Keeps the certificate fresh while the server runs: checks twice a day,
/// renews when a third of its life is left, and puts the new certificate in
/// use right away. After a failure it tries again in an hour.
pub async fn keep_renewed(acme: Acme, hostname: String, live: Arc<rexmail_tls::LiveCert>) {
    loop {
        let wait = if !acme.has_account() {
            tracing::warn!(
                "automatic certificates are on but there is no account; run `rexmail setup`"
            );
            Duration::from_secs(12 * 3600)
        } else if acme.needs_renewal(now_unix()) {
            tracing::info!("getting a certificate for {hostname}");
            let got = acme.issue(&hostname).await.and_then(|()| {
                Ok(rexmail_tls::load_certified_key(
                    &acme.cert_path(),
                    &acme.key_path(),
                )?)
            });
            match got {
                Ok(ck) => {
                    live.set(ck);
                    tracing::info!("new certificate for {hostname} is in use");
                    Duration::from_secs(12 * 3600)
                }
                Err(e) => {
                    tracing::warn!("could not get a certificate, trying again in an hour: {e:#}");
                    Duration::from_secs(3600)
                }
            }
        } else {
            Duration::from_secs(12 * 3600)
        };
        tokio::time::sleep(wait).await;
    }
}

/// Whether a certificate is due for renewal: a third of its lifetime or
/// less is left. For a 90-day certificate that is 30 days before it ends.
pub fn renewal_due(cert_pem: &[u8], now_unix: i64) -> Result<bool> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem)
        .map_err(|e| anyhow!("unreadable certificate: {e}"))?;
    let cert = pem
        .parse_x509()
        .map_err(|e| anyhow!("unreadable certificate: {e}"))?;
    let v = cert.validity();
    let (start, end) = (v.not_before.timestamp(), v.not_after.timestamp());
    let renew_at = end - (end - start) / 3;
    Ok(now_unix >= renew_at)
}

/// Seconds since 1970, for [`Acme::needs_renewal`].
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Writes a file only the owner can read, replacing it in one step.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("no directory")?;
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// The self-signed certificate that answers a TLS-ALPN-01 challenge: it
/// names the host and carries the key authorization digest.
pub fn challenge_cert(hostname: &str, digest: &[u8]) -> Result<Arc<CertifiedKey>> {
    let mut params = rcgen::CertificateParams::new(vec![hostname.to_owned()])?;
    params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(digest));
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let signing = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )))?;
    Ok(Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(cert.der().to_vec())],
        signing,
    )))
}

/// The answers to TLS-ALPN-01 checks that are going on, by host name.
#[derive(Debug, Default, Clone)]
pub struct Challenges(Arc<Mutex<HashMap<String, Arc<CertifiedKey>>>>);

impl Challenges {
    fn set(&self, name: &str, cert: Arc<CertifiedKey>) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_lowercase(), cert);
    }

    fn remove(&self, name: &str) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&name.to_lowercase());
    }

    /// The answer for a TLS handshake, if it is the CA's check: those
    /// always ask for acme-tls/1 and name a host we are proving.
    pub fn answer(&self, hello: &ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let wants_acme = hello.alpn()?.any(|p| p == ACME_TLS_ALPN);
        if !wants_acme {
            return None;
        }
        let name = hello.server_name()?.to_lowercase();
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&name)
            .cloned()
    }
}

impl ResolvesServerCert for Challenges {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.answer(&hello)
    }
}

/// Certificates for a web server that shares port 443 with the ACME check:
/// the CA's check gets its answer, everyone else the live certificate.
#[derive(Debug)]
pub struct HttpsCerts {
    pub live: Arc<rexmail_tls::LiveCert>,
    pub challenges: Option<Challenges>,
}

impl ResolvesServerCert for HttpsCerts {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let wants_acme = hello
            .alpn()
            .is_some_and(|mut p| p.any(|p| p == ACME_TLS_ALPN));
        if wants_acme {
            return self.challenges.as_ref()?.answer(&hello);
        }
        Some(self.live.current())
    }
}

/// Answers TLS-ALPN-01 checks until aborted.
async fn respond(listener: TcpListener, answers: Challenges) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let Ok(builder) = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    else {
        return;
    };
    let mut cfg = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(answers));
    cfg.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            continue;
        };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            // The handshake is the whole answer; the CA closes right after.
            let _ = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(sock)).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_after_two_thirds() {
        let mut params = rcgen::CertificateParams::new(vec!["mail.x.org".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2026, 4, 1); // 90 days
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        let day = 86_400;
        let start = 1_767_225_600; // 2026-01-01
        assert!(!renewal_due(pem.as_bytes(), start + 10 * day).unwrap());
        assert!(!renewal_due(pem.as_bytes(), start + 59 * day).unwrap());
        assert!(renewal_due(pem.as_bytes(), start + 61 * day).unwrap());
        assert!(renewal_due(b"junk", start).is_err());
    }

    #[test]
    fn private_files_are_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a/key.pem");
        write_private(&p, b"secret").unwrap();
        write_private(&p, b"secret2").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"secret2");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn challenge_cert_has_the_digest() {
        let digest = [7u8; 32];
        let ck = challenge_cert("mail.x.org", &digest).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(ck.cert[0].as_ref()).unwrap();
        let ext = cert
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("acmeIdentifier extension");
        assert!(ext.critical);
        // An OCTET STRING holding the 32-byte digest.
        assert_eq!(&ext.value[2..], &digest);
    }
}

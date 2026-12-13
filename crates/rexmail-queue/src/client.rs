//! A small SMTP client for delivering to other servers.

use crate::{QueueContext, Target, TlsNeed, TlsPlan, tlsrpt::Seen};
use rexmail_store::RelayHost;
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

/// What happened to one delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Accepted; holds the server's reply.
    Delivered(String),
    /// Try again later.
    Temporary(String),
    /// Will never work; bounce it.
    Permanent(String),
}

struct Reply {
    code: u16,
    text: String,
}

impl Reply {
    fn outcome(&self, stage: &str) -> Outcome {
        let msg = format!("{stage}: {} {}", self.code, self.text);
        if self.code >= 500 {
            Outcome::Permanent(msg)
        } else {
            Outcome::Temporary(msg)
        }
    }
}

const MAX_REPLY_LINES: usize = 100;

async fn read_reply<S: AsyncRead + Unpin>(io: &mut BufReader<S>, t: Duration) -> io::Result<Reply> {
    let mut text = String::new();
    let mut line = String::new();
    for _ in 0..MAX_REPLY_LINES {
        line.clear();
        let n = timeout(t, io.read_line(&mut line))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reply timeout"))??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed",
            ));
        }
        if line.len() > 4096 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "reply too long"));
        }
        let l = line.trim_end();
        let code: u16 = l
            .get(..3)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad reply"))?;
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(l.get(4..).unwrap_or(""));
        if l.as_bytes().get(3) != Some(&b'-') {
            return Ok(Reply { code, text });
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "reply has too many lines",
    ))
}

async fn cmd<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut BufReader<S>,
    line: &str,
    t: Duration,
) -> io::Result<Reply> {
    io.get_mut().write_all(line.as_bytes()).await?;
    io.get_mut().write_all(b"\r\n").await?;
    io.get_mut().flush().await?;
    read_reply(io, t).await
}

/// Delivers one message to one server.
pub async fn deliver(
    ctx: &QueueContext,
    target: &Target,
    plan: &TlsPlan,
    sender: &str,
    recipient: &str,
    data: &[u8],
) -> (Outcome, Seen) {
    let mut seen = Seen::Nothing;
    let o = match deliver_inner(ctx, target, plan, sender, recipient, data, &mut seen).await {
        Ok(o) => o,
        Err(e) => Outcome::Temporary(format!("{} ({}): {e}", target.host, target.addr)),
    };
    (o, seen)
}

#[allow(clippy::too_many_arguments)]
async fn deliver_inner(
    ctx: &QueueContext,
    target: &Target,
    plan: &TlsPlan,
    sender: &str,
    recipient: &str,
    data: &[u8],
    seen: &mut Seen,
) -> io::Result<Outcome> {
    let t = ctx.timeout;
    let tcp = timeout(t, TcpStream::connect(target.addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))??;
    let _ = tcp.set_nodelay(true);
    let mut io = BufReader::new(tcp);
    let greeting = read_reply(&mut io, t).await?;
    if greeting.code != 220 {
        return Ok(greeting.outcome("greeting"));
    }
    let ehlo = cmd(&mut io, &format!("EHLO {}", ctx.hostname), t).await?;
    if ehlo.code != 250 {
        return Ok(ehlo.outcome("EHLO"));
    }
    let must = plan.need >= TlsNeed::Encrypted;
    if plan.need != TlsNeed::Never && has_ext(&ehlo.text, "STARTTLS") {
        let r = cmd(&mut io, "STARTTLS", t).await?;
        if r.code == 220 {
            if !io.buffer().is_empty() {
                return Ok(Outcome::Temporary("server sent data after STARTTLS".into()));
            }
            let name = ServerName::try_from(target.host.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let tls = match plan.need {
                TlsNeed::Dane => crate::dane::connector(plan.dane.clone().unwrap_or_default()),
                TlsNeed::Verified => ctx.relay_tls.clone().unwrap_or_else(verified_connector),
                _ => connector(),
            };
            let tls = match timeout(t, tls.connect(name, io.into_inner())).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) if must => {
                    *seen = Seen::Failed(crate::tlsrpt::failure_kind(&e));
                    return Ok(Outcome::Temporary(format!(
                        "TLS with {} failed ({e}), and {}",
                        target.host, plan.why
                    )));
                }
                Ok(Err(e)) => {
                    *seen = Seen::Failed(crate::tlsrpt::failure_kind(&e));
                    return Err(e);
                }
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "TLS timeout")),
            };
            *seen = Seen::Ok;
            if plan.audit_cert
                && let Some(certs) = tls.get_ref().1.peer_certificates()
            {
                *seen = crate::tlsrpt::audit_certificate(
                    &crate::tlsrpt::public_verifier(),
                    certs,
                    &target.host,
                );
            }
            let mut io = BufReader::new(tls);
            let ehlo = cmd(&mut io, &format!("EHLO {}", ctx.hostname), t).await?;
            if ehlo.code != 250 {
                return Ok(ehlo.outcome("EHLO after STARTTLS"));
            }
            return transaction(&mut io, &ehlo.text, sender, recipient, data, t).await;
        }
        if must {
            *seen = Seen::Failed("starttls-not-supported");
            return Ok(Outcome::Temporary(format!(
                "{} refused STARTTLS ({} {}), and {}",
                target.host, r.code, r.text, plan.why
            )));
        }
    } else if must {
        *seen = Seen::Failed("starttls-not-supported");
        return Ok(Outcome::Temporary(format!(
            "{} doesn't offer STARTTLS, and {}",
            target.host, plan.why
        )));
    } else if plan.audit_cert {
        *seen = Seen::Failed("starttls-not-supported");
    }
    transaction(&mut io, &ehlo.text, sender, recipient, data, t).await
}

/// Sends one message through a relay host: always over TLS with a
/// checked certificate (implicit TLS on port 465, STARTTLS otherwise),
/// logging in when the relay has a login.
pub async fn relay(
    ctx: &QueueContext,
    relay: &RelayHost,
    sender: &str,
    recipient: &str,
    data: &[u8],
) -> Outcome {
    match relay_inner(ctx, relay, sender, recipient, data).await {
        Ok(o) => o,
        Err(e) => Outcome::Temporary(format!("relay {}:{}: {e}", relay.host, relay.port)),
    }
}

async fn relay_inner(
    ctx: &QueueContext,
    relay: &RelayHost,
    sender: &str,
    recipient: &str,
    data: &[u8],
) -> io::Result<Outcome> {
    let t = ctx.timeout;
    let addrs: Vec<std::net::SocketAddr> = timeout(
        t,
        tokio::net::lookup_host((relay.host.as_str(), relay.port)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS timeout"))??
    .collect();
    let mut tcp = None;
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "the host has no address");
    for a in addrs.into_iter().take(4) {
        match timeout(t, TcpStream::connect(a)).await {
            Ok(Ok(s)) => {
                tcp = Some(s);
                break;
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = io::Error::new(io::ErrorKind::TimedOut, "connect timeout"),
        }
    }
    let Some(tcp) = tcp else { return Err(last_err) };
    let _ = tcp.set_nodelay(true);
    let name = ServerName::try_from(relay.host.clone())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let tls = ctx.relay_tls.clone().unwrap_or_else(verified_connector);
    if relay.port == 465 {
        let s = timeout(t, tls.connect(name, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS timeout"))??;
        let mut io = BufReader::new(s);
        let greeting = read_reply(&mut io, t).await?;
        if greeting.code != 220 {
            return Ok(greeting.outcome("relay greeting"));
        }
        return relay_session(&mut io, ctx, relay, sender, recipient, data).await;
    }
    let mut io = BufReader::new(tcp);
    let greeting = read_reply(&mut io, t).await?;
    if greeting.code != 220 {
        return Ok(greeting.outcome("relay greeting"));
    }
    let ehlo = cmd(&mut io, &format!("EHLO {}", ctx.hostname), t).await?;
    if ehlo.code != 250 {
        return Ok(ehlo.outcome("relay EHLO"));
    }
    if !has_ext(&ehlo.text, "STARTTLS") {
        return Ok(Outcome::Temporary(
            "the relay host doesn't offer STARTTLS, and mail to a relay always goes encrypted"
                .into(),
        ));
    }
    let r = cmd(&mut io, "STARTTLS", t).await?;
    if r.code != 220 {
        return Ok(r.outcome("relay STARTTLS"));
    }
    if !io.buffer().is_empty() {
        return Ok(Outcome::Temporary(
            "the relay host sent data after STARTTLS".into(),
        ));
    }
    let s = timeout(t, tls.connect(name, io.into_inner()))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS timeout"))??;
    let mut io = BufReader::new(s);
    relay_session(&mut io, ctx, relay, sender, recipient, data).await
}

/// EHLO, login and the transaction, once the connection is encrypted.
async fn relay_session<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut BufReader<S>,
    ctx: &QueueContext,
    relay: &RelayHost,
    sender: &str,
    recipient: &str,
    data: &[u8],
) -> io::Result<Outcome> {
    use base64::Engine as _;
    let t = ctx.timeout;
    let ehlo = cmd(io, &format!("EHLO {}", ctx.hostname), t).await?;
    if ehlo.code != 250 {
        return Ok(ehlo.outcome("relay EHLO"));
    }
    if !relay.username.is_empty() {
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("\0{}\0{}", relay.username, relay.password));
        let r = cmd(io, &format!("AUTH PLAIN {token}"), t).await?;
        if r.code != 235 {
            // Kept for retries: a wrong login is fixed in the settings, and
            // the mail should go once it is.
            return Ok(Outcome::Temporary(format!(
                "the relay host refused the login: {} {}",
                r.code, r.text
            )));
        }
    }
    transaction(io, &ehlo.text, sender, recipient, data, t).await
}

/// TLS that checks certificates against the public roots.
fn verified_connector() -> tokio_rustls::TlsConnector {
    static CONNECTOR: std::sync::OnceLock<tokio_rustls::TlsConnector> = std::sync::OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add_parsable_certificates(
                webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned(),
            );
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("default TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
        })
        .clone()
}

fn has_ext(ehlo_text: &str, ext: &str) -> bool {
    ehlo_text.split(' ').any(|w| w.eq_ignore_ascii_case(ext))
}

async fn transaction<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut BufReader<S>,
    ehlo: &str,
    sender: &str,
    recipient: &str,
    data: &[u8],
    t: Duration,
) -> io::Result<Outcome> {
    let mut mail = format!("MAIL FROM:<{sender}>");
    if has_ext(ehlo, "SIZE") {
        mail.push_str(&format!(" SIZE={}", data.len()));
    }
    if has_ext(ehlo, "8BITMIME") && !data.is_ascii() {
        mail.push_str(" BODY=8BITMIME");
    }
    let r = cmd(io, &mail, t).await?;
    if r.code != 250 {
        return Ok(r.outcome("MAIL FROM"));
    }
    let r = cmd(io, &format!("RCPT TO:<{recipient}>"), t).await?;
    if !(250..=251).contains(&r.code) {
        return Ok(r.outcome("RCPT TO"));
    }
    let r = cmd(io, "DATA", t).await?;
    if r.code != 354 {
        return Ok(r.outcome("DATA"));
    }
    let body = dot_stuff(data);
    io.get_mut().write_all(&body).await?;
    io.get_mut().write_all(b".\r\n").await?;
    io.get_mut().flush().await?;
    // Servers may take a while to accept the message (RFC 5321: 10 minutes).
    let r = read_reply(io, t.max(Duration::from_secs(600))).await?;
    let _ = cmd(io, "QUIT", t).await;
    if r.code == 250 {
        Ok(Outcome::Delivered(r.text))
    } else {
        Ok(r.outcome("end of data"))
    }
}

/// Escapes lines starting with a dot and makes sure the message ends with
/// CRLF. A dot after a bare CR or LF is escaped too, so no receiver that
/// reads those as line ends can find the end of the data early.
fn dot_stuff(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    let mut at_line_start = true;
    for &b in data {
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        at_line_start = b == b'\n' || b == b'\r';
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Opportunistic TLS, as most mail servers use today: traffic is encrypted
/// against passive listeners even when the certificate cannot be checked.
/// MTA-STS and DANE require checked certificates where the receiving
/// domain asks for it.
fn connector() -> tokio_rustls::TlsConnector {
    static CONNECTOR: std::sync::OnceLock<tokio_rustls::TlsConnector> = std::sync::OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .expect("default TLS versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Opportunistic(provider)))
                .with_no_client_auth();
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
        })
        .clone()
}

#[derive(Debug)]
struct Opportunistic(Arc<CryptoProvider>);

impl ServerCertVerifier for Opportunistic {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::dot_stuff;

    #[test]
    fn stuffing() {
        assert_eq!(dot_stuff(b".a\r\nb\r\n.\r\n"), b"..a\r\nb\r\n..\r\n");
        assert_eq!(dot_stuff(b"x"), b"x\r\n");
        assert_eq!(dot_stuff(b"a\n.\nb\r.\r\n"), b"a\n..\nb\r..\r\n");
    }
}

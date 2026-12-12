//! A small SMTP client for delivering to other servers.

use crate::{QueueContext, Target};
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
    sender: &str,
    recipient: &str,
    data: &[u8],
) -> Outcome {
    match deliver_inner(ctx, target, sender, recipient, data).await {
        Ok(o) => o,
        Err(e) => Outcome::Temporary(format!("{} ({}): {e}", target.host, target.addr)),
    }
}

async fn deliver_inner(
    ctx: &QueueContext,
    target: &Target,
    sender: &str,
    recipient: &str,
    data: &[u8],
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
    if has_ext(&ehlo.text, "STARTTLS") {
        let r = cmd(&mut io, "STARTTLS", t).await?;
        if r.code == 220 {
            if !io.buffer().is_empty() {
                return Ok(Outcome::Temporary("server sent data after STARTTLS".into()));
            }
            let name = ServerName::try_from(target.host.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let tls = timeout(t, connector().connect(name, io.into_inner()))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS timeout"))??;
            let mut io = BufReader::new(tls);
            let ehlo = cmd(&mut io, &format!("EHLO {}", ctx.hostname), t).await?;
            if ehlo.code != 250 {
                return Ok(ehlo.outcome("EHLO after STARTTLS"));
            }
            return transaction(&mut io, &ehlo.text, sender, recipient, data, t).await;
        }
    }
    transaction(&mut io, &ehlo.text, sender, recipient, data, t).await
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

/// Escapes lines starting with a dot and makes sure the message ends with CRLF.
fn dot_stuff(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    let mut at_line_start = true;
    for &b in data {
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        at_line_start = b == b'\n';
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Opportunistic TLS, as most mail servers use today: traffic is encrypted
/// against passive listeners even when the certificate cannot be checked.
/// MTA-STS and DANE (planned) will require valid certificates where the
/// receiving domain asks for it.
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
    }
}

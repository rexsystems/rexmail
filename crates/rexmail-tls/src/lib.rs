//! TLS setup and a stream type that can be upgraded with STARTTLS.
//!
//! Only TLS 1.2 and 1.3 exist in rustls, so old insecure versions are never
//! offered.

use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
pub use rustls_pki_types::CertificateDer as Certificate;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    io,
    path::Path,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
pub use tokio_rustls::TlsAcceptor;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read {path}: {msg}")]
    Read { path: String, msg: String },
    #[error("TLS setup failed: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("could not create certificate: {0}")]
    Rcgen(#[from] rcgen::Error),
}

/// Loads a certificate chain and private key from PEM files.
pub fn load_acceptor(cert: &Path, key: &Path) -> Result<TlsAcceptor, TlsError> {
    let read_err = |path: &Path, e: &dyn std::fmt::Display| TlsError::Read {
        path: path.display().to_string(),
        msg: e.to_string(),
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| read_err(cert, &e))?
        .collect::<Result<_, _>>()
        .map_err(|e| read_err(cert, &e))?;
    if certs.is_empty() {
        return Err(read_err(cert, &"no certificate found"));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| read_err(key, &e))?;
    build(certs, key)
}

/// Creates a self-signed certificate for `hostname`. Only for testing: mail
/// clients will warn about it.
pub fn self_signed_acceptor(hostname: &str) -> Result<TlsAcceptor, TlsError> {
    Ok(self_signed(hostname)?.0)
}

/// Like [`self_signed_acceptor`], and also returns the certificate so tests
/// can trust it.
pub fn self_signed(hostname: &str) -> Result<(TlsAcceptor, CertificateDer<'static>), TlsError> {
    let ck = rcgen::generate_simple_self_signed(vec![hostname.to_owned()])?;
    let cert = ck.cert.der().clone();
    let key =
        PrivateKeyDer::try_from(ck.signing_key.serialize_der()).map_err(|e| TlsError::Read {
            path: "<generated>".into(),
            msg: e.to_string(),
        })?;
    Ok((build(vec![cert.clone()], key)?, cert))
}

fn build(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<TlsAcceptor, TlsError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"imap".to_vec(), b"smtp".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// A certificate that can be swapped while the server runs, so a renewed
/// certificate is used for new connections without a restart.
#[derive(Debug)]
pub struct LiveCert(RwLock<Arc<CertifiedKey>>);

impl LiveCert {
    pub fn new(cert: Arc<CertifiedKey>) -> Arc<Self> {
        Arc::new(LiveCert(RwLock::new(cert)))
    }

    /// Uses `cert` from now on.
    pub fn set(&self, cert: Arc<CertifiedKey>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = cert;
    }

    pub fn current(&self) -> Arc<CertifiedKey> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// An acceptor that always uses the current certificate.
    pub fn acceptor(self: &Arc<Self>) -> Result<TlsAcceptor, TlsError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(self.clone());
        cfg.alpn_protocols = vec![b"imap".to_vec(), b"smtp".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(cfg)))
    }
}

impl ResolvesServerCert for LiveCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

/// Reads a certificate chain and its private key from PEM files.
pub fn load_certified_key(cert: &Path, key: &Path) -> Result<Arc<CertifiedKey>, TlsError> {
    let read_err = |path: &Path, e: &dyn std::fmt::Display| TlsError::Read {
        path: path.display().to_string(),
        msg: e.to_string(),
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| read_err(cert, &e))?
        .collect::<Result<_, _>>()
        .map_err(|e| read_err(cert, &e))?;
    if certs.is_empty() {
        return Err(read_err(cert, &"no certificate found"));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| read_err(key, &e))?;
    certified(certs, key)
}

/// A self-signed certificate for `hostname`, used until a real one exists.
pub fn self_signed_key(hostname: &str) -> Result<Arc<CertifiedKey>, TlsError> {
    let ck = rcgen::generate_simple_self_signed(vec![hostname.to_owned()])?;
    let key =
        PrivateKeyDer::try_from(ck.signing_key.serialize_der()).map_err(|e| TlsError::Read {
            path: "<generated>".into(),
            msg: e.to_string(),
        })?;
    certified(vec![ck.cert.der().clone()], key)
}

fn certified(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let ck = CertifiedKey::from_der(certs, key, &provider)?;
    Ok(Arc::new(ck))
}

/// A TCP connection that is either plain or wrapped in TLS.
pub enum MaybeTls {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    /// Only during an upgrade; never read from or written to.
    Upgrading,
}

impl MaybeTls {
    pub fn is_tls(&self) -> bool {
        matches!(self, MaybeTls::Tls(_))
    }

    /// Runs the TLS handshake on a plain connection.
    pub async fn upgrade(self, acceptor: &TlsAcceptor) -> io::Result<MaybeTls> {
        match self {
            MaybeTls::Plain(tcp) => Ok(MaybeTls::Tls(Box::new(acceptor.accept(tcp).await?))),
            other => Ok(other),
        }
    }
}

fn upgrading() -> io::Error {
    io::Error::other("stream is being upgraded")
}

impl AsyncRead for MaybeTls {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_read(cx, buf),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            MaybeTls::Upgrading => Poll::Ready(Err(upgrading())),
        }
    }
}

impl AsyncWrite for MaybeTls {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_write(cx, buf),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            MaybeTls::Upgrading => Poll::Ready(Err(upgrading())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_flush(cx),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            MaybeTls::Upgrading => Poll::Ready(Err(upgrading())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_shutdown(cx),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            MaybeTls::Upgrading => Poll::Ready(Ok(())),
        }
    }
}

/// Reads one line ending in `\n` into `buf` (cleared first), reading at most
/// `max` bytes. Returns `Ok(false)` at end of stream. A line longer than
/// `max` is an error, so a client cannot make the server buffer without end.
pub async fn read_line_limited<R>(r: &mut R, buf: &mut Vec<u8>, max: usize) -> io::Result<bool>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    use tokio::io::AsyncBufReadExt;
    buf.clear();
    loop {
        let available = r.fill_buf().await?;
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(false)
            } else {
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "partial line"))
            };
        }
        let (take, done) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (available.len(), false),
        };
        if buf.len() + take > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        buf.extend_from_slice(&available[..take]);
        r.consume(take);
        if done {
            return Ok(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_works() {
        self_signed_acceptor("mail.example.com").unwrap();
    }

    #[test]
    fn live_cert_swaps() {
        let a = self_signed_key("a.example.com").unwrap();
        let b = self_signed_key("b.example.com").unwrap();
        let live = LiveCert::new(a.clone());
        live.acceptor().unwrap();
        assert_eq!(live.current().cert, a.cert);
        live.set(b.clone());
        assert_eq!(live.current().cert, b.cert);
    }

    #[tokio::test]
    async fn line_limits() {
        let data: &[u8] = b"short\r\nthis line is too long\r\n";
        let mut r = tokio::io::BufReader::new(data);
        let mut buf = Vec::new();
        assert!(read_line_limited(&mut r, &mut buf, 10).await.unwrap());
        assert_eq!(buf, b"short\r\n");
        assert!(read_line_limited(&mut r, &mut buf, 10).await.is_err());
    }
}

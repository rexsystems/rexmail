//! TLS for connections to other IMAP servers.
//!
//! Certificates are checked against the Mozilla root list, like a browser
//! would. A server with a self-signed certificate can be trusted by
//! pinning the SHA-256 fingerprint of its certificate instead; there is no
//! way to turn checking off. Either way the fingerprint the server showed
//! is kept, so a failed check can tell the person what to pin.

use rustls::{
    DigitallySignedStruct, Error as TlsError, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

/// How the server's certificate is trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// A public certificate authority signed it for this name.
    WebPki,
    /// Its SHA-256 fingerprint is exactly this.
    Pinned([u8; 32]),
}

/// Parses a fingerprint as hex, with or without colons.
pub fn parse_fingerprint(s: &str) -> Option<[u8; 32]> {
    let hexs: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect();
    let raw = hex::decode(hexs).ok()?;
    raw.try_into().ok()
}

/// `AB:CD:...`, the way certificate tools print it.
pub fn format_fingerprint(fp: &[u8]) -> String {
    fp.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(Debug)]
struct Verifier {
    trust: Trust,
    webpki: Arc<WebPkiServerVerifier>,
    provider: Arc<CryptoProvider>,
    seen: Arc<Mutex<Option<[u8; 32]>>>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let fp: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(fp);
        match &self.trust {
            Trust::WebPki => {
                self.webpki
                    .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            }
            Trust::Pinned(want) => {
                // Not secret, but compare without an early exit anyway.
                let diff = want
                    .iter()
                    .zip(fp.iter())
                    .fold(0u8, |a, (x, y)| a | (x ^ y));
                if diff == 0 {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(TlsError::General(
                        "the certificate does not match the pinned fingerprint".into(),
                    ))
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A TLS client setup and where it records the server's fingerprint.
pub struct Connector {
    pub connector: tokio_rustls::TlsConnector,
    pub seen: Arc<Mutex<Option<[u8; 32]>>>,
}

impl Connector {
    pub fn new(trust: Trust) -> Result<Self, TlsError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
        let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| TlsError::General(e.to_string()))?;
        let seen = Arc::new(Mutex::new(None));
        let verifier = Arc::new(Verifier {
            trust,
            webpki,
            provider: provider.clone(),
            seen: seen.clone(),
        });
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(Connector {
            connector: tokio_rustls::TlsConnector::from(Arc::new(cfg)),
            seen,
        })
    }

    /// The fingerprint the server showed, once the handshake got that far.
    pub fn seen_fingerprint(&self) -> Option<String> {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map(|fp| format_fingerprint(&fp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints() {
        let fp = [0xabu8; 32];
        let s = format_fingerprint(&fp);
        assert!(s.starts_with("AB:AB:"));
        assert_eq!(parse_fingerprint(&s), Some(fp));
        assert_eq!(parse_fingerprint(&"ab".repeat(32)), Some(fp));
        assert_eq!(parse_fingerprint("abcd"), None);
        assert_eq!(parse_fingerprint("zz"), None);
    }
}

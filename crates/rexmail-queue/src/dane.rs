//! DANE for mail between servers (RFC 7672): when a domain's MX records
//! and its mail server's `_25._tcp` TLSA records are signed with DNSSEC,
//! mail to it goes only over TLS with a certificate those records name.
//!
//! Only the two usages RFC 7672 allows for SMTP are honored: DANE-EE (3),
//! which pins the server's own certificate or key and needs no name or
//! date checks, and DANE-TA (2), which names the authority that must have
//! signed it. PKIX usages (0 and 1) count as unusable.

use hickory_resolver::{
    TokioResolver,
    proto::{
        dnssec::Proof,
        rr::{
            RData,
            rdata::tlsa::{CertUsage, Matching, Selector},
        },
    },
};
use rustls::{
    CertificateError, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256, Sha512};
use std::sync::Arc;

/// One TLSA record, as numbers, so tests need no DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlsa {
    pub usage: u8,
    pub selector: u8,
    pub matching: u8,
    pub data: Vec<u8>,
}

impl Tlsa {
    /// Whether RFC 7672 lets an SMTP client use this record.
    pub fn usable(&self) -> bool {
        matches!(self.usage, 2 | 3) && self.selector <= 1 && self.matching <= 2
    }

    /// Whether `cert` is the one this record describes.
    pub fn matches(&self, cert: &[u8]) -> bool {
        let selected: &[u8] = match self.selector {
            0 => cert,
            1 => match x509_parser::parse_x509_certificate(cert) {
                Ok((_, c)) => c.tbs_certificate.subject_pki.raw,
                Err(_) => return false,
            },
            _ => return false,
        };
        match self.matching {
            0 => selected == self.data.as_slice(),
            1 => Sha256::digest(selected).as_slice() == self.data.as_slice(),
            2 => Sha512::digest(selected).as_slice() == self.data.as_slice(),
            _ => false,
        }
    }
}

/// What DNSSEC says about one mail server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaneState {
    /// No signed TLSA records: deliver as usual.
    None,
    /// Signed records that name certificates: TLS with one of them only.
    Pinned(Vec<Tlsa>),
    /// Signed records, none usable: TLS is still required (RFC 7672 2.2),
    /// with any certificate.
    EncryptOnly,
    /// The answer looked forged or the lookup failed: skip this server
    /// for now.
    Unusable(String),
}

/// Looks up DNSSEC answers for DANE, with a resolver that checks the
/// signatures itself.
pub struct Dane {
    resolver: TokioResolver,
}

impl Dane {
    /// A validating resolver using the system's name servers and the DNS
    /// root's trust anchor.
    pub fn system() -> std::io::Result<Self> {
        let mut b = TokioResolver::builder_tokio().map_err(std::io::Error::other)?;
        b.options_mut().validate = true;
        let resolver = b.build().map_err(std::io::Error::other)?;
        Ok(Self { resolver })
    }

    /// Whether the domain's MX records are signed. DANE only counts when
    /// they are: otherwise whoever forged them could pick the server too.
    pub async fn mx_secure(&self, domain: &str) -> bool {
        let fqdn = format!("{}.", domain.trim_end_matches('.'));
        match self.resolver.mx_lookup(fqdn.as_str()).await {
            Ok(l) => {
                !l.answers().is_empty() && l.answers().iter().all(|r| r.proof == Proof::Secure)
            }
            // A domain with no MX is its own server; its A records then
            // stand in for the MX, and the TLSA lookup's own proof decides.
            Err(e) => crate::resolve::is_no_records(&e).0,
        }
    }

    /// The TLSA records for port 25 on `host`.
    pub async fn lookup(&self, host: &str) -> DaneState {
        let name = format!("_25._tcp.{}.", host.trim_end_matches('.'));
        let lookup = match self.resolver.tlsa_lookup(name.as_str()).await {
            Ok(l) => l,
            Err(e) if crate::resolve::is_no_records(&e).0 => return DaneState::None,
            Err(e) => return DaneState::Unusable(format!("TLSA lookup for {host} failed: {e}")),
        };
        let mut records = Vec::new();
        for r in lookup.answers() {
            let RData::TLSA(t) = &r.data else { continue };
            match r.proof {
                Proof::Secure => {}
                Proof::Bogus => {
                    return DaneState::Unusable(format!(
                        "the TLSA records of {host} have bad DNSSEC signatures"
                    ));
                }
                _ => return DaneState::None,
            }
            records.push(Tlsa {
                usage: match t.cert_usage {
                    CertUsage::PkixTa => 0,
                    CertUsage::PkixEe => 1,
                    CertUsage::DaneTa => 2,
                    CertUsage::DaneEe => 3,
                    CertUsage::Unassigned(n) => n,
                    CertUsage::Private => 255,
                },
                selector: match t.selector {
                    Selector::Full => 0,
                    Selector::Spki => 1,
                    Selector::Unassigned(n) => n,
                    Selector::Private => 255,
                },
                matching: match t.matching {
                    Matching::Raw => 0,
                    Matching::Sha256 => 1,
                    Matching::Sha512 => 2,
                    Matching::Unassigned(n) => n,
                    Matching::Private => 255,
                },
                data: t.cert_data.clone(),
            });
        }
        state_from(records)
    }
}

/// Sorts signed TLSA records into what delivery must do.
pub fn state_from(records: Vec<Tlsa>) -> DaneState {
    if records.is_empty() {
        return DaneState::None;
    }
    let usable: Vec<Tlsa> = records.into_iter().filter(Tlsa::usable).collect();
    if usable.is_empty() {
        DaneState::EncryptOnly
    } else {
        DaneState::Pinned(usable)
    }
}

/// TLS that accepts only certificates the TLSA records name.
pub fn connector(records: Vec<Tlsa>) -> tokio_rustls::TlsConnector {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(DaneVerifier { records, provider }))
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

#[derive(Debug)]
pub struct DaneVerifier {
    records: Vec<Tlsa>,
    provider: Arc<CryptoProvider>,
}

impl DaneVerifier {
    pub fn new(records: Vec<Tlsa>) -> Self {
        Self {
            records,
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        }
    }
}

impl ServerCertVerifier for DaneVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // DANE-EE: the server's own certificate or key, nothing else checked.
        if self
            .records
            .iter()
            .any(|r| r.usage == 3 && r.matches(end_entity))
        {
            return Ok(ServerCertVerified::assertion());
        }
        // DANE-TA: an authority the server sends along must match, and the
        // certificate must chain to it and carry the server's name.
        for ta in intermediates {
            if !self.records.iter().any(|r| r.usage == 2 && r.matches(ta)) {
                continue;
            }
            let mut roots = RootCertStore::empty();
            if roots.add(ta.clone().into_owned()).is_err() {
                continue;
            }
            let Ok(v) =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                    .build()
            else {
                continue;
            };
            if v.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
                .is_ok()
            {
                return Ok(ServerCertVerified::assertion());
            }
        }
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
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
    ) -> Result<HandshakeSignatureValid, Error> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    fn ee(cert: &[u8], selector: u8, matching: u8) -> Tlsa {
        let selected = if selector == 0 {
            cert.to_vec()
        } else {
            x509_parser::parse_x509_certificate(cert)
                .unwrap()
                .1
                .tbs_certificate
                .subject_pki
                .raw
                .to_vec()
        };
        let data = match matching {
            0 => selected,
            1 => Sha256::digest(&selected).to_vec(),
            _ => Sha512::digest(&selected).to_vec(),
        };
        Tlsa {
            usage: 3,
            selector,
            matching,
            data,
        }
    }

    fn check(
        v: &DaneVerifier,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        host: &str,
    ) -> bool {
        v.verify_server_cert(
            leaf,
            chain,
            &ServerName::try_from(host.to_owned()).unwrap(),
            &[],
            UnixTime::now(),
        )
        .is_ok()
    }

    #[test]
    fn records_pin_the_server_key_or_its_authority() {
        // DANE-EE pins the server's certificate; the name doesn't matter.
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["other.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let leaf = leaf.der().clone();
        for (s, m) in [(0, 0), (0, 1), (1, 1), (1, 2)] {
            let v = DaneVerifier::new(vec![ee(&leaf, s, m)]);
            assert!(
                check(&v, &leaf, &[], "mx.example.com"),
                "selector {s} matching {m}"
            );
        }
        let other = KeyPair::generate().unwrap();
        let other = CertificateParams::new(vec!["mx.example.com".into()])
            .unwrap()
            .self_signed(&other)
            .unwrap();
        let v = DaneVerifier::new(vec![ee(other.der(), 1, 1)]);
        assert!(!check(&v, &leaf, &[], "mx.example.com"));

        // DANE-TA: the authority's key, sent along, signs a certificate
        // for the server's name.
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let srv_key = KeyPair::generate().unwrap();
        let srv = CertificateParams::new(vec!["mx.example.com".into()])
            .unwrap()
            .signed_by(&srv_key, &issuer)
            .unwrap();
        let mut ta = ee(ca_cert.der(), 1, 1);
        ta.usage = 2;
        let v = DaneVerifier::new(vec![ta.clone()]);
        let chain = [ca_cert.der().clone()];
        assert!(check(&v, srv.der(), &chain, "mx.example.com"));
        assert!(
            !check(&v, srv.der(), &chain, "mx.example.net"),
            "name is checked"
        );
        assert!(
            !check(&v, srv.der(), &[], "mx.example.com"),
            "authority must be sent"
        );
    }

    #[test]
    fn unusable_records_still_require_encryption() {
        assert_eq!(state_from(vec![]), DaneState::None);
        let pkix = Tlsa {
            usage: 1,
            selector: 1,
            matching: 1,
            data: vec![0; 32],
        };
        assert_eq!(state_from(vec![pkix.clone()]), DaneState::EncryptOnly);
        let ee = Tlsa {
            usage: 3,
            ..pkix.clone()
        };
        assert_eq!(
            state_from(vec![pkix, ee.clone()]),
            DaneState::Pinned(vec![ee])
        );
    }
}

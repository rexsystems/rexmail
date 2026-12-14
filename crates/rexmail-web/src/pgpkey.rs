//! A small reader for OpenPGP public keys (RFC 9580): just enough to
//! check a key people publish and cut it down to their own user IDs.
//!
//! Only version 4 keys are taken, with an RSA, ECDSA (P-256, P-384,
//! P-521) or Ed25519 primary key, which covers what current OpenPGP apps
//! make. Signatures are checked with aws-lc-rs. Nothing here touches
//! private keys or decrypts anything.
//!
//! The packets kept are written out again byte for byte (with new-format
//! headers), so every signature over them still holds.

use aws_lc_rs::{digest, signature as s};

/// Packet tags (RFC 9580, section 5).
const TAG_SECRET_KEY: u8 = 5;
const TAG_SIGNATURE: u8 = 2;
const TAG_PUBLIC_KEY: u8 = 6;
const TAG_SECRET_SUBKEY: u8 = 7;
const TAG_TRUST: u8 = 12;
const TAG_USER_ID: u8 = 13;
const TAG_PUBLIC_SUBKEY: u8 = 14;
const TAG_USER_ATTRIBUTE: u8 = 17;

/// Signature types (RFC 9580, section 5.2.1).
const SIG_CERTS: std::ops::RangeInclusive<u8> = 0x10..=0x13;
const SIG_SUBKEY_BINDING: u8 = 0x18;
const SIG_PRIMARY_BINDING: u8 = 0x19;
const SIG_DIRECT: u8 = 0x1f;
const SIG_KEY_REVOCATION: u8 = 0x20;
const SIG_SUBKEY_REVOCATION: u8 = 0x28;
const SIG_CERT_REVOCATION: u8 = 0x30;

/// Most packets read from one upload.
const MAX_PACKETS: usize = 2000;

const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ED25519: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];

#[derive(Debug, Clone)]
struct Packet {
    tag: u8,
    body: Vec<u8>,
}

/// Bytes read one field at a time.
struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, i: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.i.checked_add(n)?;
        let out = self.b.get(self.i..end)?;
        self.i = end;
        Some(out)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A multiprecision integer, without its leading zero bytes.
    fn mpi(&mut self) -> Option<&'a [u8]> {
        let bits = self.u16()?;
        let raw = self.take(bits.div_ceil(8))?;
        let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
        Some(&raw[start..])
    }

    fn rest(&mut self) -> &'a [u8] {
        let out = &self.b[self.i.min(self.b.len())..];
        self.i = self.b.len();
        out
    }
}

/// Splits binary OpenPGP data into packets.
fn packets(data: &[u8]) -> Result<Vec<Packet>, String> {
    let bad = || "this isn't an OpenPGP public key".to_owned();
    let mut r = Reader::new(data);
    let mut out = Vec::new();
    while r.i < data.len() {
        if out.len() >= MAX_PACKETS {
            return Err("this key has too many parts".into());
        }
        let head = r.u8().ok_or_else(bad)?;
        if head & 0x80 == 0 {
            return Err(bad());
        }
        let (tag, len) = if head & 0x40 != 0 {
            let first = usize::from(r.u8().ok_or_else(bad)?);
            let len = match first {
                0..=191 => first,
                192..=223 => ((first - 192) << 8) + usize::from(r.u8().ok_or_else(bad)?) + 192,
                255 => r.u32().ok_or_else(bad)? as usize,
                // Partial lengths are only for data, never in keys.
                _ => return Err(bad()),
            };
            (head & 0x3f, len)
        } else {
            let len = match head & 3 {
                0 => usize::from(r.u8().ok_or_else(bad)?),
                1 => r.u16().ok_or_else(bad)?,
                2 => r.u32().ok_or_else(bad)? as usize,
                _ => return Err(bad()),
            };
            ((head >> 2) & 0x0f, len)
        };
        let body = r.take(len).ok_or_else(bad)?.to_vec();
        out.push(Packet { tag, body });
    }
    Ok(out)
}

/// The packet with a new-format header.
fn write_packet(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(0xc0 | tag);
    let n = body.len();
    if n < 192 {
        out.push(n as u8);
    } else if n < 8384 {
        let m = n - 192;
        out.push((m >> 8) as u8 + 192);
        out.push(m as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
}

/// CRC-24 of the armor checksum (RFC 9580, section 6.1).
fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xb7_04ce;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x100_0000 != 0 {
                crc ^= 0x186_4cfb;
            }
        }
    }
    crc & 0xff_ffff
}

const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const END: &str = "-----END PGP PUBLIC KEY BLOCK-----";

/// Reads an ASCII-armored public key block.
pub fn dearmor(text: &str) -> Result<Vec<u8>, String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let bad = || "the armored key is damaged".to_owned();
    let start = text.find(BEGIN).ok_or_else(bad)? + BEGIN.len();
    let end = text[start..].find(END).ok_or_else(bad)? + start;
    let mut lines = text[start..end].lines().map(str::trim).peekable();
    // Header lines ("Comment: …") end at the first empty line.
    if lines.peek().is_some_and(|l| l.is_empty()) {
        lines.next();
    }
    let mut body = String::new();
    let mut checksum = None;
    let mut in_headers = true;
    for l in lines {
        if in_headers && l.contains(':') {
            continue;
        }
        in_headers = false;
        if l.is_empty() {
            continue;
        }
        if let Some(c) = l.strip_prefix('=')
            && c.len() == 4
        {
            checksum = Some(c.to_owned());
            continue;
        }
        body.push_str(l);
    }
    let data = STANDARD.decode(body).map_err(|_| bad())?;
    if let Some(c) = checksum {
        let want = STANDARD.decode(c).map_err(|_| bad())?;
        if want.len() != 3 || crc24(&data).to_be_bytes()[1..] != want[..] {
            return Err(bad());
        }
    }
    Ok(data)
}

/// The armored form of binary key data.
pub fn armor(data: &[u8]) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let b64 = STANDARD.encode(data);
    let mut out = format!("{BEGIN}\n\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push('=');
    out.push_str(&STANDARD.encode(&crc24(data).to_be_bytes()[1..]));
    out.push('\n');
    out.push_str(END);
    out.push('\n');
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
    P521,
}

/// What a key needs to check signatures.
#[derive(Debug, Clone)]
enum Material {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ecdsa {
        curve: Curve,
        point: Vec<u8>,
    },
    Ed25519(Vec<u8>),
    /// Keys that only encrypt, or of a kind not checked here.
    Other,
}

#[derive(Debug, Clone)]
struct Key {
    /// The whole packet body, as hashed into signatures.
    body: Vec<u8>,
    created: u32,
    algorithm: u8,
    material: Material,
}

fn parse_key(body: &[u8]) -> Result<Key, String> {
    let bad = || "a key in this is damaged".to_owned();
    let mut r = Reader::new(body);
    match r.u8().ok_or_else(bad)? {
        4 => {}
        6 => return Err("version 6 keys aren't supported here yet".into()),
        _ => return Err("old version 3 keys aren't taken".into()),
    }
    // A version 4 fingerprint hashes the body with a 2-byte length.
    if body.len() > 0xffff {
        return Err(bad());
    }
    let created = r.u32().ok_or_else(bad)?;
    let algorithm = r.u8().ok_or_else(bad)?;
    let material = match algorithm {
        1..=3 => {
            let n = r.mpi().ok_or_else(bad)?.to_vec();
            let e = r.mpi().ok_or_else(bad)?.to_vec();
            Material::Rsa { n, e }
        }
        19 | 22 => {
            let len = usize::from(r.u8().ok_or_else(bad)?);
            let oid = r.take(len).ok_or_else(bad)?;
            let point = r.mpi().ok_or_else(bad)?.to_vec();
            match (algorithm, oid) {
                (19, OID_P256) => Material::Ecdsa {
                    curve: Curve::P256,
                    point,
                },
                (19, OID_P384) => Material::Ecdsa {
                    curve: Curve::P384,
                    point,
                },
                (19, OID_P521) => Material::Ecdsa {
                    curve: Curve::P521,
                    point,
                },
                // The point is 0x40 and the 32-byte key.
                (22, OID_ED25519) if point.len() == 33 && point[0] == 0x40 => {
                    Material::Ed25519(point[1..].to_vec())
                }
                _ => Material::Other,
            }
        }
        27 => Material::Ed25519(r.take(32).ok_or_else(bad)?.to_vec()),
        _ => Material::Other,
    };
    Ok(Key {
        body: body.to_vec(),
        created,
        algorithm,
        material,
    })
}

/// How a key is hashed into a signature: 0x99, a 2-byte length, the body.
fn key_prefix(k: &Key) -> Vec<u8> {
    let mut v = vec![0x99];
    v.extend_from_slice(&(k.body.len() as u16).to_be_bytes());
    v.extend_from_slice(&k.body);
    v
}

fn fingerprint(k: &Key) -> String {
    let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &key_prefix(k));
    hex::encode_upper(d.as_ref())
}

fn algorithm_name(k: &Key) -> String {
    match &k.material {
        Material::Rsa { n, .. } => {
            let bits = n.len() * 8 - n.first().map_or(0, |b| b.leading_zeros() as usize);
            format!("RSA {bits}")
        }
        Material::Ecdsa { curve, .. } => match curve {
            Curve::P256 => "ECDSA P-256".into(),
            Curve::P384 => "ECDSA P-384".into(),
            Curve::P521 => "ECDSA P-521".into(),
        },
        Material::Ed25519(_) => "Ed25519".into(),
        Material::Other => format!("algorithm {}", k.algorithm),
    }
}

#[derive(Debug, Clone)]
struct Sig {
    body: Vec<u8>,
    typ: u8,
    algorithm: u8,
    hash: u8,
    /// Where the hashed part of the body ends.
    hashed_end: usize,
    created: u32,
    key_expires: Option<u32>,
    key_flags: u8,
    /// The primary key binding signature a signing subkey carries.
    embedded: Option<Vec<u8>>,
    /// The signature's numbers: one for RSA, r and s otherwise.
    values: Vec<Vec<u8>>,
    /// A critical subpacket this reader doesn't know, which makes the
    /// signature one not to trust.
    unknown_critical: bool,
}

/// Subpacket types read or known to be harmless.
const KNOWN_SUBPACKETS: &[u8] = &[
    2, 3, 4, 5, 7, 9, 11, 12, 16, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
    37, 39,
];

fn subpackets(area: &[u8], hashed: bool, sig: &mut Sig) -> Option<()> {
    let mut r = Reader::new(area);
    while r.i < area.len() {
        let first = usize::from(r.u8()?);
        let len = match first {
            0..=191 => first,
            192..=254 => ((first - 192) << 8) + usize::from(r.u8()?) + 192,
            _ => r.u32()? as usize,
        };
        let data = r.take(len)?;
        let (&kind, value) = data.split_first()?;
        let critical = kind & 0x80 != 0;
        let kind = kind & 0x7f;
        let u32_of = |v: &[u8]| {
            v.get(..4)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        };
        match kind {
            2 if hashed => sig.created = u32_of(value)?,
            9 if hashed => sig.key_expires = u32_of(value),
            27 if hashed => sig.key_flags = value.first().copied().unwrap_or(0),
            32 => sig.embedded = Some(value.to_vec()),
            _ => {}
        }
        if hashed && critical && !KNOWN_SUBPACKETS.contains(&kind) {
            sig.unknown_critical = true;
        }
    }
    Some(())
}

/// Reads a version 4 signature. Others are left out as unreadable.
fn parse_sig(body: &[u8]) -> Option<Sig> {
    let mut r = Reader::new(body);
    if r.u8()? != 4 {
        return None;
    }
    let typ = r.u8()?;
    let algorithm = r.u8()?;
    let hash = r.u8()?;
    let hashed_len = r.u16()?;
    let hashed = r.take(hashed_len)?;
    let hashed_end = r.i;
    let unhashed_len = r.u16()?;
    let unhashed = r.take(unhashed_len)?;
    r.take(2)?;
    let values = match algorithm {
        1..=3 => vec![r.mpi()?.to_vec()],
        19 | 22 => vec![r.mpi()?.to_vec(), r.mpi()?.to_vec()],
        27 => {
            let raw = r.take(64)?;
            vec![raw[..32].to_vec(), raw[32..].to_vec()]
        }
        _ => {
            r.rest();
            Vec::new()
        }
    };
    let mut sig = Sig {
        body: body.to_vec(),
        typ,
        algorithm,
        hash,
        hashed_end,
        created: 0,
        key_expires: None,
        key_flags: 0,
        embedded: None,
        values,
        unknown_critical: false,
    };
    subpackets(hashed, true, &mut sig)?;
    subpackets(unhashed, false, &mut sig)?;
    Some(sig)
}

/// A number padded with zeros on the left to `len` bytes.
fn padded(v: &[u8], len: usize) -> Option<Vec<u8>> {
    (v.len() <= len).then(|| {
        let mut out = vec![0; len - v.len()];
        out.extend_from_slice(v);
        out
    })
}

/// An ASN.1 DER ECDSA signature from r and s.
fn der_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn int(v: &[u8]) -> Vec<u8> {
        let mut out = vec![0x02];
        let lead = v.first().is_some_and(|b| b & 0x80 != 0);
        let len = v.len() + usize::from(lead);
        push_len(&mut out, len);
        if lead {
            out.push(0);
        }
        out.extend_from_slice(v);
        out
    }
    fn push_len(out: &mut Vec<u8>, len: usize) {
        if len < 128 {
            out.push(len as u8);
        } else if len < 256 {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
        }
    }
    let r = if r.is_empty() { vec![0] } else { r.to_vec() };
    let s = if s.is_empty() { vec![0] } else { s.to_vec() };
    let body = [int(&r), int(&s)].concat();
    let mut out = vec![0x30];
    push_len(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

/// Checks that `key` made `sig` over `parts` (and the signature's own
/// trailer).
fn verify(key: &Key, sig: &Sig, parts: &[&[u8]]) -> bool {
    let same_kind = sig.algorithm == key.algorithm
        || (matches!(sig.algorithm, 1 | 3) && matches!(key.algorithm, 1 | 3));
    if !same_kind || sig.unknown_critical || sig.values.is_empty() {
        return false;
    }
    let mut data: Vec<u8> = parts.concat();
    let trailer = &sig.body[..sig.hashed_end];
    data.extend_from_slice(trailer);
    data.extend_from_slice(&[0x04, 0xff]);
    data.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    match &key.material {
        Material::Rsa { n, e } => {
            let alg = match sig.hash {
                2 => &s::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                8 => &s::RSA_PKCS1_2048_8192_SHA256,
                9 => &s::RSA_PKCS1_2048_8192_SHA384,
                10 => &s::RSA_PKCS1_2048_8192_SHA512,
                _ => return false,
            };
            let Some(value) = padded(&sig.values[0], n.len()) else {
                return false;
            };
            let k = s::RsaPublicKeyComponents { n, e };
            k.verify(alg, &data, &value).is_ok()
        }
        Material::Ecdsa { curve, point } => {
            let alg: &s::EcdsaVerificationAlgorithm = match (curve, sig.hash) {
                (Curve::P256, 8) => &s::ECDSA_P256_SHA256_ASN1,
                (Curve::P256, 9) => &s::ECDSA_P256_SHA384_ASN1,
                (Curve::P256, 10) => &s::ECDSA_P256_SHA512_ASN1,
                (Curve::P384, 8) => &s::ECDSA_P384_SHA256_ASN1,
                (Curve::P384, 9) => &s::ECDSA_P384_SHA384_ASN1,
                (Curve::P384, 10) => &s::ECDSA_P384_SHA512_ASN1,
                (Curve::P521, 8) => &s::ECDSA_P521_SHA256_ASN1,
                (Curve::P521, 9) => &s::ECDSA_P521_SHA384_ASN1,
                (Curve::P521, 10) => &s::ECDSA_P521_SHA512_ASN1,
                _ => return false,
            };
            let [r, sv] = &sig.values[..] else {
                return false;
            };
            s::UnparsedPublicKey::new(alg, point)
                .verify(&data, &der_signature(r, sv))
                .is_ok()
        }
        Material::Ed25519(pk) => {
            // EdDSA in OpenPGP signs the digest, not the data.
            let alg = match sig.hash {
                8 => &digest::SHA256,
                9 => &digest::SHA384,
                10 => &digest::SHA512,
                _ => return false,
            };
            let [r, sv] = &sig.values[..] else {
                return false;
            };
            let (Some(r), Some(sv)) = (padded(r, 32), padded(sv, 32)) else {
                return false;
            };
            let d = digest::digest(alg, &data);
            s::UnparsedPublicKey::new(&s::ED25519, pk)
                .verify(d.as_ref(), &[r, sv].concat())
                .is_ok()
        }
        Material::Other => false,
    }
}

/// A user ID as hashed into a certification: 0xb4, a 4-byte length, the ID.
fn uid_prefix(uid: &[u8]) -> Vec<u8> {
    let mut v = vec![0xb4];
    v.extend_from_slice(&(uid.len() as u32).to_be_bytes());
    v.extend_from_slice(uid);
    v
}

/// A user ID with the signatures that followed it.
struct UserId {
    id: Vec<u8>,
    sigs: Vec<Sig>,
}

struct Subkey {
    key: Key,
    sigs: Vec<Sig>,
}

/// What came out of checking a key.
#[derive(Debug)]
pub struct Parsed {
    pub fingerprint: String,
    pub algorithm: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    /// The user IDs whose self-signature holds, as text.
    pub user_ids: Vec<String>,
    /// The key as published: the primary key with its direct signatures,
    /// the user IDs `keep` chose with their self-signatures, and the
    /// subkeys bound to it.
    pub published: Vec<u8>,
    /// Whether that left anything out of what was uploaded.
    pub stripped: bool,
    /// Subkeys kept.
    pub subkeys: usize,
}

/// Reads one binary transferable public key, checks its signatures, and
/// keeps the user IDs for which `keep` says yes. Fails if none is kept.
pub fn check_key(
    data: &[u8],
    keep: impl Fn(&str) -> bool,
    none_kept: impl FnOnce(&[String]) -> String,
) -> Result<Parsed, String> {
    let all = packets(data)?;
    let mut it = all.iter().filter(|p| p.tag != TAG_TRUST);
    let first = it.next().ok_or("there's no key in this")?;
    match first.tag {
        TAG_PUBLIC_KEY => {}
        TAG_SECRET_KEY | TAG_SECRET_SUBKEY => return Err(PRIVATE.into()),
        _ => return Err("this isn't an OpenPGP public key".into()),
    }
    let primary = parse_key(&first.body)?;
    if matches!(primary.material, Material::Other) {
        return Err(format!(
            "keys of this kind ({}) can't be checked here; use RSA, ECDSA or Ed25519",
            algorithm_name(&primary)
        ));
    }
    let mut key_sigs: Vec<Sig> = Vec::new();
    let mut users: Vec<UserId> = Vec::new();
    let mut subkeys: Vec<Subkey> = Vec::new();
    let mut attributes = 0;
    // Where the signatures that follow belong.
    enum At {
        Key,
        User,
        Attribute,
        Subkey,
    }
    let mut at = At::Key;
    for p in it {
        match p.tag {
            TAG_SIGNATURE => {
                let Some(sig) = parse_sig(&p.body) else {
                    continue;
                };
                match at {
                    At::Key => key_sigs.push(sig),
                    At::User => users
                        .last_mut()
                        .expect("a user ID came first")
                        .sigs
                        .push(sig),
                    At::Attribute => {}
                    At::Subkey => subkeys
                        .last_mut()
                        .expect("a subkey came first")
                        .sigs
                        .push(sig),
                }
            }
            TAG_USER_ID => {
                users.push(UserId {
                    id: p.body.clone(),
                    sigs: Vec::new(),
                });
                at = At::User;
            }
            TAG_USER_ATTRIBUTE => {
                attributes += 1;
                at = At::Attribute;
            }
            TAG_PUBLIC_SUBKEY => {
                subkeys.push(Subkey {
                    key: parse_key(&p.body)?,
                    sigs: Vec::new(),
                });
                at = At::Subkey;
            }
            TAG_PUBLIC_KEY => return Err("this holds several keys; upload one".into()),
            TAG_SECRET_KEY | TAG_SECRET_SUBKEY => return Err(PRIVATE.into()),
            _ => return Err("this isn't an OpenPGP public key".into()),
        }
    }
    let pk = key_prefix(&primary);
    if key_sigs
        .iter()
        .any(|s| s.typ == SIG_KEY_REVOCATION && verify(&primary, s, &[&pk]))
    {
        return Err("this key has been revoked".into());
    }
    let direct: Vec<&Sig> = key_sigs
        .iter()
        .filter(|s| s.typ == SIG_DIRECT && verify(&primary, s, &[&pk]))
        .collect();
    let mut kept: Vec<(&UserId, Vec<&Sig>)> = Vec::new();
    let mut seen = Vec::new();
    for u in &users {
        let up = uid_prefix(&u.id);
        let good: Vec<&Sig> = u
            .sigs
            .iter()
            .filter(|s| {
                (SIG_CERTS.contains(&s.typ) || s.typ == SIG_CERT_REVOCATION)
                    && verify(&primary, s, &[&pk, &up])
            })
            .collect();
        // A user ID its owner revoked is left out.
        if good.is_empty() || good.iter().any(|s| s.typ == SIG_CERT_REVOCATION) {
            continue;
        }
        let text = String::from_utf8_lossy(&u.id).into_owned();
        seen.push(text.clone());
        if keep(&text) {
            kept.push((u, good));
        }
    }
    if kept.is_empty() {
        return Err(none_kept(&seen));
    }
    let mut bound: Vec<(&Subkey, Vec<&Sig>)> = Vec::new();
    for sk in &subkeys {
        let sp = key_prefix(&sk.key);
        if sk
            .sigs
            .iter()
            .any(|s| s.typ == SIG_SUBKEY_REVOCATION && verify(&primary, s, &[&pk, &sp]))
        {
            continue;
        }
        let good: Vec<&Sig> = sk
            .sigs
            .iter()
            .filter(|s| s.typ == SIG_SUBKEY_BINDING && verify(&primary, s, &[&pk, &sp]))
            // A subkey that signs must agree to belong to this key too.
            .filter(|s| {
                s.key_flags & 0x02 == 0
                    || s.embedded.as_deref().and_then(parse_sig).is_some_and(|b| {
                        b.typ == SIG_PRIMARY_BINDING && verify(&sk.key, &b, &[&pk, &sp])
                    })
            })
            .collect();
        if !good.is_empty() {
            bound.push((sk, good));
        }
    }
    // The newest self-signature says when the key expires.
    let newest = kept
        .iter()
        .flat_map(|(_, sigs)| sigs.iter().copied())
        .chain(direct.iter().copied())
        .max_by_key(|s| s.created);
    let created_at = i64::from(primary.created);
    let expires_at = newest
        .and_then(|s| s.key_expires)
        .filter(|&secs| secs > 0)
        .map(|secs| created_at + i64::from(secs));

    let mut out = Vec::new();
    write_packet(&mut out, TAG_PUBLIC_KEY, &primary.body);
    for s in &direct {
        write_packet(&mut out, TAG_SIGNATURE, &s.body);
    }
    for (u, sigs) in &kept {
        write_packet(&mut out, TAG_USER_ID, &u.id);
        for s in sigs {
            write_packet(&mut out, TAG_SIGNATURE, &s.body);
        }
    }
    for (sk, sigs) in &bound {
        write_packet(&mut out, TAG_PUBLIC_SUBKEY, &sk.key.body);
        for s in sigs {
            write_packet(&mut out, TAG_SIGNATURE, &s.body);
        }
    }
    let kept_sigs: usize = kept.iter().map(|(_, s)| s.len()).sum::<usize>()
        + bound.iter().map(|(_, s)| s.len()).sum::<usize>()
        + direct.len();
    let all_sigs = all.iter().filter(|p| p.tag == TAG_SIGNATURE).count();
    let stripped = kept.len() != users.len()
        || bound.len() != subkeys.len()
        || attributes > 0
        || kept_sigs != all_sigs;
    Ok(Parsed {
        fingerprint: fingerprint(&primary),
        algorithm: algorithm_name(&primary),
        created_at,
        expires_at,
        user_ids: kept
            .iter()
            .map(|(u, _)| String::from_utf8_lossy(&u.id).into_owned())
            .collect(),
        published: out,
        stripped,
        subkeys: bound.len(),
    })
}

const PRIVATE: &str =
    "this is a private key: upload only the public key, and keep the private one to yourself";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc24_matches_a_known_value() {
        // The checksum of nothing is the initial value.
        assert_eq!(crc24(b""), 0xb7_04ce);
        let data = b"some key bytes";
        let text = armor(data);
        assert!(text.starts_with(BEGIN));
        assert_eq!(dearmor(&text).unwrap(), data);
        let broken = text.replace("\n=", "\n=AAAA\nx=");
        assert!(dearmor(&broken).is_err());
    }

    #[test]
    fn packets_round_trip_in_every_length_form() {
        for n in [0, 191, 192, 8383, 8384, 70_000] {
            let body = vec![7u8; n];
            let mut out = Vec::new();
            write_packet(&mut out, TAG_USER_ID, &body);
            let p = packets(&out).unwrap();
            assert_eq!((p[0].tag, p[0].body.len()), (TAG_USER_ID, n));
        }
        // Old format, one-byte length.
        let p = packets(&[0x80 | (TAG_USER_ID << 2), 2, b'a', b'b']).unwrap();
        assert_eq!(p[0].body, b"ab");
        for bad in [
            &[0x00][..],
            &[0xcd, 5, 1],
            &[0xcd, 230, 1, 2],
            &[0x83 | (13 << 2)],
        ] {
            assert!(packets(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ecdsa_signatures_become_der() {
        assert_eq!(
            der_signature(&[0x01], &[0x80]),
            vec![0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80]
        );
    }
}

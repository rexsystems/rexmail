//! Authenticator app codes (TOTP, RFC 6238): 6 digits, 30 seconds, SHA-1,
//! which is what every authenticator app understands.

use totp_rs::{Algorithm, Builder, Totp};

pub const STEP: u64 = 30;

/// A new 160-bit secret.
pub fn new_secret() -> Vec<u8> {
    let mut b = vec![0u8; 20];
    getrandom::fill(&mut b).expect("the system has no randomness");
    b
}

fn totp(secret: &[u8]) -> Totp {
    // Our secrets are 160 bits; the RFC test secret is too, so the checks
    // the compliant builder adds never bite.
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(STEP)
        .with_secret(secret.to_vec())
        .build_noncompliant()
}

/// The time step a code belongs to, if it is right for now give or take
/// one step (clocks drift). The caller must make sure each step is used
/// only once.
pub fn matching_step(secret: &[u8], code: &str, now: u64) -> Option<u64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let t = totp(secret);
    let step = now / STEP;
    [step.saturating_sub(1), step, step + 1]
        .into_iter()
        .find(|s| constant_eq(t.generate(s * STEP).to_string().as_bytes(), code.as_bytes()))
}

/// Compares two secrets in time that only depends on their length.
pub(crate) fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// RFC 4648 base32 without padding, as authenticator apps expect.
pub fn base32(data: &[u8]) -> String {
    const ABC: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ABC[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ABC[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The `otpauth://` address that authenticator apps read from the QR code.
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    let mut url = url::Url::parse("otpauth://totp/").expect("fixed URL");
    url.set_path(&format!("/{issuer}:{account}"));
    url.query_pairs_mut()
        .append_pair("secret", &base32(secret))
        .append_pair("issuer", issuer)
        .append_pair("algorithm", "SHA1")
        .append_pair("digits", "6")
        .append_pair("period", "30");
    url.to_string()
        .replacen("otpauth://totp//", "otpauth://totp/", 1)
}

/// The QR code for `text` as an SVG picture.
pub fn qr_svg(text: &str) -> String {
    match qrcode::QrCode::new(text.as_bytes()) {
        Ok(code) => code
            .render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .dark_color(qrcode::render::svg::Color("#1d1b19"))
            .light_color(qrcode::render::svg::Color("#ffffff"))
            .build(),
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_the_rfc() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn rfc_6238_vector() {
        // The RFC's SHA-1 secret; at 59 s the 8-digit code is 94287082, so
        // the 6-digit one is 287082.
        let secret = b"12345678901234567890";
        assert_eq!(matching_step(secret, "287082", 59), Some(1));
        assert_eq!(matching_step(secret, "287 082", 59 + 30), Some(1));
        assert_eq!(matching_step(secret, "287082", 59 + 90), None);
        assert_eq!(matching_step(secret, "28708", 59), None);
        assert_eq!(matching_step(secret, "abcdef", 59), None);
    }

    #[test]
    fn uri_has_the_secret() {
        let u = otpauth_uri("rexmail", "ana@x.org", b"foobar");
        assert!(
            u.starts_with("otpauth://totp/rexmail:ana@x.org?secret=MZXW6YTBOI"),
            "{u}"
        );
        assert!(qr_svg(&u).contains("<svg"));
    }
}

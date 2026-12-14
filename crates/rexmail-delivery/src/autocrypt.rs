//! The Autocrypt header (Autocrypt Level 1): a sender's OpenPGP key in
//! the mail they send, so the other side's mail app can encrypt replies.
//!
//! The header carries no `prefer-encrypt` attribute, which Autocrypt
//! reads as "no preference": the person hasn't said every mail app of
//! theirs can decrypt.

use base64::{Engine as _, engine::general_purpose::STANDARD};

/// Largest key put in a header. A key cut down to its own user IDs is a
/// few KB at most; a bigger one would make every message heavy.
pub const MAX_KEY: usize = 12 * 1024;

/// The `Autocrypt:` header line for `addr` with the binary `key`,
/// folded at 76 characters.
pub fn header(addr: &str, key: &[u8]) -> String {
    let data = STANDARD.encode(key);
    let mut out = format!("Autocrypt: addr={addr}; keydata=");
    for chunk in data.as_bytes().chunks(76) {
        out.push_str("\r\n ");
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
    }
    out.push_str("\r\n");
    out
}

/// Whether the message's header has a field called `name`.
pub fn has_field(message: &[u8], name: &str) -> bool {
    let end = message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(message.len(), |i| i + 2);
    message[..end]
        .split(|&b| b == b'\n')
        .filter(|l| !l.first().is_some_and(|b| *b == b' ' || *b == b'\t'))
        .any(|l| {
            l.len() > name.len()
                && l[..name.len()].eq_ignore_ascii_case(name.as_bytes())
                && l[name.len()..].trim_ascii_start().first() == Some(&b':')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_the_key() {
        let h = header("a@x.org", &[7u8; 100]);
        assert!(h.starts_with("Autocrypt: addr=a@x.org; keydata=\r\n "));
        assert!(h.ends_with("\r\n"));
        for line in h.split("\r\n") {
            assert!(line.len() <= 78, "{line}");
        }
        let joined: String = h
            .split_once("keydata=")
            .unwrap()
            .1
            .split_whitespace()
            .collect();
        assert_eq!(STANDARD.decode(joined).unwrap(), vec![7u8; 100]);
    }

    #[test]
    fn finds_header_fields() {
        let m = b"From: a@x.org\r\nAutocrypt : addr=a\r\n keydata=x\r\n\r\nAutocrypt: body\r\n";
        assert!(has_field(m, "autocrypt"));
        assert!(has_field(m, "from"));
        assert!(!has_field(m, "to"));
        let m = b"From: a@x.org\r\n\r\nAutocrypt: in the body\r\n";
        assert!(!has_field(m, "autocrypt"));
        let m = b"From: a@x.org\r\nX-Autocrypt: no\r\n\r\n";
        assert!(!has_field(m, "autocrypt"));
    }
}

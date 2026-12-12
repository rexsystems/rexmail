//! Writing IMAP strings.

/// Writes a quoted string, or a literal when quoting cannot carry the bytes.
pub fn quoted(out: &mut Vec<u8>, s: &[u8]) {
    let plain = s.len() <= 1024 && s.iter().all(|&c| (0x20..0x7f).contains(&c));
    if plain {
        out.push(b'"');
        for &c in s {
            if c == b'"' || c == b'\\' {
                out.push(b'\\');
            }
            out.push(c);
        }
        out.push(b'"');
    } else {
        literal(out, s);
    }
}

pub fn literal(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", s.len()).as_bytes());
    out.extend_from_slice(s);
}

pub fn nstring(out: &mut Vec<u8>, s: Option<&[u8]>) {
    match s {
        Some(s) => quoted(out, s),
        None => out.extend_from_slice(b"NIL"),
    }
}

/// Writes an atom when the name is a safe atom, a quoted string otherwise.
pub fn astring(out: &mut Vec<u8>, s: &str) {
    let atom = !s.is_empty()
        && !s.eq_ignore_ascii_case("NIL")
        && s.bytes().all(|c| {
            c.is_ascii_graphic()
                && !matches!(c, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
        });
    if atom {
        out.extend_from_slice(s.as_bytes());
    } else {
        quoted(out, s.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings() {
        let mut o = Vec::new();
        quoted(&mut o, b"a\"b");
        o.push(b' ');
        quoted(&mut o, "ș".as_bytes());
        o.push(b' ');
        astring(&mut o, "INBOX");
        o.push(b' ');
        astring(&mut o, "My Folder");
        assert_eq!(o, b"\"a\\\"b\" {2}\r\n\xc8\x99 INBOX \"My Folder\"");
    }
}

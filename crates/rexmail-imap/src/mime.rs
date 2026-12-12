//! A small MIME structure parser: just enough to answer IMAP `BODY[...]`
//! sections, `BODYSTRUCTURE` and `ENVELOPE` without copying the message.

use crate::write::{nstring, quoted};

const MAX_DEPTH: usize = 24;
const MAX_PARTS: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Leaf,
    Multipart,
    /// `message/rfc822`: `inner[0]` is the encapsulated message.
    Message,
}

/// One MIME entity: a whole message, a part, or an encapsulated message.
#[derive(Debug)]
pub struct Entity<'a> {
    /// The header block, with the blank line that ends it.
    pub header: &'a [u8],
    pub body: &'a [u8],
    pub kind: Kind,
    /// Parts of a multipart, or the one encapsulated message.
    pub inner: Vec<Entity<'a>>,
    pub ctype: String,
    pub subtype: String,
    pub params: Vec<(String, String)>,
}

impl<'a> Entity<'a> {
    /// Parses a whole message.
    pub fn parse(raw: &'a [u8]) -> Entity<'a> {
        let mut count = 0;
        parse_entity(raw, false, 0, &mut count)
    }

    pub fn field(&self, name: &str) -> Option<String> {
        header_field(self.header, name)
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The entity a part number points to, from `self` as a message.
    fn sub(&self, n: usize, is_root: bool) -> Option<&Entity<'a>> {
        if n == 0 {
            return None;
        }
        let container = match self.kind {
            Kind::Message if !is_root => self.inner.first()?,
            _ => self,
        };
        match container.kind {
            Kind::Multipart => container.inner.get(n - 1),
            _ if n == 1 => Some(container),
            _ => None,
        }
    }

    /// Follows a part path like `[1, 2]`; the empty path is the message.
    pub fn find(&self, path: &[usize]) -> Option<&Entity<'a>> {
        let mut e = self;
        for (i, &n) in path.iter().enumerate() {
            e = e.sub(n, i == 0)?;
        }
        Some(e)
    }

    /// For `HEADER`/`TEXT` sections: the message an entity stands for.
    pub fn as_message(&self, is_root: bool) -> &Entity<'a> {
        match self.kind {
            Kind::Message if !is_root => self.inner.first().unwrap_or(self),
            _ => self,
        }
    }
}

fn split_header(raw: &[u8]) -> (&[u8], &[u8]) {
    if raw.starts_with(b"\r\n") {
        return (&raw[..2], &raw[2..]);
    }
    if raw.starts_with(b"\n") {
        return (&raw[..1], &raw[1..]);
    }
    let mut i = 0;
    while let Some(p) = memchr(b'\n', &raw[i..]) {
        let nl = i + p;
        let rest = &raw[nl + 1..];
        if rest.starts_with(b"\r\n") {
            return (&raw[..nl + 3], &raw[nl + 3..]);
        }
        if rest.starts_with(b"\n") {
            return (&raw[..nl + 2], &raw[nl + 2..]);
        }
        i = nl + 1;
    }
    (raw, &raw[raw.len()..])
}

fn memchr(c: u8, s: &[u8]) -> Option<usize> {
    s.iter().position(|&b| b == c)
}

fn parse_entity<'a>(raw: &'a [u8], in_digest: bool, depth: usize, count: &mut usize) -> Entity<'a> {
    *count += 1;
    let (header, body) = split_header(raw);
    let (mut ctype, mut subtype, mut params) = match header_field(header, "Content-Type") {
        Some(v) => parse_content_type(&v),
        None => (String::new(), String::new(), Vec::new()),
    };
    if ctype.is_empty() || subtype.is_empty() {
        if in_digest {
            ctype = "message".into();
            subtype = "rfc822".into();
        } else {
            ctype = "text".into();
            subtype = "plain".into();
            if !params.iter().any(|(k, _)| k == "charset") {
                params.push(("charset".into(), "us-ascii".into()));
            }
        }
    }
    let mut e = Entity {
        header,
        body,
        kind: Kind::Leaf,
        inner: Vec::new(),
        ctype,
        subtype,
        params,
    };
    if depth >= MAX_DEPTH || *count >= MAX_PARTS {
        return e;
    }
    if e.ctype == "multipart" {
        if let Some(boundary) = e.param("boundary").map(str::to_owned) {
            let digest = e.subtype == "digest";
            e.kind = Kind::Multipart;
            for part in split_multipart(body, boundary.as_bytes()) {
                if *count >= MAX_PARTS {
                    break;
                }
                e.inner.push(parse_entity(part, digest, depth + 1, count));
            }
        }
    } else if e.ctype == "message" && (e.subtype == "rfc822" || e.subtype == "global") {
        let enc = header_field(header, "Content-Transfer-Encoding")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(enc.trim(), "base64" | "quoted-printable") {
            e.kind = Kind::Message;
            e.inner.push(parse_entity(body, false, depth + 1, count));
        }
    }
    e
}

/// The bodies of the parts of a multipart body (RFC 2046 §5.1.1).
fn split_multipart<'a>(body: &'a [u8], boundary: &[u8]) -> Vec<&'a [u8]> {
    let mut parts = Vec::new();
    let mut start: Option<usize> = None;
    let mut pos = 0;
    while pos <= body.len() {
        let line_end = memchr(b'\n', &body[pos..]).map_or(body.len(), |p| pos + p);
        let line = &body[pos..line_end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(rest) = line
            .strip_prefix(b"--")
            .and_then(|l| l.strip_prefix(boundary))
        {
            let closing = rest.starts_with(b"--");
            let tail = if closing { &rest[2..] } else { rest };
            if tail.iter().all(|c| *c == b' ' || *c == b'\t') {
                if let Some(s) = start {
                    // The CRLF before the delimiter belongs to the delimiter.
                    let mut end = pos;
                    if end > s && body[end - 1] == b'\n' {
                        end -= 1;
                        if end > s && body[end - 1] == b'\r' {
                            end -= 1;
                        }
                    }
                    parts.push(&body[s..end.max(s)]);
                }
                if closing {
                    return parts;
                }
                start = Some((line_end + 1).min(body.len()));
            }
        }
        pos = line_end + 1;
    }
    if let Some(s) = start {
        parts.push(&body[s..]);
    }
    parts
}

/// Iterates over the raw fields of a header block: `(name, full raw field)`.
pub fn fields(header: &[u8]) -> Vec<(&str, &[u8])> {
    let mut out: Vec<(&str, &[u8])> = Vec::new();
    let mut i = 0;
    while i < header.len() {
        let end = memchr(b'\n', &header[i..]).map_or(header.len(), |p| i + p + 1);
        let line = &header[i..end];
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if let Some(last) = out.last_mut() {
                let start = last.1.as_ptr() as usize - header.as_ptr() as usize;
                last.1 = &header[start..end];
            }
        } else if let Some(colon) = memchr(b':', line) {
            let name = std::str::from_utf8(&line[..colon]).unwrap_or("").trim();
            out.push((name, line));
        }
        i = end;
    }
    out
}

/// The unfolded value of the first field with this name.
pub fn header_field(header: &[u8], name: &str) -> Option<String> {
    let (_, raw) = fields(header)
        .into_iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))?;
    let colon = memchr(b':', raw)?;
    let v = String::from_utf8_lossy(&raw[colon + 1..]);
    let mut out = String::with_capacity(v.len());
    for piece in v.split(['\r', '\n']) {
        if !piece.is_empty() {
            out.push_str(piece);
        }
    }
    Some(out.trim().to_owned())
}

/// Splits `type/subtype; a=b; c="d"` into lower-case parts and parameters.
pub fn parse_content_type(v: &str) -> (String, String, Vec<(String, String)>) {
    let (main, params) = split_params(v);
    let (t, s) = main.split_once('/').unwrap_or((&main, ""));
    (
        t.trim().to_ascii_lowercase(),
        s.trim().to_ascii_lowercase(),
        params,
    )
}

/// Splits `value; a=b; c="d"` into the value and its parameters.
pub fn split_params(v: &str) -> (String, Vec<(String, String)>) {
    let v = strip_comments(v);
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    for c in v.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quote => escaped = true,
            '"' => {
                in_quote = !in_quote;
                cur.push(c);
            }
            ';' if !in_quote => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    let main = parts.remove(0).trim().to_owned();
    let mut params = Vec::new();
    for p in parts {
        if let Some((k, val)) = p.split_once('=') {
            let k = k.trim().to_ascii_lowercase();
            let val = val.trim();
            let val = val
                .strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .unwrap_or(val);
            if !k.is_empty() && params.len() < 32 {
                params.push((k, val.to_owned()));
            }
        }
    }
    (main, params)
}

fn strip_comments(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut depth = 0usize;
    let mut in_quote = false;
    for c in v.chars() {
        match c {
            '"' if depth == 0 => {
                in_quote = !in_quote;
                out.push(c);
            }
            '(' if !in_quote => depth += 1,
            ')' if !in_quote && depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Keeps (or drops) the named fields of a header, ending with a blank line.
pub fn filter_fields(header: &[u8], names: &[String], keep: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, raw) in fields(header) {
        let listed = names.iter().any(|n| n.eq_ignore_ascii_case(name));
        if listed == keep {
            out.extend_from_slice(raw);
            if !raw.ends_with(b"\n") {
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn count_lines(b: &[u8]) -> usize {
    let n = b.iter().filter(|&&c| c == b'\n').count();
    if b.is_empty() || b.ends_with(b"\n") {
        n
    } else {
        n + 1
    }
}

fn param_list(params: &[(String, String)], out: &mut Vec<u8>) {
    if params.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for (i, (k, v)) in params.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        quoted(out, k.to_ascii_uppercase().as_bytes());
        out.push(b' ');
        quoted(out, v.as_bytes());
    }
    out.push(b')');
}

fn disposition(e: &Entity<'_>, out: &mut Vec<u8>) {
    match e.field("Content-Disposition") {
        Some(v) => {
            let (main, params) = split_params(&v);
            out.push(b'(');
            quoted(out, main.to_ascii_lowercase().as_bytes());
            out.push(b' ');
            param_list(&params, out);
            out.push(b')');
        }
        None => out.extend_from_slice(b"NIL"),
    }
}

fn language(e: &Entity<'_>, out: &mut Vec<u8>) {
    match e.field("Content-Language") {
        Some(v) => {
            let langs: Vec<&str> = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if langs.len() == 1 {
                quoted(out, langs[0].as_bytes());
            } else if langs.is_empty() {
                out.extend_from_slice(b"NIL");
            } else {
                out.push(b'(');
                for (i, l) in langs.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    quoted(out, l.as_bytes());
                }
                out.push(b')');
            }
        }
        None => out.extend_from_slice(b"NIL"),
    }
}

/// Writes `BODY` (`ext = false`) or `BODYSTRUCTURE` (`ext = true`).
pub fn body_structure(e: &Entity<'_>, ext: bool, out: &mut Vec<u8>) {
    out.push(b'(');
    if e.kind == Kind::Multipart && !e.inner.is_empty() {
        for p in &e.inner {
            body_structure(p, ext, out);
        }
        out.push(b' ');
        quoted(out, e.subtype.to_ascii_uppercase().as_bytes());
        if ext {
            out.push(b' ');
            param_list(&e.params, out);
            out.push(b' ');
            disposition(e, out);
            out.push(b' ');
            language(e, out);
            out.push(b' ');
            nstring(
                out,
                e.field("Content-Location").as_deref().map(str::as_bytes),
            );
        }
    } else {
        let (t, s) = if e.kind == Kind::Multipart {
            // A multipart without parts reads as plain text.
            ("TEXT".to_owned(), "PLAIN".to_owned())
        } else {
            (e.ctype.to_ascii_uppercase(), e.subtype.to_ascii_uppercase())
        };
        quoted(out, t.as_bytes());
        out.push(b' ');
        quoted(out, s.as_bytes());
        out.push(b' ');
        param_list(&e.params, out);
        out.push(b' ');
        nstring(out, e.field("Content-ID").as_deref().map(str::as_bytes));
        out.push(b' ');
        nstring(
            out,
            e.field("Content-Description").as_deref().map(str::as_bytes),
        );
        out.push(b' ');
        let enc = e
            .field("Content-Transfer-Encoding")
            .map(|v| v.to_ascii_uppercase())
            .unwrap_or_else(|| "7BIT".into());
        quoted(out, enc.as_bytes());
        out.extend_from_slice(format!(" {}", e.body.len()).as_bytes());
        if e.kind == Kind::Message
            && let Some(inner) = e.inner.first()
        {
            out.push(b' ');
            crate::envelope::envelope(inner, out);
            out.push(b' ');
            body_structure(inner, ext, out);
            out.extend_from_slice(format!(" {}", count_lines(e.body)).as_bytes());
        } else if t == "TEXT" {
            out.extend_from_slice(format!(" {}", count_lines(e.body)).as_bytes());
        }
        if ext {
            out.push(b' ');
            nstring(out, e.field("Content-MD5").as_deref().map(str::as_bytes));
            out.push(b' ');
            disposition(e, out);
            out.push(b' ');
            language(e, out);
            out.push(b' ');
            nstring(
                out,
                e.field("Content-Location").as_deref().map(str::as_bytes),
            );
        }
    }
    out.push(b')');
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"From: a@b.c\r\nSubject: hi\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\npreamble\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\nworld\r\n--XX\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\n\r\ninner body\r\n--XX--\r\nepilogue\r\n";

    #[test]
    fn parses_structure() {
        let m = Entity::parse(MSG);
        assert_eq!(m.kind, Kind::Multipart);
        assert_eq!(m.inner.len(), 2);
        assert_eq!(m.inner[0].body, b"hello\r\nworld");
        assert_eq!(m.inner[1].kind, Kind::Message);
        let inner = m.find(&[2]).unwrap().as_message(false);
        assert_eq!(inner.field("Subject").as_deref(), Some("inner"));
        assert_eq!(inner.body, b"inner body");
        assert_eq!(m.find(&[2, 1]).unwrap().body, b"inner body");
        assert!(m.find(&[3]).is_none());
        let mut out = Vec::new();
        body_structure(&m, false, &mut out);
        let s = String::from_utf8(out).unwrap();
        assert!(
            s.starts_with("((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"7BIT\" 12 2)"),
            "{s}"
        );
        assert!(s.ends_with(" \"MIXED\")"), "{s}");
    }

    #[test]
    fn simple_and_fields() {
        let raw = b"Subject: x\r\n y\r\nTo: z@q\r\n\r\nbody";
        let m = Entity::parse(raw);
        assert_eq!(m.field("subject").as_deref(), Some("x y"));
        assert_eq!(m.find(&[1]).unwrap().body, b"body");
        assert_eq!(
            filter_fields(m.header, &["TO".into()], true),
            b"To: z@q\r\n\r\n"
        );
        assert_eq!(
            filter_fields(m.header, &["to".into()], false),
            b"Subject: x\r\n y\r\n\r\n"
        );
        let no_body = Entity::parse(b"Subject: only\r\n");
        assert_eq!(no_body.body, b"");
    }
}

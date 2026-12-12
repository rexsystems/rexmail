//! Reading and parsing IMAP server responses (RFC 3501 / 9051).
//!
//! A response is read whole, literals included, into one buffer, then
//! parsed. Every read is bounded so a hostile server can't make us use
//! unbounded memory.

use std::fmt;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

/// Longest response line without its literals.
pub const MAX_LINE: usize = 256 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("connection: {0}")]
    Io(#[from] std::io::Error),
    #[error("the server closed the connection")]
    Closed,
    #[error("the server sent a response too large to accept ({0} bytes)")]
    TooLarge(u64),
    #[error("the server sent something that is not IMAP: {0}")]
    Syntax(String),
}

/// One parsed value of a response.
#[derive(Clone, PartialEq, Eq)]
pub enum Item {
    Atom(String),
    /// A quoted string or a literal, as bytes.
    Str(Vec<u8>),
    Nil,
    List(Vec<Item>),
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Item::Atom(a) => write!(f, "{a}"),
            Item::Str(s) if s.len() > 64 => write!(f, "<{} bytes>", s.len()),
            Item::Str(s) => write!(f, "{:?}", String::from_utf8_lossy(s)),
            Item::Nil => f.write_str("NIL"),
            Item::List(l) => f.debug_list().entries(l).finish(),
        }
    }
}

impl Item {
    pub fn as_atom(&self) -> Option<&str> {
        match self {
            Item::Atom(a) => Some(a),
            _ => None,
        }
    }

    /// An atom, string or literal as bytes (IMAP's `astring`).
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Item::Atom(a) => Some(a.as_bytes()),
            Item::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_number(&self) -> Option<u64> {
        self.as_atom()?.parse().ok()
    }

    pub fn into_bytes(self) -> Option<Vec<u8>> {
        match self {
            Item::Atom(a) => Some(a.into_bytes()),
            Item::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// Reads one full response: a line and the literals it announces. The
/// trailing CRLF is removed.
pub async fn read_response<R: AsyncBufRead + Unpin>(
    r: &mut R,
    max_literal: u64,
) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::new();
    loop {
        let start = out.len();
        let n = (&mut *r)
            .take(MAX_LINE as u64 + 2)
            .read_until(b'\n', &mut out)
            .await?;
        if n == 0 {
            return Err(ProtoError::Closed);
        }
        if !out.ends_with(b"\n") {
            return Err(ProtoError::TooLarge(n as u64));
        }
        out.pop();
        if out.ends_with(b"\r") {
            out.pop();
        }
        match literal_announced(&out[start..]) {
            Some(len) => {
                if len > max_literal {
                    return Err(ProtoError::TooLarge(len));
                }
                out.extend_from_slice(b"\r\n");
                let at = out.len();
                out.resize(at + len as usize, 0);
                r.read_exact(&mut out[at..]).await.map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        ProtoError::Closed
                    } else {
                        e.into()
                    }
                })?;
            }
            None => return Ok(out),
        }
    }
}

/// The length of a literal the line ends with (`{12}` or `{12+}`).
fn literal_announced(line: &[u8]) -> Option<u64> {
    let body = line.strip_suffix(b"}")?;
    let open = body.iter().rposition(|&b| b == b'{')?;
    let digits = &body[open + 1..];
    let digits = digits.strip_suffix(b"+").unwrap_or(digits);
    if digits.is_empty() || digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// A parser over one response.
pub struct Parser<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Parser { buf, pos: 0 }
    }

    fn err(&self, what: &str) -> ProtoError {
        let end = (self.pos + 40).min(self.buf.len());
        ProtoError::Syntax(format!(
            "{what} near {:?}",
            String::from_utf8_lossy(&self.buf[self.pos..end])
        ))
    }

    pub fn at_end(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    pub fn skip_spaces(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }

    /// What is left, as text.
    pub fn rest(&mut self) -> String {
        let s = String::from_utf8_lossy(&self.buf[self.pos..]).into_owned();
        self.pos = self.buf.len();
        s
    }

    /// A word up to the next space.
    pub fn word(&mut self) -> Result<String, ProtoError> {
        self.skip_spaces();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b' ' {
                break;
            }
            self.pos += 1;
        }
        if start == self.pos {
            return Err(self.err("expected a word"));
        }
        Ok(String::from_utf8_lossy(&self.buf[start..self.pos]).into_owned())
    }

    /// `[CODE args]` at the start of response text, if there is one.
    pub fn resp_code(&mut self) -> Option<String> {
        self.skip_spaces();
        if self.peek() != Some(b'[') {
            return None;
        }
        let end = self.buf[self.pos..].iter().position(|&b| b == b']')?;
        let code = String::from_utf8_lossy(&self.buf[self.pos + 1..self.pos + end]).into_owned();
        self.pos += end + 1;
        self.skip_spaces();
        Some(code)
    }

    /// The next value.
    pub fn item(&mut self) -> Result<Item, ProtoError> {
        self.skip_spaces();
        match self.peek() {
            None => Err(self.err("expected a value")),
            Some(b'(') => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_spaces();
                    match self.peek() {
                        Some(b')') => {
                            self.pos += 1;
                            return Ok(Item::List(items));
                        }
                        None => return Err(self.err("unclosed list")),
                        _ => items.push(self.item()?),
                    }
                }
            }
            Some(b'"') => self.quoted(),
            Some(b'{') => self.literal(),
            Some(_) => {
                let a = self.atom()?;
                Ok(if a.eq_ignore_ascii_case("NIL") {
                    Item::Nil
                } else {
                    Item::Atom(a)
                })
            }
        }
    }

    /// All values to the end.
    pub fn items(&mut self) -> Result<Vec<Item>, ProtoError> {
        let mut v = Vec::new();
        loop {
            self.skip_spaces();
            if self.at_end() {
                return Ok(v);
            }
            v.push(self.item()?);
        }
    }

    fn quoted(&mut self) -> Result<Item, ProtoError> {
        self.pos += 1;
        let mut s = Vec::new();
        loop {
            match self.peek() {
                None => return Err(self.err("unclosed quoted string")),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(Item::Str(s));
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let c = self.peek().ok_or_else(|| self.err("bad escape"))?;
                    s.push(c);
                    self.pos += 1;
                }
                Some(c) => {
                    s.push(c);
                    self.pos += 1;
                }
            }
        }
    }

    fn literal(&mut self) -> Result<Item, ProtoError> {
        let close = self.buf[self.pos..]
            .iter()
            .position(|&b| b == b'}')
            .ok_or_else(|| self.err("bad literal"))?;
        let spec = &self.buf[self.pos + 1..self.pos + close];
        let spec = spec.strip_suffix(b"+").unwrap_or(spec);
        let len: usize = std::str::from_utf8(spec)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| self.err("bad literal length"))?;
        self.pos += close + 1;
        if self.buf.get(self.pos..self.pos + 2) != Some(b"\r\n") {
            return Err(self.err("literal without line end"));
        }
        self.pos += 2;
        let data = self
            .buf
            .get(self.pos..self.pos + len)
            .ok_or_else(|| self.err("short literal"))?
            .to_vec();
        self.pos += len;
        Ok(Item::Str(data))
    }

    /// An atom. Square brackets may hold spaces and parentheses, as in
    /// `BODY[HEADER.FIELDS (DATE)]`; `[Gmail]/Sent` is one atom too.
    fn atom(&mut self) -> Result<String, ProtoError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'[' => {
                    let end = self.buf[self.pos..]
                        .iter()
                        .position(|&c| c == b']')
                        .ok_or_else(|| self.err("unclosed ["))?;
                    self.pos += end + 1;
                }
                b' ' | b'(' | b')' | b'{' | b'"' => break,
                b if b < 0x20 || b == 0x7f => break,
                _ => self.pos += 1,
            }
        }
        if start == self.pos {
            return Err(self.err("expected an atom"));
        }
        Ok(String::from_utf8_lossy(&self.buf[start..self.pos]).into_owned())
    }
}

/// How a string goes into a command: quoted when that is safe, otherwise
/// as a literal.
pub enum Arg<'a> {
    Quoted(String),
    Literal(&'a [u8]),
}

pub fn arg(s: &[u8]) -> Arg<'_> {
    // Printable ASCII can be quoted (with " and \ escaped); anything else,
    // like 8-bit text or line breaks, must go as a literal.
    if s.len() < 1024 && s.iter().all(|&b| (0x20..0x7f).contains(&b)) {
        let mut q = String::with_capacity(s.len() + 2);
        q.push('"');
        for &b in s {
            if b == b'"' || b == b'\\' {
                q.push('\\');
            }
            q.push(b as char);
        }
        q.push('"');
        Arg::Quoted(q)
    } else {
        Arg::Literal(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read(input: &[u8], max: u64) -> Result<Vec<u8>, ProtoError> {
        let mut r = tokio::io::BufReader::new(input);
        read_response(&mut r, max).await
    }

    #[tokio::test]
    async fn reads_lines_and_literals() {
        let r = read(b"* 1 FETCH (UID 5 BODY[] {5}\r\nhello)\r\nnext\r\n", 100)
            .await
            .unwrap();
        assert_eq!(r, b"* 1 FETCH (UID 5 BODY[] {5}\r\nhello)");
        let mut p = Parser::new(&r);
        assert_eq!(p.word().unwrap(), "*");
        assert_eq!(p.word().unwrap(), "1");
        assert_eq!(p.word().unwrap(), "FETCH");
        let Item::List(l) = p.item().unwrap() else {
            panic!()
        };
        assert_eq!(l[0], Item::Atom("UID".into()));
        assert_eq!(l[2], Item::Atom("BODY[]".into()));
        assert_eq!(l[3], Item::Str(b"hello".to_vec()));
        // Too large and cut short.
        assert!(matches!(
            read(b"* {500}\r\nxx", 100).await,
            Err(ProtoError::TooLarge(500))
        ));
        assert!(matches!(
            read(b"* {5}\r\nxx", 100).await,
            Err(ProtoError::Closed)
        ));
        assert!(matches!(read(b"", 100).await, Err(ProtoError::Closed)));
    }

    #[test]
    fn parses_values() {
        let mut p = Parser::new(
            br#"(\HasNoChildren \Sent) "/" "Sent \"Items\"" [Gmail]/Drafts NIL BODY[HEADER.FIELDS (A B)]"#,
        );
        let v = p.items().unwrap();
        assert_eq!(
            v[0],
            Item::List(vec![
                Item::Atom("\\HasNoChildren".into()),
                Item::Atom("\\Sent".into())
            ])
        );
        assert_eq!(v[1], Item::Str(b"/".to_vec()));
        assert_eq!(v[2], Item::Str(b"Sent \"Items\"".to_vec()));
        assert_eq!(v[3], Item::Atom("[Gmail]/Drafts".into()));
        assert_eq!(v[4], Item::Nil);
        assert_eq!(v[5], Item::Atom("BODY[HEADER.FIELDS (A B)]".into()));
        let mut p = Parser::new(b"[UIDVALIDITY 42] UIDs valid");
        assert_eq!(p.resp_code().as_deref(), Some("UIDVALIDITY 42"));
        assert_eq!(p.rest(), "UIDs valid");
        assert!(Parser::new(b"(a b").items().is_err());
        assert!(Parser::new(b"\"abc").items().is_err());
        assert!(Parser::new(b"{9}\r\nab").items().is_err());
    }

    #[test]
    fn quotes_or_literals() {
        assert!(
            matches!(arg(b"alice@example.com"), Arg::Quoted(q) if q == "\"alice@example.com\"")
        );
        assert!(matches!(arg(b"pa\"ss\\"), Arg::Quoted(q) if q == r#""pa\"ss\\""#));
        assert!(matches!(arg("pässword".as_bytes()), Arg::Literal(_)));
        assert!(matches!(arg(b"a\r\nb"), Arg::Literal(_)));
    }
}

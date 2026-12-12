//! Parsing of IMAP client commands (RFC 9051 / RFC 3501 grammar subset).

/// One argument of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    /// An atom, possibly with a `[...]` section and `<...>` partial, such as
    /// `BODY.PEEK[HEADER.FIELDS (FROM)]<0.100>`.
    Atom(String),
    /// A quoted string or a literal.
    Str(Vec<u8>),
    List(Vec<Token>),
    Nil,
}

impl Token {
    /// The token as text: atoms and strings (strings lossy as UTF-8).
    pub fn text(&self) -> Option<String> {
        match self {
            Token::Atom(a) => Some(a.clone()),
            Token::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
            _ => None,
        }
    }

    pub fn atom_upper(&self) -> Option<String> {
        match self {
            Token::Atom(a) => Some(a.to_ascii_uppercase()),
            _ => None,
        }
    }
}

/// A parsed command line.
#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    pub tag: String,
    /// Upper-cased command name, with `UID ` in front for UID commands.
    pub name: String,
    pub args: Vec<Token>,
}

const MAX_DEPTH: usize = 16;

/// Parses a full command, literals included.
pub fn parse_command(input: &[u8]) -> Result<Command, (Option<String>, String)> {
    let input = input
        .strip_suffix(b"\r\n")
        .or_else(|| input.strip_suffix(b"\n"))
        .unwrap_or(input);
    let mut p = Parser { s: input, i: 0 };
    let tag = match p.token(0) {
        Ok(Some(Token::Atom(t))) if valid_tag(&t) => t,
        _ => return Err((None, "missing or invalid tag".into())),
    };
    let fail = |m: String| (Some(tag.clone()), m);
    p.space().map_err(fail)?;
    let mut name = match p.token(0).map_err(fail)? {
        Some(Token::Atom(a)) => a.to_ascii_uppercase(),
        _ => return Err(fail("missing command".into())),
    };
    let mut args = Vec::new();
    loop {
        if p.done() {
            break;
        }
        p.space().map_err(fail)?;
        match p.token(0).map_err(fail)? {
            Some(t) => args.push(t),
            None => return Err(fail("unexpected end".into())),
        }
    }
    if name == "UID" {
        match args.first().and_then(Token::atom_upper) {
            Some(sub) => {
                args.remove(0);
                name = format!("UID {sub}");
            }
            None => return Err(fail("UID needs a command".into())),
        }
    }
    Ok(Command { tag, name, args })
}

fn valid_tag(t: &str) -> bool {
    !t.is_empty() && t.len() <= 64 && !t.contains(['+', '[', ']', '<', '>', '*', '%'])
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn done(&self) -> bool {
        self.i >= self.s.len()
    }

    fn space(&mut self) -> Result<(), String> {
        if self.s.get(self.i) == Some(&b' ') {
            self.i += 1;
            Ok(())
        } else {
            Err("expected a space".into())
        }
    }

    fn token(&mut self, depth: usize) -> Result<Option<Token>, String> {
        if depth > MAX_DEPTH {
            return Err("lists nested too deep".into());
        }
        let Some(&c) = self.s.get(self.i) else {
            return Ok(None);
        };
        match c {
            b'"' => self.quoted().map(Some),
            b'{' => self.literal().map(Some),
            b'(' => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    match self.s.get(self.i) {
                        Some(b')') => {
                            self.i += 1;
                            break;
                        }
                        Some(b' ') if !items.is_empty() => self.i += 1,
                        None => return Err("unclosed list".into()),
                        _ => {}
                    }
                    if self.s.get(self.i) == Some(&b')') {
                        continue;
                    }
                    match self.token(depth + 1)? {
                        Some(t) => items.push(t),
                        None => return Err("unclosed list".into()),
                    }
                }
                Ok(Some(Token::List(items)))
            }
            b' ' | b')' => Err("unexpected character".into()),
            _ => self.atom().map(Some),
        }
    }

    fn quoted(&mut self) -> Result<Token, String> {
        self.i += 1;
        let mut out = Vec::new();
        loop {
            match self.s.get(self.i) {
                None | Some(b'\r') | Some(b'\n') => return Err("unclosed string".into()),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(Token::Str(out));
                }
                Some(b'\\') => {
                    match self.s.get(self.i + 1) {
                        Some(&c @ (b'"' | b'\\')) => out.push(c),
                        _ => return Err("bad escape in string".into()),
                    }
                    self.i += 2;
                }
                Some(&c) => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
    }

    fn literal(&mut self) -> Result<Token, String> {
        let rest = &self.s[self.i..];
        let close = rest.iter().position(|&c| c == b'}').ok_or("bad literal")?;
        let spec = std::str::from_utf8(&rest[1..close]).map_err(|_| "bad literal")?;
        let n: usize = spec
            .trim_end_matches('+')
            .parse()
            .map_err(|_| "bad literal size")?;
        let mut j = self.i + close + 1;
        if self.s.get(j) == Some(&b'\r') {
            j += 1;
        }
        if self.s.get(j) != Some(&b'\n') {
            return Err("literal must end the line".into());
        }
        j += 1;
        let data = self
            .s
            .get(j..j + n)
            .ok_or("literal shorter than announced")?;
        self.i = j + n;
        Ok(Token::Str(data.to_vec()))
    }

    fn atom(&mut self) -> Result<Token, String> {
        let start = self.i;
        let mut brackets = 0usize;
        let mut angle = false;
        while let Some(&c) = self.s.get(self.i) {
            match c {
                b'[' => brackets += 1,
                b']' if brackets > 0 => brackets -= 1,
                b'<' if brackets == 0 => angle = true,
                b'>' if angle => angle = false,
                b' ' | b'(' | b')' if brackets == 0 && !angle => break,
                b'"' | b'{' if brackets == 0 => break,
                b'\r' | b'\n' | 0 => break,
                _ => {}
            }
            self.i += 1;
        }
        if brackets > 0 {
            return Err("unclosed [".into());
        }
        let a = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| "atom is not UTF-8")?;
        if a.is_empty() {
            return Err("empty atom".into());
        }
        if a.eq_ignore_ascii_case("NIL") {
            return Ok(Token::Nil);
        }
        Ok(Token::Atom(a.to_owned()))
    }
}

/// If a line ends with a literal announcement, returns its size and whether
/// it is non-synchronizing (`{n+}`).
pub fn trailing_literal(line: &[u8]) -> Option<(usize, bool)> {
    let line = line
        .strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))?;
    let line = line.strip_suffix(b"}")?;
    let open = line.iter().rposition(|&c| c == b'{')?;
    let spec = std::str::from_utf8(&line[open + 1..]).ok()?;
    let (num, plus) = match spec.strip_suffix('+') {
        Some(n) => (n, true),
        None => (spec, false),
    };
    if num.is_empty() || num.len() > 10 || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((num.parse().ok()?, plus))
}

/// A sequence set like `1:3,7,9:*`; `*` is stored as `u32::MAX`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqSet(pub Vec<(u32, u32)>);

impl SeqSet {
    pub fn parse(s: &str) -> Option<SeqSet> {
        let mut out = Vec::new();
        for part in s.split(',') {
            let num = |x: &str| -> Option<u32> {
                if x == "*" {
                    Some(u32::MAX)
                } else {
                    match x.parse::<u32>() {
                        Ok(0) | Err(_) => None,
                        Ok(n) => Some(n),
                    }
                }
            };
            let (a, b) = match part.split_once(':') {
                Some((a, b)) => (num(a)?, num(b)?),
                None => {
                    let n = num(part)?;
                    (n, n)
                }
            };
            out.push((a.min(b), a.max(b)));
        }
        (!out.is_empty() && out.len() <= 10_000).then_some(SeqSet(out))
    }

    /// Whether `n` is in the set, with `*` meaning `max`.
    pub fn contains(&self, n: u32, max: u32) -> bool {
        self.0.iter().any(|&(a, b)| {
            let fix = |x: u32| if x == u32::MAX { max } else { x };
            let (a, b) = (fix(a), fix(b));
            n >= a.min(b) && n <= a.max(b)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn atom(s: &str) -> Token {
        Token::Atom(s.into())
    }

    #[test]
    fn commands() {
        let c = parse_command(b"a1 LOGIN \"al\\\"ex\" {5}\r\nsecret\r\n").unwrap_err();
        assert_eq!(c.0.as_deref(), Some("a1"));
        let c = parse_command(b"a1 LOGIN \"al\\\"ex\" {6}\r\nsecret\r\n").unwrap();
        assert_eq!(c.name, "LOGIN");
        assert_eq!(
            c.args,
            [
                Token::Str(b"al\"ex".to_vec()),
                Token::Str(b"secret".to_vec())
            ]
        );
        let c = parse_command(
            b"7 uid fetch 1:* (FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO)]<0.100> UID)\r\n",
        )
        .unwrap();
        assert_eq!(c.name, "UID FETCH");
        assert_eq!(
            c.args,
            [
                atom("1:*"),
                Token::List(vec![
                    atom("FLAGS"),
                    atom("BODY.PEEK[HEADER.FIELDS (FROM TO)]<0.100>"),
                    atom("UID")
                ])
            ]
        );
        let c = parse_command(b"x STORE 1 +FLAGS.SILENT (\\Seen \\Deleted)").unwrap();
        assert_eq!(
            c.args[2],
            Token::List(vec![atom("\\Seen"), atom("\\Deleted")])
        );
        let c = parse_command(b"x LIST \"\" *").unwrap();
        assert_eq!(c.args, [Token::Str(vec![]), atom("*")]);
        assert!(parse_command(b"x SEARCH ((((").is_err());
        assert!(parse_command(b"+ NOOP").is_err());
        let c = parse_command(b"x APPEND INBOX () NIL {3+}\r\nabc").unwrap();
        assert_eq!(c.args[1], Token::List(vec![]));
        assert_eq!(c.args[2], Token::Nil);
        assert_eq!(c.args[3], Token::Str(b"abc".to_vec()));
    }

    #[test]
    fn literals_and_sets() {
        assert_eq!(trailing_literal(b"a LOGIN {5}\r\n"), Some((5, false)));
        assert_eq!(trailing_literal(b"a APPEND x {12+}\r\n"), Some((12, true)));
        assert_eq!(trailing_literal(b"a NOOP\r\n"), None);
        assert_eq!(trailing_literal(b"a x {}\r\n"), None);
        let s = SeqSet::parse("1:3,7,9:*").unwrap();
        assert!(s.contains(2, 20) && s.contains(7, 20) && s.contains(20, 20));
        assert!(!s.contains(5, 20));
        assert!(SeqSet::parse("*:4").unwrap().contains(5, 5));
        assert!(SeqSet::parse("0").is_none() && SeqSet::parse("a").is_none());
    }
}

//! FETCH data items: parsing the request and writing the response.

use crate::mime::{self, Entity};
use crate::parse::Token;
use crate::write::{literal, quoted};
use rexmail_store::MessageMeta;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spec {
    Full,
    Header,
    HeaderFields { names: Vec<String>, not: bool },
    Text,
    Mime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Flags,
    Uid,
    InternalDate,
    Size,
    Envelope,
    Body,
    BodyStructure,
    Rfc822,
    Rfc822Header,
    Rfc822Text,
    Section {
        peek: bool,
        path: Vec<usize>,
        spec: Spec,
        partial: Option<(u32, u32)>,
    },
}

impl Item {
    /// Whether the item needs the message itself, not only its metadata.
    pub fn needs_content(&self) -> bool {
        !matches!(
            self,
            Item::Flags | Item::Uid | Item::InternalDate | Item::Size
        )
    }

    /// Whether fetching the item marks the message `\Seen`.
    pub fn sets_seen(&self) -> bool {
        matches!(self, Item::Rfc822 | Item::Rfc822Text)
            || matches!(self, Item::Section { peek: false, .. })
    }
}

/// Parses the items of a FETCH command: one atom, a macro, or a list.
pub fn parse_items(t: &Token) -> Result<Vec<Item>, String> {
    let atoms: Vec<String> = match t {
        Token::Atom(a) => match a.to_ascii_uppercase().as_str() {
            "ALL" => {
                return Ok(vec![
                    Item::Flags,
                    Item::InternalDate,
                    Item::Size,
                    Item::Envelope,
                ]);
            }
            "FAST" => return Ok(vec![Item::Flags, Item::InternalDate, Item::Size]),
            "FULL" => {
                return Ok(vec![
                    Item::Flags,
                    Item::InternalDate,
                    Item::Size,
                    Item::Envelope,
                    Item::Body,
                ]);
            }
            _ => vec![a.clone()],
        },
        Token::List(l) if !l.is_empty() => l
            .iter()
            .map(|x| match x {
                Token::Atom(a) => Ok(a.clone()),
                _ => Err("bad fetch item".to_owned()),
            })
            .collect::<Result<_, _>>()?,
        _ => return Err("bad fetch items".into()),
    };
    atoms.iter().map(|a| parse_item(a)).collect()
}

fn parse_item(a: &str) -> Result<Item, String> {
    let up = a.to_ascii_uppercase();
    let simple = match up.as_str() {
        "FLAGS" => Some(Item::Flags),
        "UID" => Some(Item::Uid),
        "INTERNALDATE" => Some(Item::InternalDate),
        "RFC822.SIZE" => Some(Item::Size),
        "ENVELOPE" => Some(Item::Envelope),
        "BODY" => Some(Item::Body),
        "BODYSTRUCTURE" => Some(Item::BodyStructure),
        "RFC822" => Some(Item::Rfc822),
        "RFC822.HEADER" => Some(Item::Rfc822Header),
        "RFC822.TEXT" => Some(Item::Rfc822Text),
        _ => None,
    };
    if let Some(i) = simple {
        return Ok(i);
    }
    let (peek, rest) = if let Some(r) = up.strip_prefix("BODY.PEEK[") {
        (true, r)
    } else if let Some(r) = up.strip_prefix("BODY[") {
        (false, r)
    } else if let Some(r) = up
        .strip_prefix("BINARY.PEEK[")
        .or(up.strip_prefix("BINARY["))
    {
        let _ = r;
        return Err("BINARY is not supported".into());
    } else {
        return Err(format!("unknown fetch item {a}"));
    };
    let close = rest.rfind(']').ok_or("missing ]")?;
    let (section, after) = (&rest[..close], &rest[close + 1..]);
    let partial = if after.is_empty() {
        None
    } else {
        let inner = after
            .strip_prefix('<')
            .and_then(|x| x.strip_suffix('>'))
            .ok_or("bad partial")?;
        let (s, l) = inner.split_once('.').ok_or("bad partial")?;
        let s: u32 = s.parse().map_err(|_| "bad partial")?;
        let l: u32 = l.parse().map_err(|_| "bad partial")?;
        if l == 0 {
            return Err("bad partial".into());
        }
        Some((s, l))
    };
    let (path, spec) = parse_section(section)?;
    Ok(Item::Section {
        peek,
        path,
        spec,
        partial,
    })
}

fn parse_section(s: &str) -> Result<(Vec<usize>, Spec), String> {
    let mut path = Vec::new();
    let mut rest = s;
    while let Some(head) = rest.split('.').next() {
        if head.is_empty() || !head.bytes().all(|b| b.is_ascii_digit()) {
            break;
        }
        let n: usize = head.parse().map_err(|_| "bad part number")?;
        if n == 0 || path.len() >= 32 {
            return Err("bad part number".into());
        }
        path.push(n);
        rest = &rest[head.len()..];
        rest = rest.strip_prefix('.').unwrap_or(rest);
        if rest.is_empty() {
            break;
        }
    }
    let spec = if rest.is_empty() {
        Spec::Full
    } else if rest == "HEADER" {
        Spec::Header
    } else if rest == "TEXT" {
        Spec::Text
    } else if rest == "MIME" {
        if path.is_empty() {
            return Err("MIME needs a part number".into());
        }
        Spec::Mime
    } else if let Some(list) = rest
        .strip_prefix("HEADER.FIELDS.NOT")
        .map(|l| (l, true))
        .or_else(|| rest.strip_prefix("HEADER.FIELDS").map(|l| (l, false)))
    {
        let (l, not) = list;
        let inner = l
            .trim()
            .strip_prefix('(')
            .and_then(|x| x.strip_suffix(')'))
            .ok_or("bad header list")?;
        let names: Vec<String> = inner
            .split_ascii_whitespace()
            .map(|n| n.trim_matches('"').to_owned())
            .filter(|n| !n.is_empty())
            .collect();
        if names.is_empty() {
            return Err("empty header list".into());
        }
        Spec::HeaderFields { names, not }
    } else {
        return Err(format!("unknown section {rest}"));
    };
    Ok((path, spec))
}

fn section_name(path: &[usize], spec: &Spec, partial: Option<(u32, u32)>) -> String {
    let mut s = String::from("BODY[");
    let p: Vec<String> = path.iter().map(usize::to_string).collect();
    s.push_str(&p.join("."));
    let spec_s = match spec {
        Spec::Full => String::new(),
        Spec::Header => "HEADER".into(),
        Spec::Text => "TEXT".into(),
        Spec::Mime => "MIME".into(),
        Spec::HeaderFields { names, not } => format!(
            "HEADER.FIELDS{} ({})",
            if *not { ".NOT" } else { "" },
            names.join(" ")
        ),
    };
    if !p.is_empty() && !spec_s.is_empty() {
        s.push('.');
    }
    s.push_str(&spec_s);
    s.push(']');
    if let Some((start, _)) = partial {
        s.push_str(&format!("<{start}>"));
    }
    s
}

fn section_bytes<'a>(root: &Entity<'a>, raw: &'a [u8], path: &[usize], spec: &Spec) -> Vec<u8> {
    let Some(e) = root.find(path) else {
        return Vec::new();
    };
    let is_root = path.is_empty();
    match spec {
        Spec::Full if is_root => raw.to_vec(),
        Spec::Full => e.body.to_vec(),
        Spec::Mime => e.header.to_vec(),
        Spec::Header => e.as_message(is_root).header.to_vec(),
        Spec::Text => e.as_message(is_root).body.to_vec(),
        Spec::HeaderFields { names, not } => {
            mime::filter_fields(e.as_message(is_root).header, names, !*not)
        }
    }
}

pub fn flag_list(flags: &[String], out: &mut Vec<u8>) {
    out.push(b'(');
    out.extend_from_slice(flags.join(" ").as_bytes());
    out.push(b')');
}

/// Writes `* seq FETCH (...)` for one message, with its raw content when needed.
pub fn write_fetch(
    seq: usize,
    meta: &MessageMeta,
    raw: Option<&[u8]>,
    items: &[Item],
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(format!("* {seq} FETCH (").as_bytes());
    let parsed = raw.map(Entity::parse);
    let raw = raw.unwrap_or_default();
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        match item {
            Item::Flags => {
                out.extend_from_slice(b"FLAGS ");
                flag_list(&meta.flags, out);
            }
            Item::Uid => out.extend_from_slice(format!("UID {}", meta.uid).as_bytes()),
            Item::InternalDate => {
                out.extend_from_slice(b"INTERNALDATE ");
                quoted(
                    out,
                    rexmail_store::time::imap_datetime(meta.internal_date).as_bytes(),
                );
            }
            Item::Size => {
                out.extend_from_slice(format!("RFC822.SIZE {}", raw_len(meta, raw)).as_bytes())
            }
            Item::Envelope => {
                out.extend_from_slice(b"ENVELOPE ");
                if let Some(e) = &parsed {
                    crate::envelope::envelope(e, out);
                }
            }
            Item::Body | Item::BodyStructure => {
                out.extend_from_slice(if *item == Item::Body {
                    b"BODY ".as_slice()
                } else {
                    b"BODYSTRUCTURE ".as_slice()
                });
                if let Some(e) = &parsed {
                    mime::body_structure(e, *item == Item::BodyStructure, out);
                }
            }
            Item::Rfc822 => {
                out.extend_from_slice(b"RFC822 ");
                literal(out, raw);
            }
            Item::Rfc822Header => {
                out.extend_from_slice(b"RFC822.HEADER ");
                literal(out, parsed.as_ref().map_or(&b""[..], |e| e.header));
            }
            Item::Rfc822Text => {
                out.extend_from_slice(b"RFC822.TEXT ");
                literal(out, parsed.as_ref().map_or(&b""[..], |e| e.body));
            }
            Item::Section {
                path,
                spec,
                partial,
                ..
            } => {
                out.extend_from_slice(section_name(path, spec, *partial).as_bytes());
                out.push(b' ');
                let data = match &parsed {
                    Some(e) => section_bytes(e, raw, path, spec),
                    None => Vec::new(),
                };
                let data = match partial {
                    Some((start, len)) => {
                        let s = (*start as usize).min(data.len());
                        let e = s.saturating_add(*len as usize).min(data.len());
                        &data[s..e]
                    }
                    None => &data[..],
                };
                literal(out, data);
            }
        }
    }
    out.extend_from_slice(b")\r\n");
}

fn raw_len(meta: &MessageMeta, raw: &[u8]) -> usize {
    if raw.is_empty() {
        meta.size as usize
    } else {
        raw.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(s: &str) -> Vec<Item> {
        let c = crate::parse::parse_command(format!("a FETCH 1 {s}").as_bytes()).unwrap();
        parse_items(&c.args[1]).unwrap()
    }

    #[test]
    fn parses_items() {
        assert_eq!(items("FAST").len(), 3);
        let i = items("(UID BODY.PEEK[1.2.HEADER.FIELDS (From To)]<10.20> BODY[])");
        assert_eq!(i[0], Item::Uid);
        assert_eq!(
            i[1],
            Item::Section {
                peek: true,
                path: vec![1, 2],
                spec: Spec::HeaderFields {
                    names: vec!["FROM".into(), "TO".into()],
                    not: false
                },
                partial: Some((10, 20)),
            }
        );
        assert!(i[2].sets_seen() && !i[1].sets_seen());
        let i = items("BODY[2.MIME]");
        assert!(matches!(&i[0], Item::Section { path, spec: Spec::Mime, .. } if path == &[2]));
        let i = items("BODY[3]");
        assert!(matches!(&i[0], Item::Section { path, spec: Spec::Full, .. } if path == &[3]));
        let c = crate::parse::parse_command(b"a FETCH 1 (BODY[MIME])").unwrap();
        assert!(parse_items(&c.args[1]).is_err());
    }

    #[test]
    fn writes_sections() {
        let raw = b"Subject: s\r\nFrom: a@b\r\n\r\nhello";
        let meta = MessageMeta {
            id: 1,
            mailbox_id: 1,
            uid: 7,
            blob: "x".into(),
            size: raw.len() as u32,
            internal_date: 0,
            flags: vec!["\\Seen".into()],
        };
        let mut out = Vec::new();
        write_fetch(
            3,
            &meta,
            Some(raw),
            &items("(UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM)] BODY[TEXT]<1.3>)"),
            &mut out,
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "* 3 FETCH (UID 7 FLAGS (\\Seen) BODY[HEADER.FIELDS (FROM)] {13}\r\nFrom: a@b\r\n\r\n BODY[TEXT]<1> {3}\r\nell)\r\n"
        );
    }
}

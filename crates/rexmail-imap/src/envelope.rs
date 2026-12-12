//! The IMAP `ENVELOPE` of a message.

use crate::mime::{Entity, header_field};
use crate::write::{nstring, quoted};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mail_parser::{Address, AddressList, MessageParser};

/// Writes `(date subject from sender reply-to to cc bcc in-reply-to message-id)`.
pub fn envelope(e: &Entity<'_>, out: &mut Vec<u8>) {
    let parsed = MessageParser::default().parse_headers(e.header);
    let h = e.header;
    out.push(b'(');
    nstring(out, header_field(h, "Date").as_deref().map(str::as_bytes));
    out.push(b' ');
    nstring(
        out,
        header_field(h, "Subject").as_deref().map(str::as_bytes),
    );
    let m = parsed.as_ref();
    let from = list(m.and_then(|m| m.from()));
    let sender = list(m.and_then(|m| m.sender())).or_else(|| from.clone());
    let reply_to = list(m.and_then(|m| m.reply_to())).or_else(|| from.clone());
    for l in [
        from,
        sender,
        reply_to,
        list(m.and_then(|m| m.to())),
        list(m.and_then(|m| m.cc())),
        list(m.and_then(|m| m.bcc())),
    ] {
        out.push(b' ');
        match l {
            Some(b) => out.extend_from_slice(&b),
            None => out.extend_from_slice(b"NIL"),
        }
    }
    out.push(b' ');
    nstring(
        out,
        header_field(h, "In-Reply-To").as_deref().map(str::as_bytes),
    );
    out.push(b' ');
    nstring(
        out,
        header_field(h, "Message-ID").as_deref().map(str::as_bytes),
    );
    out.push(b')');
}

fn list(l: Option<AddressList<'_>>) -> Option<Vec<u8>> {
    let l = l.filter(|l| !l.is_empty())?;
    let mut buf = Vec::new();
    addresses(&l, &mut buf);
    Some(buf)
}

fn addresses(list: &AddressList<'_>, out: &mut Vec<u8>) {
    out.push(b'(');
    for a in list.iter() {
        match a {
            Address::Mailbox(m) => mailbox(m.name(), m.address(), out),
            Address::Group(g) => {
                out.extend_from_slice(b"(NIL NIL ");
                nstring(out, Some(encode_word(g.name().unwrap_or("")).as_bytes()));
                out.extend_from_slice(b" NIL)");
                for m in g.mailboxes() {
                    mailbox(m.name(), m.address(), out);
                }
                out.extend_from_slice(b"(NIL NIL NIL NIL)");
            }
        }
    }
    out.push(b')');
}

fn mailbox(name: Option<&str>, addr: Option<&str>, out: &mut Vec<u8>) {
    out.push(b'(');
    let name = name.filter(|n| !n.is_empty()).map(encode_word);
    nstring(out, name.as_deref().map(str::as_bytes));
    out.extend_from_slice(b" NIL ");
    let addr = addr.unwrap_or("");
    let (local, host) = match addr.rsplit_once('@') {
        Some((l, h)) => (l, Some(h)),
        None => (addr, None),
    };
    quoted(out, local.as_bytes());
    out.push(b' ');
    nstring(out, host.map(str::as_bytes));
    out.push(b')');
}

/// Encodes a display name as an RFC 2047 word when it is not plain ASCII.
fn encode_word(s: &str) -> String {
    if s.is_ascii() {
        s.to_owned()
    } else {
        format!("=?utf-8?b?{}?=", STANDARD.encode(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_envelope() {
        let raw = "Date: Sat, 12 Dec 2026 10:00:00 +0000\r\nSubject: Salut\r\nFrom: Ana Pop <ana@ex.ro>\r\nTo: Știri: bob@ex.ro, c@ex.ro;\r\nMessage-ID: <1@ex.ro>\r\n\r\nx";
        let e = Entity::parse(raw.as_bytes());
        let mut out = Vec::new();
        envelope(&e, &mut out);
        let s = String::from_utf8(out).unwrap();
        assert_eq!(
            s,
            "(\"Sat, 12 Dec 2026 10:00:00 +0000\" \"Salut\" ((\"Ana Pop\" NIL \"ana\" \"ex.ro\")) ((\"Ana Pop\" NIL \"ana\" \"ex.ro\")) ((\"Ana Pop\" NIL \"ana\" \"ex.ro\")) ((NIL NIL \"=?utf-8?b?yJh0aXJp?=\" NIL)(NIL NIL \"bob\" \"ex.ro\")(NIL NIL \"c\" \"ex.ro\")(NIL NIL NIL NIL)) NIL NIL NIL \"<1@ex.ro>\")"
        );
    }
}

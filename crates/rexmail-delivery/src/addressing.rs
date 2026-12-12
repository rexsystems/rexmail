//! Message changes that a domain's address options ask for: `[tag]` in
//! the subject for tagged addresses, and the domain's footer on mail
//! that leaves the server.

/// One header field with its continuation lines, as it was written.
struct Field<'a> {
    name: &'a str,
    raw: &'a [u8],
}

/// Splits a message into its header fields and body. The body starts
/// after the empty line; a message with no empty line is all headers.
fn split(msg: &[u8]) -> (Vec<Field<'_>>, &[u8]) {
    let mut fields = Vec::new();
    let mut i = 0;
    while i < msg.len() {
        let line_end = |from: usize| {
            msg[from..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(msg.len(), |p| from + p + 1)
        };
        let end = line_end(i);
        let line = &msg[i..end];
        if line == b"\r\n" || line == b"\n" {
            return (fields, &msg[end..]);
        }
        let mut j = end;
        while j < msg.len() && (msg[j] == b' ' || msg[j] == b'\t') {
            j = line_end(j);
        }
        let name = line
            .iter()
            .position(|&b| b == b':')
            .and_then(|p| std::str::from_utf8(&line[..p]).ok())
            .unwrap_or("");
        fields.push(Field {
            name,
            raw: &msg[i..j],
        });
        i = j;
    }
    (fields, &msg[msg.len()..])
}

/// A field's value, unfolded and trimmed.
fn value(f: &Field<'_>) -> String {
    let v = &f.raw[f.name.len() + 1..];
    String::from_utf8_lossy(v)
        .replace("\r\n", "")
        .replace('\n', "")
        .trim()
        .to_owned()
}

fn find<'a>(fields: &'a [Field<'a>], name: &str) -> Option<&'a Field<'a>> {
    fields.iter().find(|f| f.name.eq_ignore_ascii_case(name))
}

/// The message with `[tag]` in front of its subject. The tag keeps only
/// letters, digits and `.-_`, so it can never break the header.
pub fn tag_subject(msg: &[u8], tag: &str) -> Vec<u8> {
    let Some(tag) = rexmail_store::tag_folder(tag) else {
        return msg.to_vec();
    };
    let (fields, _) = split(msg);
    let mut out = Vec::with_capacity(msg.len() + tag.len() + 12);
    match find(&fields, "Subject") {
        Some(f) => {
            let start = f.raw.as_ptr() as usize - msg.as_ptr() as usize;
            let mut cut = start + f.name.len() + 1;
            while msg.get(cut) == Some(&b' ') {
                cut += 1;
            }
            out.extend_from_slice(&msg[..start]);
            out.extend_from_slice(format!("Subject: [{tag}] ").as_bytes());
            out.extend_from_slice(&msg[cut..]);
        }
        None => {
            out.extend_from_slice(format!("Subject: [{tag}]\r\n").as_bytes());
            out.extend_from_slice(msg);
        }
    }
    out
}

fn crlf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\n', "\r\n")
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for (n, c) in data.chunks(3).enumerate() {
        if n > 0 && n % 19 == 0 {
            out.push_str("\r\n");
        }
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let v = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for k in 0..4 {
            if k <= c.len() {
                out.push(T[(v >> (18 - 6 * k) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// What the Content-Type says, lowercased, and its charset.
fn content_type(fields: &[Field<'_>]) -> (String, String) {
    let ct = find(fields, "Content-Type")
        .map(value)
        .unwrap_or_else(|| "text/plain".into())
        .to_lowercase();
    let kind = ct.split(';').next().unwrap_or("").trim().to_owned();
    let charset = ct
        .split(';')
        .skip(1)
        .filter_map(|p| p.trim().strip_prefix("charset="))
        .map(|c| c.trim_matches('"').to_owned())
        .next()
        .unwrap_or_else(|| "us-ascii".into());
    (kind, charset)
}

/// Adds the footer to a message. A plain text or HTML message that
/// isn't encoded gets the footer written at its end; anything else is
/// wrapped, untouched, in a `multipart/mixed` with the footer as a
/// second part, so no message is ever broken by it.
pub fn add_footer(msg: &[u8], text: &str, html: &str) -> Vec<u8> {
    let text = crlf(text.trim());
    if text.is_empty() {
        return msg.to_vec();
    }
    let (fields, body) = split(msg);
    let head = &msg[..msg.len() - body.len()];
    let (kind, charset) = content_type(&fields);
    let cte = find(&fields, "Content-Transfer-Encoding")
        .map(value)
        .unwrap_or_default()
        .to_lowercase();
    let plain_cte = matches!(cte.as_str(), "" | "7bit" | "8bit");
    // Non-ASCII text may only be written into a UTF-8 part that is
    // already sent as 8bit.
    let fits = |s: &str| s.is_ascii() || (charset == "utf-8" && cte == "8bit");
    if plain_cte && kind == "text/plain" && fits(&text) {
        let mut out = head.to_vec();
        let b = body.strip_suffix(b"\r\n").unwrap_or(body);
        out.extend_from_slice(b);
        out.extend_from_slice(b"\r\n\r\n");
        out.extend_from_slice(text.as_bytes());
        out.extend_from_slice(b"\r\n");
        return out;
    }
    let html = crlf(html.trim());
    if plain_cte && kind == "text/html" && !html.is_empty() && fits(&html) {
        let lower = String::from_utf8_lossy(body).to_lowercase();
        let at = lower.rfind("</body>").unwrap_or(body.len());
        let at = if lower.is_char_boundary(at) && at <= body.len() {
            at
        } else {
            body.len()
        };
        let mut out = head.to_vec();
        out.extend_from_slice(&body[..at]);
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(html.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&body[at..]);
        return out;
    }
    // Wrap it.
    let mut n = 0u32;
    let boundary = loop {
        let b = format!("rexmail-footer-{:x}-{n}", body.len());
        if !body.windows(b.len()).any(|w| w == b.as_bytes()) {
            break b;
        }
        n += 1;
    };
    let mut out = Vec::with_capacity(msg.len() + text.len() * 2 + 300);
    let mut part_head = Vec::new();
    for f in &fields {
        if f.name.eq_ignore_ascii_case("Content-Type")
            || f.name.eq_ignore_ascii_case("Content-Transfer-Encoding")
            || f.name.eq_ignore_ascii_case("Content-Disposition")
        {
            part_head.extend_from_slice(f.raw);
        } else if !f.name.eq_ignore_ascii_case("MIME-Version") {
            out.extend_from_slice(f.raw);
        }
    }
    if find(&fields, "Content-Type").is_none() {
        part_head.extend_from_slice(b"Content-Type: text/plain; charset=us-ascii\r\n");
    }
    out.extend_from_slice(
        format!(
            "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    out.extend_from_slice(&part_head);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    if !body.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\nContent-Disposition: inline\r\n\r\n{}\r\n--{boundary}--\r\n",
            base64(text.as_bytes())
        )
        .as_bytes(),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_tags_stay_inside_the_header() {
        let m = b"From: a@example.org\r\nSubject: Hello\r\n\r\nbody\r\n";
        let t = tag_subject(m, "news");
        assert!(t.starts_with(b"From: a@example.org\r\nSubject: [news] Hello\r\n\r\nbody"));
        let t = tag_subject(m, "x\r\nBcc: evil@example.net");
        assert!(!String::from_utf8_lossy(&t).contains("\r\nBcc:"));
        let t = tag_subject(b"From: a@example.org\r\n\r\nhi", "shop");
        assert!(t.starts_with(b"Subject: [shop]\r\n"));
    }

    #[test]
    fn footers_go_at_the_end_or_in_a_part_of_their_own() {
        let m = b"Subject: x\r\nContent-Type: text/plain\r\n\r\nHello\r\n";
        let f = add_footer(m, "Example Ltd, Main St", "");
        assert_eq!(
            f,
            b"Subject: x\r\nContent-Type: text/plain\r\n\r\nHello\r\n\r\nExample Ltd, Main St\r\n"
        );

        let m = b"Subject: x\r\nContent-Type: text/html\r\n\r\n<html><body><p>Hi</p></body></html>";
        let f = String::from_utf8(add_footer(m, "Example", "<p>Example</p>")).unwrap();
        assert!(f.contains("<p>Hi</p>\r\n<p>Example</p>\r\n</body>"));

        let m = b"Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative;\r\n boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b1--\r\n";
        let f = add_footer(m, "Société Exemple", "");
        let parsed = mail_parser::MessageParser::default().parse(&f[..]).unwrap();
        assert_eq!(parsed.subject(), Some("x"));
        let texts: Vec<String> = (0..)
            .map_while(|i| parsed.body_text(i))
            .map(|t| t.into_owned())
            .collect();
        assert!(texts.iter().any(|t| t.contains("hi")), "{texts:?}");
        assert!(
            texts.iter().any(|t| t.contains("Société Exemple")),
            "{texts:?}"
        );
    }
}

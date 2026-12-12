//! Parsing of SMTP paths: `<user@example.com> SIZE=1000 BODY=8BITMIME`.

/// A reverse-path or forward-path with its ESMTP parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    /// The address with a lowercased domain, or empty for the null sender `<>`.
    pub address: String,
    /// Parameters with uppercased keywords.
    pub params: Vec<(String, Option<String>)>,
}

/// Parses the argument after `MAIL FROM:` or `RCPT TO:`.
pub fn parse_path(arg: &str) -> Result<Path, &'static str> {
    let arg = arg.trim();
    let rest = arg
        .strip_prefix('<')
        .ok_or("address must be in angle brackets")?;
    let end = rest.find('>').ok_or("missing closing angle bracket")?;
    let mut inner = &rest[..end];
    let params_text = &rest[end + 1..];
    if !params_text.is_empty() && !params_text.starts_with(' ') {
        return Err("expected a space after the address");
    }
    // Drop an obsolete source route: <@a.example,@b.example:user@c.example>
    if inner.starts_with('@') {
        inner = inner.split_once(':').ok_or("bad source route")?.1;
    }
    let address = if inner.is_empty() {
        String::new()
    } else {
        normalize(inner)?
    };
    let mut params = Vec::new();
    for p in params_text.split_whitespace() {
        let (k, v) = match p.split_once('=') {
            Some((k, v)) => (k, Some(v.to_owned())),
            None => (p, None),
        };
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("bad parameter");
        }
        params.push((k.to_ascii_uppercase(), v));
    }
    Ok(Path { address, params })
}

fn normalize(addr: &str) -> Result<String, &'static str> {
    if addr.len() > 254 {
        return Err("address too long");
    }
    if addr
        .chars()
        .any(|c| c.is_control() || c == ' ' || c == '<' || c == '>')
    {
        return Err("address has invalid characters");
    }
    let (local, domain) = addr.rsplit_once('@').ok_or("address needs a domain")?;
    if local.is_empty() || local.len() > 64 {
        return Err("bad local part");
    }
    let domain = domain.trim_end_matches('.');
    if domain.is_empty()
        || !(domain.starts_with('[')
            || domain
                .chars()
                .all(|c| c.is_alphanumeric() || c == '.' || c == '-'))
    {
        return Err("bad domain");
    }
    Ok(format!("{local}@{}", domain.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_paths() {
        let p = parse_path("<Bob@Example.COM> size=100 BODY=8BITMIME SMTPUTF8").unwrap();
        assert_eq!(p.address, "Bob@example.com");
        assert_eq!(p.params[0], ("SIZE".into(), Some("100".into())));
        assert_eq!(p.params[2], ("SMTPUTF8".into(), None));
        assert_eq!(parse_path("<>").unwrap().address, "");
        assert_eq!(
            parse_path("<@relay.example:joe@example.org>")
                .unwrap()
                .address,
            "joe@example.org"
        );
    }

    #[test]
    fn rejects_bad_paths() {
        assert!(parse_path("bob@example.com").is_err());
        assert!(parse_path("<bob>").is_err());
        assert!(parse_path("<bob@example.com>SIZE=1").is_err());
        assert!(parse_path("<bo b@example.com>").is_err());
        assert!(parse_path("<bob@exa_mple.com>").is_err());
    }
}

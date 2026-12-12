//! Thunderbird's autoconfig file (`config-v1.1.xml`), also read by
//! Evolution, KMail, K-9 Mail and others.

use crate::{Endpoint, Security, Services, escape};
use std::fmt::Write as _;

/// The file for one mail domain, or `None` when the server has no way to
/// both read and send mail. `real_domain` is the domain people sign in
/// with: another one when `domain` is only an alias of it.
pub fn config(s: &Services, domain: &str, real_domain: &str) -> Option<String> {
    let (incoming, outgoing) = (s.incoming(), s.outgoing());
    if incoming.is_empty() || outgoing.is_empty() {
        return None;
    }
    let login = if domain == real_domain {
        "%EMAILADDRESS%".to_owned()
    } else {
        escape(&format!("%EMAILLOCALPART%@{real_domain}"))
    };
    let domain = escape(domain);
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <clientConfig version=\"1.1\">\n\
         \x20 <emailProvider id=\"{domain}\">\n\
         \x20   <domain>{domain}</domain>\n\
         \x20   <displayName>{domain}</displayName>\n\
         \x20   <displayShortName>{domain}</displayShortName>\n"
    );
    for e in &incoming {
        server(&mut out, "incomingServer", "imap", &s.hostname, &login, e);
    }
    for e in &outgoing {
        server(&mut out, "outgoingServer", "smtp", &s.hostname, &login, e);
    }
    if let Some(web) = &s.web {
        // The well-known addresses on this host lead apps the rest of the
        // way to each person's own collections.
        let url = escape(&web.url());
        for (tag, kind) in [("addressBook", "carddav"), ("calendar", "caldav")] {
            let _ = write!(
                out,
                "    <{tag} type=\"{kind}\">\n\
                 \x20     <username>{login}</username>\n\
                 \x20     <authentication>http-basic</authentication>\n\
                 \x20     <serverURL>{url}/.well-known/{kind}</serverURL>\n\
                 \x20   </{tag}>\n"
            );
        }
    }
    out.push_str("  </emailProvider>\n");
    if let Some(web) = &s.web {
        let _ = write!(
            out,
            "  <webMail>\n    <loginPage url=\"{}/\"/>\n  </webMail>\n",
            escape(&web.url())
        );
    }
    out.push_str("</clientConfig>\n");
    Some(out)
}

fn server(out: &mut String, tag: &str, kind: &str, hostname: &str, login: &str, e: &Endpoint) {
    let socket = match e.security {
        Security::Tls => "SSL",
        Security::StartTls => "STARTTLS",
    };
    let _ = write!(
        out,
        "    <{tag} type=\"{kind}\">\n\
         \x20     <hostname>{}</hostname>\n\
         \x20     <port>{}</port>\n\
         \x20     <socketType>{socket}</socketType>\n\
         \x20     <username>{login}</username>\n\
         \x20     <authentication>password-cleartext</authentication>\n\
         \x20   </{tag}>\n",
        escape(hostname),
        e.port
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use rexmail_dav::xml;

    #[test]
    fn lists_servers_best_first() {
        let s = Services::standard("mail.example.com", "https://mail.example.com");
        let root = xml::parse(&config(&s, "example.com", "example.com").unwrap()).unwrap();
        assert_eq!(root.attr("version"), Some("1.1"));
        let provider = root.child("", "emailProvider").unwrap();
        assert_eq!(provider.attr("id"), Some("example.com"));
        assert_eq!(provider.child("", "domain").unwrap().text, "example.com");
        let servers = |tag: &str| -> Vec<(String, String, String)> {
            provider
                .children_named("", tag)
                .map(|e| {
                    let t = |n| e.child("", n).unwrap().text.clone();
                    assert_eq!(t("hostname"), "mail.example.com");
                    assert_eq!(t("username"), "%EMAILADDRESS%");
                    assert_eq!(t("authentication"), "password-cleartext");
                    (
                        e.attr("type").unwrap().to_owned(),
                        t("port"),
                        t("socketType"),
                    )
                })
                .collect()
        };
        let row = |a: &str, b: &str, c: &str| (a.to_owned(), b.to_owned(), c.to_owned());
        assert_eq!(
            servers("incomingServer"),
            [row("imap", "993", "SSL"), row("imap", "143", "STARTTLS")]
        );
        assert_eq!(
            servers("outgoingServer"),
            [row("smtp", "465", "SSL"), row("smtp", "587", "STARTTLS")]
        );
        let calendar = provider.child("", "calendar").unwrap();
        assert_eq!(
            calendar.child("", "serverURL").unwrap().text,
            "https://mail.example.com/.well-known/caldav"
        );
    }

    #[test]
    fn alias_domains_sign_in_with_the_real_one() {
        let s = Services::standard("mail.example.com", "https://mail.example.com");
        let text = config(&s, "example.net", "example.com").unwrap();
        assert!(text.contains("<domain>example.net</domain>"));
        assert!(text.contains("<username>%EMAILLOCALPART%@example.com</username>"));
        assert!(!text.contains("%EMAILADDRESS%"));
    }

    #[test]
    fn needs_a_way_to_read_and_to_send() {
        let mut s = Services::standard("mail.example.com", "https://mail.example.com");
        s.web = None;
        assert!(
            !config(&s, "example.com", "example.com")
                .unwrap()
                .contains("calendar")
        );
        (s.submission, s.submissions) = (None, None);
        assert_eq!(config(&s, "example.com", "example.com"), None);
    }
}

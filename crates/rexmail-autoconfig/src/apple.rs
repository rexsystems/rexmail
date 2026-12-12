//! An Apple configuration profile (`.mobileconfig`) that sets up mail,
//! calendars and contacts on an iPhone, iPad or Mac.
//!
//! The profile never holds the password: the device asks for it when the
//! profile is installed. It isn't signed, so the device says so before
//! installing it.

use crate::{Services, escape};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub const CONTENT_TYPE: &str = "application/x-apple-aspen-config";

/// A property list value.
enum Value<'a> {
    Text(&'a str),
    Number(u16),
    Bool(bool),
}

/// The profile for one account, or `None` when the server runs nothing a
/// profile could set up.
pub fn profile(s: &Services, address: &str, display_name: &str) -> Option<String> {
    use Value::{Bool, Number, Text};
    let name = match display_name.trim() {
        "" => address,
        n => n,
    };
    let base = format!("rexmail.{}.{address}", s.hostname);
    let mut payloads = Vec::new();
    if let (Some(incoming), Some(outgoing)) = (s.incoming().first(), s.outgoing().first()) {
        // "UseSSL" covers both kinds: the device starts TLS on its own on
        // the STARTTLS ports.
        payloads.push(payload(
            s,
            address,
            &base,
            "com.apple.mail.managed",
            "mail",
            "Mail",
            &[
                ("EmailAccountDescription", Text(address)),
                ("EmailAccountName", Text(name)),
                ("EmailAccountType", Text("EmailTypeIMAP")),
                ("EmailAddress", Text(address)),
                (
                    "IncomingMailServerAuthentication",
                    Text("EmailAuthPassword"),
                ),
                ("IncomingMailServerHostName", Text(&s.hostname)),
                ("IncomingMailServerPortNumber", Number(incoming.port)),
                ("IncomingMailServerUseSSL", Bool(true)),
                ("IncomingMailServerUsername", Text(address)),
                (
                    "OutgoingMailServerAuthentication",
                    Text("EmailAuthPassword"),
                ),
                ("OutgoingMailServerHostName", Text(&s.hostname)),
                ("OutgoingMailServerPortNumber", Number(outgoing.port)),
                ("OutgoingMailServerUseSSL", Bool(true)),
                ("OutgoingMailServerUsername", Text(address)),
                ("OutgoingPasswordSameAsIncomingPassword", Bool(true)),
            ],
        ));
    }
    if let Some(web) = &s.web {
        for (kind, prefix, title) in [
            ("caldav", "CalDAV", "Calendars"),
            ("carddav", "CardDAV", "Contacts"),
        ] {
            let key = |k: &str| format!("{prefix}{k}");
            payloads.push(payload(
                s,
                address,
                &base,
                &format!("com.apple.{kind}.account"),
                kind,
                title,
                &[
                    (&key("AccountDescription"), Text(address)),
                    (&key("HostName"), Text(&web.host)),
                    (&key("Port"), Number(web.port)),
                    (&key("UseSSL"), Bool(true)),
                    (&key("Username"), Text(address)),
                ],
            ));
        }
    }
    if payloads.is_empty() {
        return None;
    }
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n<key>PayloadContent</key>\n<array>\n",
    );
    out.extend(payloads);
    out.push_str("</array>\n");
    entries(
        &mut out,
        &[
            (
                "PayloadDescription",
                Text(
                    "Sets up mail, calendars and contacts. Your password is asked for during installation and isn't part of this file.",
                ),
            ),
            ("PayloadDisplayName", Text(address)),
            ("PayloadIdentifier", Text(&base)),
            ("PayloadOrganization", Text(&s.hostname)),
            ("PayloadRemovalDisallowed", Bool(false)),
            ("PayloadType", Text("Configuration")),
            ("PayloadUUID", Text(&uuid(&s.hostname, address, "profile"))),
            ("PayloadVersion", Number(1)),
        ],
    );
    out.push_str("</dict>\n</plist>\n");
    Some(out)
}

fn payload(
    s: &Services,
    address: &str,
    base: &str,
    payload_type: &str,
    kind: &str,
    title: &str,
    settings: &[(&str, Value<'_>)],
) -> String {
    use Value::{Number, Text};
    let mut out = String::from("<dict>\n");
    entries(&mut out, settings);
    entries(
        &mut out,
        &[
            ("PayloadDisplayName", Text(title)),
            ("PayloadIdentifier", Text(&format!("{base}.{kind}"))),
            ("PayloadType", Text(payload_type)),
            ("PayloadUUID", Text(&uuid(&s.hostname, address, kind))),
            ("PayloadVersion", Number(1)),
        ],
    );
    out.push_str("</dict>\n");
    out
}

fn entries(out: &mut String, list: &[(&str, Value<'_>)]) {
    for (key, value) in list {
        let _ = write!(out, "<key>{}</key>", escape(key));
        let _ = match value {
            Value::Text(t) => writeln!(out, "<string>{}</string>", escape(t)),
            Value::Number(n) => writeln!(out, "<integer>{n}</integer>"),
            Value::Bool(b) => writeln!(out, "<{b}/>"),
        };
    }
}

/// An id that is the same each time for one account, so installing the
/// profile again replaces the old one instead of adding a second account.
fn uuid(hostname: &str, address: &str, kind: &str) -> String {
    let hash = Sha256::digest(format!("rexmail\0{hostname}\0{address}\0{kind}"));
    let mut b = [0u8; 16];
    b.copy_from_slice(&hash[..16]);
    // Version 8 (custom) and the standard variant, as RFC 9562 asks.
    b[6] = b[6] & 0x0f | 0x80;
    b[8] = b[8] & 0x3f | 0x80;
    let mut out = String::with_capacity(36);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rexmail_dav::xml::{self, Element};

    /// The value after `key` in a property list dictionary.
    fn get<'a>(dict: &'a Element, key: &str) -> &'a Element {
        let i = dict
            .children
            .iter()
            .position(|e| e.name == "key" && e.text == key)
            .unwrap_or_else(|| panic!("no {key}"));
        &dict.children[i + 1]
    }

    fn parse(profile: &str) -> Element {
        // The parser refuses any DOCTYPE, which every property list has.
        let body = &profile[profile.find("<plist").unwrap()..];
        xml::parse(body).unwrap().children.remove(0)
    }

    #[test]
    fn sets_up_mail_calendars_and_contacts() {
        let s = Services::standard("mail.example.com", "https://mail.example.com:8443");
        let root = parse(&profile(&s, "ana@example.com", "Ana <3 & co").unwrap());
        assert_eq!(get(&root, "PayloadType").text, "Configuration");
        let parts = &get(&root, "PayloadContent").children;
        let types: Vec<_> = parts
            .iter()
            .map(|p| get(p, "PayloadType").text.as_str())
            .collect();
        assert_eq!(
            types,
            [
                "com.apple.mail.managed",
                "com.apple.caldav.account",
                "com.apple.carddav.account"
            ]
        );
        let mail = &parts[0];
        assert_eq!(get(mail, "EmailAccountName").text, "Ana <3 & co");
        assert_eq!(get(mail, "IncomingMailServerPortNumber").text, "993");
        assert_eq!(get(mail, "OutgoingMailServerPortNumber").text, "465");
        assert_eq!(get(mail, "IncomingMailServerUseSSL").name, "true");
        assert_eq!(get(&parts[1], "CalDAVHostName").text, "mail.example.com");
        assert_eq!(get(&parts[2], "CardDAVPort").text, "8443");
    }

    #[test]
    fn holds_no_password() {
        let s = Services::standard("mail.example.com", "https://mail.example.com");
        let text = profile(&s, "ana@example.com", "").unwrap();
        for key in [
            "<key>IncomingPassword<",
            "<key>OutgoingPassword<",
            "<key>CalDAVPassword<",
            "<key>CardDAVPassword<",
        ] {
            assert!(!text.contains(key), "{key}");
        }
        assert!(text.contains("<key>EmailAccountName</key><string>ana@example.com</string>"));
    }

    #[test]
    fn ids_are_stable_and_distinct() {
        let a = uuid("mail.example.com", "ana@example.com", "mail");
        assert_eq!(a, uuid("mail.example.com", "ana@example.com", "mail"));
        assert_ne!(a, uuid("mail.example.com", "ana@example.com", "caldav"));
        assert_ne!(a, uuid("mail.example.com", "dan@example.com", "mail"));
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "8");
    }

    #[test]
    fn nothing_to_set_up() {
        let mut s = Services::standard("mail.example.com", "https://mail.example.com");
        s.web = None;
        assert!(profile(&s, "a@example.com", "").is_some());
        (s.imap, s.imaps) = (None, None);
        assert_eq!(profile(&s, "a@example.com", ""), None);
    }
}

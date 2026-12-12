//! Outlook's autodiscover answers, in the "plain old XML" form of
//! [MS-OXDSCLI] that Outlook uses for IMAP and SMTP accounts.

use crate::{Endpoint, Security, Services, escape};
use std::fmt::Write as _;

/// The path Outlook asks for. It writes it in several mixes of upper and
/// lower case.
pub const PATH: &str = "/autodiscover/autodiscover.xml";

/// The schema of the answers this module writes. Phones asking for
/// ActiveSync name another one.
pub const OUTLOOK_SCHEMA: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a";

const ENVELOPE: &str = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006";

pub fn is_path(path: &str) -> bool {
    path.eq_ignore_ascii_case(PATH)
}

/// Why there are no settings to give, with Exchange's code for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The address isn't at a domain of this server.
    UnknownAddress,
    /// The request can't be read.
    InvalidRequest,
    /// The request wants an answer in a form this server doesn't have.
    UnknownSchema,
}

impl Refusal {
    fn parts(self) -> (u16, &'static str) {
        match self {
            Refusal::UnknownAddress => (500, "The email address can't be found."),
            Refusal::InvalidRequest => (600, "Invalid Request"),
            Refusal::UnknownSchema => (601, "Requested schema version not supported"),
        }
    }
}

/// The settings for `address`, which signs in as `login`, or `None` when
/// the server has no way to both read and send mail. Outlook takes one
/// server of each kind, so it gets the best.
pub fn settings(s: &Services, address: &str, login: &str) -> Option<String> {
    let (incoming, outgoing) = (*s.incoming().first()?, *s.outgoing().first()?);
    let (address, login) = (escape(address), escape(login));
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <Autodiscover xmlns=\"{ENVELOPE}\">\n\
         \x20 <Response xmlns=\"{OUTLOOK_SCHEMA}\">\n\
         \x20   <User>\n\
         \x20     <DisplayName>{address}</DisplayName>\n\
         \x20   </User>\n\
         \x20   <Account>\n\
         \x20     <AccountType>email</AccountType>\n\
         \x20     <Action>settings</Action>\n"
    );
    protocol(&mut out, "IMAP", &s.hostname, &login, incoming);
    protocol(&mut out, "SMTP", &s.hostname, &login, outgoing);
    out.push_str("    </Account>\n  </Response>\n</Autodiscover>\n");
    Some(out)
}

fn protocol(out: &mut String, kind: &str, hostname: &str, login: &str, e: Endpoint) {
    let encryption = match e.security {
        Security::Tls => "SSL",
        Security::StartTls => "TLS",
    };
    let _ = write!(
        out,
        "      <Protocol>\n\
         \x20       <Type>{kind}</Type>\n\
         \x20       <Server>{}</Server>\n\
         \x20       <Port>{}</Port>\n\
         \x20       <DomainRequired>off</DomainRequired>\n\
         \x20       <LoginName>{login}</LoginName>\n\
         \x20       <SPA>off</SPA>\n\
         \x20       <SSL>on</SSL>\n\
         \x20       <Encryption>{encryption}</Encryption>\n\
         \x20       <AuthRequired>on</AuthRequired>\n\
         \x20     </Protocol>\n",
        escape(hostname),
        e.port
    );
}

/// An error answer. Autodiscover sends these with status 200 and the time
/// of day.
pub fn refusal(why: Refusal, now_unix: i64) -> String {
    let (code, message) = why.parts();
    let t = now_unix.rem_euclid(86_400);
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <Autodiscover xmlns=\"{ENVELOPE}\">\n\
         \x20 <Response>\n\
         \x20   <Error Time=\"{:02}:{:02}:{:02}.0000000\" Id=\"0\">\n\
         \x20     <ErrorCode>{code}</ErrorCode>\n\
         \x20     <Message>{}</Message>\n\
         \x20     <DebugData/>\n\
         \x20   </Error>\n\
         \x20 </Response>\n\
         </Autodiscover>\n",
        t / 3600,
        t / 60 % 60,
        t % 60,
        escape(message)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rexmail_dav::xml;

    #[test]
    fn outlook_gets_the_best_server_of_each_kind() {
        let mut s = Services::standard("mail.example.com", "https://mail.example.com");
        s.submissions = None;
        let text = settings(&s, "o'neil&co@example.net", "o'neil&co@example.com").unwrap();
        let root = xml::parse(&text).unwrap();
        assert_eq!(root.ns, ENVELOPE);
        let account = root
            .child(OUTLOOK_SCHEMA, "Response")
            .and_then(|r| r.child(OUTLOOK_SCHEMA, "Account"))
            .unwrap();
        let rows: Vec<Vec<String>> = account
            .children_named(OUTLOOK_SCHEMA, "Protocol")
            .map(|p| {
                ["Type", "Server", "Port", "Encryption", "LoginName"]
                    .iter()
                    .map(|n| p.child(OUTLOOK_SCHEMA, n).unwrap().text.clone())
                    .collect()
            })
            .collect();
        let login = "o'neil&co@example.com";
        assert_eq!(
            rows,
            [
                ["IMAP", "mail.example.com", "993", "SSL", login],
                ["SMTP", "mail.example.com", "587", "TLS", login],
            ]
        );
        s.submission = None;
        assert_eq!(settings(&s, "a@example.com", "a@example.com"), None);
    }

    #[test]
    fn errors_carry_exchange_codes() {
        let text = refusal(Refusal::InvalidRequest, 86_400 + 3_723);
        let root = xml::parse(&text).unwrap();
        let error = root
            .child(ENVELOPE, "Response")
            .and_then(|r| r.child(ENVELOPE, "Error"))
            .unwrap();
        assert_eq!(error.attr("Time"), Some("01:02:03.0000000"));
        assert_eq!(error.child(ENVELOPE, "ErrorCode").unwrap().text, "600");
    }

    #[test]
    fn path_in_any_case() {
        assert!(is_path("/Autodiscover/Autodiscover.xml"));
        assert!(is_path("/AutoDiscover/AutoDiscover.xml"));
        assert!(!is_path("/autodiscover/autodiscover.json"));
    }
}

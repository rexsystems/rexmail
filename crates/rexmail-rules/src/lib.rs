//! What happens to a message once it is accepted for an account:
//! forwarding, an automatic reply while the person is away, and their own
//! Sieve script (RFC 5228 and its extensions, run by the sieve-rs
//! interpreter).
//!
//! The forwarding and away settings from the panel are turned into a
//! short Sieve script of their own, so the RFC 5230 rules on whom never
//! to answer (lists, bulk mail, other robots, mail not addressed to the
//! person) apply to them too. That script runs first; the person's script
//! runs after it unless the settings forward without keeping a copy.
//!
//! Limits, so a script can't hurt the server or other people:
//! - each run has a CPU and memory budget, and an error falls back to
//!   keeping the message in the inbox;
//! - at most five forwards and three automatic messages per delivery;
//! - forwarding stops when the message already passed through the same
//!   account (a `Delivered-To` header naming it), which breaks loops;
//! - extensions that send arbitrary messages (`enotify`), rewrite headers
//!   (`editheader`), change the message (`replace`, `enclose`, `convert`)
//!   or load other scripts (`include`) are not offered.

use mail_parser::MessageParser;
use rexmail_store::{AutoReply, MAX_FORWARDS, MailRules, Store, now};
use sieve::{
    Compiler, Envelope, Event, Input, Mailbox, Recipient, Runtime, Sieve, SpamStatus,
    compiler::grammar::Capability, runtime::RuntimeError,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tracing::warn;

/// Most messages a run may send (automatic replies and forwards).
const MAX_OUT: usize = 3;

/// Extensions people's scripts may ask for.
fn runtime(hostname: &str) -> Runtime {
    Runtime::new()
        .without_capabilities([
            Capability::Enotify,
            Capability::EditHeader,
            Capability::Replace,
            Capability::Enclose,
            Capability::Convert,
            Capability::Include,
            Capability::ExtLists,
            Capability::ImapSieve,
            Capability::MboxMetadata,
            Capability::ServerMetadata,
            Capability::MailboxId,
            Capability::Fcc,
            Capability::VirusTest,
            Capability::EnvelopeDsn,
            Capability::EnvelopeDeliverBy,
            Capability::RedirectDsn,
            Capability::RedirectDeliverBy,
            Capability::Expressions,
            Capability::While,
        ])
        .with_max_redirects(MAX_FORWARDS)
        .with_max_out_messages(MAX_OUT.max(MAX_FORWARDS + 1))
        .with_cpu_limit(10_000)
        .with_max_variable_size(64 * 1024)
        .with_local_hostname(hostname.to_owned())
        .with_vacation_default_subject("Automatic reply")
        .with_vacation_subject_prefix("Automatic reply: ")
        .with_env_variable("name", "rexmail")
        .with_env_variable("version", env!("CARGO_PKG_VERSION"))
}

/// The account's address with the tag the message came with, if any.
fn envelope_to(address: &str, detail: Option<&str>) -> String {
    match (detail, address.rsplit_once('@')) {
        (Some(d), Some((local, domain))) if !d.is_empty() => format!("{local}+{d}@{domain}"),
        _ => address.to_owned(),
    }
}

fn compiler() -> Compiler {
    Compiler::new()
        .with_max_script_size(rexmail_store::MAX_SCRIPT_BYTES)
        .with_max_nested_blocks(15)
        .with_max_nested_tests(15)
}

/// Checks a script the way it will run: it must compile and may only ask
/// for extensions this server offers. Returns a message for people.
pub fn check(script: &str) -> Result<(), String> {
    let compiled = compile(script)?;
    // A dry run over an empty message finds `require` lines asking for
    // extensions that aren't offered, which only fail at run time.
    let rt = runtime("localhost");
    let mut ctx = rt.filter(b"Subject: x\r\n\r\n");
    let mut input = Input::script("check", compiled);
    while let Some(r) = ctx.run(input) {
        input = match r {
            Ok(_) => Input::True,
            Err(RuntimeError::CapabilityNotAllowed(c)) => {
                return Err(format!("the {c} extension is not available here"));
            }
            Err(RuntimeError::CapabilityNotSupported(c)) => {
                return Err(format!("the {c} extension is not available here"));
            }
            Err(_) => return Ok(()),
        };
    }
    Ok(())
}

fn compile(script: &str) -> Result<Arc<Sieve>, String> {
    compiler()
        .compile(script.as_bytes())
        .map(Arc::new)
        .map_err(|e| e.to_string())
}

/// The extensions on offer, for ManageSieve's SIEVE capability line.
pub fn extensions() -> Vec<String> {
    [
        "fileinto",
        "reject",
        "ereject",
        "envelope",
        "encoded-character",
        "vacation",
        "vacation-seconds",
        "subaddress",
        "comparator-i;ascii-numeric",
        "relational",
        "regex",
        "imap4flags",
        "copy",
        "body",
        "variables",
        "date",
        "index",
        "environment",
        "mailbox",
        "special-use",
        "ihave",
        "duplicate",
        "spamtest",
        "spamtestplus",
        "mime",
        "foreverypart",
        "extracttext",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// A copy to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filing {
    /// The folder to put it in; `None` for the usual place (the inbox,
    /// or Junk for spam).
    pub folder: Option<String>,
    pub flags: Vec<String>,
    /// Create the folder when it's missing (`fileinto :create`).
    pub create: bool,
}

/// A message to send because of the rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outgoing {
    /// The message itself, to another address.
    Forward { to: String },
    /// A new message: an automatic reply, sent with an empty envelope
    /// sender so nothing answers it in turn.
    Reply { to: String, message: Vec<u8> },
    /// The sender is told the message was refused.
    Reject { to: String, reason: String },
}

/// What to do with one message for one account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub keep: Vec<Filing>,
    pub send: Vec<Outgoing>,
}

impl Plan {
    /// Just keep it where it would have gone anyway.
    pub fn keep() -> Self {
        Plan {
            keep: vec![Filing {
                folder: None,
                flags: Vec::new(),
                create: false,
            }],
            send: Vec::new(),
        }
    }
}

/// One message arriving for one account.
pub struct Incoming<'a> {
    pub account_id: i64,
    /// The account's own address.
    pub address: &'a str,
    pub display_name: &'a str,
    /// Every address the account receives at, its own first.
    pub addresses: &'a [String],
    /// The tag of a `name+tag@` address the message came to, which
    /// scripts see with `envelope :detail "to"`.
    pub detail: Option<&'a str>,
    /// The envelope sender; empty for bounces.
    pub mail_from: &'a str,
    pub message: &'a [u8],
    /// The spam score, when the message was scored.
    pub spam_score: Option<f64>,
    /// Whether the score put it in Junk: such mail is neither forwarded
    /// nor answered.
    pub spammy: bool,
}

/// This server's name, for Message-IDs of automatic replies.
pub struct Rules {
    hostname: String,
    runtime: Runtime,
}

impl Rules {
    pub fn new(hostname: &str) -> Self {
        Rules {
            hostname: hostname.to_owned(),
            runtime: runtime(hostname),
        }
    }

    /// Works out what to do with a message for one account. Never fails:
    /// whatever goes wrong, the message is kept.
    pub fn plan(&self, st: &Store, m: &Incoming<'_>) -> Plan {
        match self.try_plan(st, m) {
            Ok(p) => p,
            Err(e) => {
                warn!(
                    account = m.address,
                    "rules failed, keeping the message: {e}"
                );
                Plan::keep()
            }
        }
    }

    fn try_plan(&self, st: &Store, m: &Incoming<'_>) -> Result<Plan, String> {
        let settings = st.mail_rules(m.account_id).map_err(|e| e.to_string())?;
        let script = st.active_sieve(m.account_id).map_err(|e| e.to_string())?;
        let looped = delivered_before(m.message, m.addresses);
        let mut plan = Plan::default();

        let t = now();
        let to = sent_to(m.message, m.addresses);
        let for_address = st
            .auto_reply_for(m.account_id, &to, t)
            .map_err(|e| e.to_string())?;
        let generated = settings_script(&settings, for_address.as_ref(), m, looped, t);
        let mut run_user = true;
        if let Some(text) = generated {
            let r = self.run(st, m, &text, looped)?;
            run_user = r.keep.iter().any(|f| f.folder.is_none());
            plan.send.extend(r.send);
            if !run_user {
                plan.keep.extend(r.keep);
            }
        }
        if run_user {
            match &script {
                Some(s) => match self.run(st, m, &s.content, looped) {
                    Ok(r) => {
                        plan.keep.extend(r.keep);
                        plan.send.extend(r.send);
                    }
                    Err(e) => {
                        warn!(
                            account = m.address,
                            script = s.name,
                            "Sieve script failed: {e}"
                        );
                        plan.keep.push(Plan::keep().keep.remove(0));
                    }
                },
                None => plan.keep.push(Plan::keep().keep.remove(0)),
            }
        }
        // Never more than a handful of messages out, whatever asked.
        plan.send.truncate(MAX_FORWARDS + MAX_OUT);
        Ok(plan)
    }

    /// Runs one script and collects what it asked for.
    fn run(&self, st: &Store, m: &Incoming<'_>, text: &str, looped: bool) -> Result<Plan, String> {
        let compiled = compile(text)?;
        let mut ctx = self.runtime.filter(m.message);
        if !m.mail_from.is_empty() {
            ctx.set_envelope(Envelope::From, m.mail_from);
        }
        ctx.set_envelope(Envelope::To, envelope_to(m.address, m.detail));
        ctx.set_user_address(m.address);
        if !m.display_name.is_empty() {
            ctx.set_user_full_name(m.display_name);
        }
        ctx.set_spam_status(match m.spam_score {
            None => SpamStatus::Unknown,
            Some(_) if m.spammy => SpamStatus::Spam,
            Some(s) if s <= 0.0 => SpamStatus::Ham,
            Some(s) => SpamStatus::MaybeSpam((s / 10.0).clamp(0.0, 0.99)),
        });
        let mut h = Collect {
            st,
            account_id: m.account_id,
            mail_from: m.mail_from,
            looped,
            spammy: m.spammy,
            created: HashMap::new(),
            created_ids: HashSet::new(),
            plan: Plan::default(),
            hostname: &self.hostname,
            original: m.message,
        };
        let mut input = Input::script("main", compiled);
        while let Some(r) = ctx.run(input) {
            match r {
                Ok(event) => input = h.event(event),
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(h.plan)
    }
}

/// The Sieve for the panel's forwarding and away settings, or `None` when
/// they do nothing right now. `for_address` is the reply for the address
/// the message was sent to, when one is on; it takes the place of the
/// away reply for that message.
pub fn settings_script(
    r: &MailRules,
    for_address: Option<&AutoReply>,
    m: &Incoming<'_>,
    looped: bool,
    t: i64,
) -> Option<String> {
    let for_address = for_address.filter(|a| !m.spammy && a.answers_at(t));
    let away = for_address.is_none()
        && r.vacation
        && !m.spammy
        && r.vacation_start.is_none_or(|s| t >= s)
        && r.vacation_end.is_none_or(|e| t < e);
    let forward = !r.forward_to.is_empty() && !looped && !m.spammy;
    if !away && !forward && for_address.is_none() {
        return None;
    }
    let mut s = String::from("require [\"vacation\", \"copy\"];\r\n");
    if let Some(a) = for_address {
        s.push_str(&format!(
            "vacation :days {} :handle {} :from {}",
            a.days.clamp(1, 60),
            quote(&format!("address-{}", a.id)),
            quote(&a.address)
        ));
        if !a.subject.is_empty() {
            s.push_str(&format!(" :subject {}", quote(&a.subject)));
        }
        s.push_str(&format!(" :addresses [{}] ", quote(&a.address)));
        s.push_str(&quote(&a.body));
        s.push_str(";\r\n");
    } else if away {
        s.push_str(&format!("vacation :days {}", r.vacation_days.clamp(1, 60)));
        if !r.vacation_subject.is_empty() {
            s.push_str(&format!(" :subject {}", quote(&r.vacation_subject)));
        }
        s.push_str(" :addresses [");
        s.push_str(
            &m.addresses
                .iter()
                .map(|a| quote(a))
                .collect::<Vec<_>>()
                .join(", "),
        );
        s.push_str("] ");
        s.push_str(&quote(&r.vacation_body));
        s.push_str(";\r\n");
    }
    if forward {
        for to in &r.forward_to {
            if r.forward_keep {
                s.push_str(&format!("redirect :copy {};\r\n", quote(to)));
            } else {
                s.push_str(&format!("redirect {};\r\n", quote(to)));
            }
        }
    }
    Some(s)
}

/// Which of the account's addresses the message names in To, Cc or Bcc,
/// in the order the headers give them.
pub fn sent_to(message: &[u8], addresses: &[String]) -> Vec<String> {
    let Some(parsed) = MessageParser::default().parse_headers(message) else {
        return Vec::new();
    };
    let root = parsed.root();
    let mut out: Vec<String> = Vec::new();
    for list in [root.to(), root.cc(), root.bcc()].into_iter().flatten() {
        for mb in list.mailboxes() {
            let Some(a) = mb.address() else { continue };
            if let Some(own) = addresses.iter().find(|x| x.eq_ignore_ascii_case(a))
                && !out.contains(own)
            {
                out.push(own.clone());
            }
        }
    }
    out
}

/// A Sieve quoted string.
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Whether the message already went through one of these addresses here,
/// which means forwarding it again would loop.
pub fn delivered_before(message: &[u8], addresses: &[String]) -> bool {
    let end = message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(message.len());
    let head = String::from_utf8_lossy(&message[..end]);
    head.split("\r\n").any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.eq_ignore_ascii_case("delivered-to")
                && addresses.iter().any(|a| v.trim().eq_ignore_ascii_case(a))
        })
    })
}

struct Collect<'s> {
    st: &'s Store,
    account_id: i64,
    mail_from: &'s str,
    looped: bool,
    spammy: bool,
    created: HashMap<usize, Vec<u8>>,
    created_ids: HashSet<usize>,
    plan: Plan,
    hostname: &'s str,
    original: &'s [u8],
}

impl Collect<'_> {
    fn file_default(&mut self, flags: Vec<String>) {
        self.plan.keep.push(Filing {
            folder: None,
            flags,
            create: false,
        });
    }

    /// Answers one request from the interpreter.
    fn event(&mut self, event: Event) -> Input {
        match event {
            Event::IncludeScript { .. } | Event::ListContains { .. } | Event::Function { .. } => {
                return Input::False;
            }
            Event::MailboxExists {
                mailboxes,
                special_use,
            } => {
                let all = mailboxes.iter().all(|mb| match mb {
                    Mailbox::Name(name) => {
                        matches!(self.st.mailbox(self.account_id, name), Ok(Some(_)))
                    }
                    Mailbox::Id(_) => false,
                }) && special_use.iter().all(|su| special_folder(su).is_some());
                return all.into();
            }
            Event::DuplicateId { id, expiry, .. } => {
                // On a storage error, act as if seen: no reply is safer
                // than many.
                return self
                    .st
                    .sieve_seen(self.account_id, &id, expiry)
                    .unwrap_or(true)
                    .into();
            }
            Event::SetEnvelope { .. } | Event::Notify { .. } => {}
            Event::Keep { flags, message_id } => {
                if !self.created_ids.contains(&message_id) {
                    self.file_default(flags);
                }
            }
            Event::Discard => {}
            Event::Reject { reason, .. } => {
                if !self.mail_from.is_empty() {
                    self.plan.send.push(Outgoing::Reject {
                        to: self.mail_from.to_owned(),
                        reason: reason.replace(['\r', '\n'], " "),
                    });
                }
            }
            Event::FileInto {
                folder,
                flags,
                special_use,
                create,
                message_id,
                ..
            } => {
                if self.created_ids.contains(&message_id) {
                    return Input::True;
                }
                let folder = special_use
                    .as_deref()
                    .and_then(special_folder)
                    .map(str::to_owned)
                    .unwrap_or(folder);
                self.plan.keep.push(Filing {
                    folder: Some(folder),
                    flags,
                    create,
                });
            }
            Event::CreatedMessage {
                message_id,
                message,
            } => {
                self.created_ids.insert(message_id);
                self.created.insert(message_id, message);
            }
            Event::SendMessage {
                recipient,
                message_id,
                ..
            } => {
                let Recipient::Address(to) = recipient else {
                    return Input::True;
                };
                if let Some(created) = self.created.remove(&message_id) {
                    // An automatic reply.
                    if !self.spammy
                        && let Some(reply) = build_reply(&created, self.original, self.hostname)
                    {
                        self.plan.send.push(Outgoing::Reply { to, message: reply });
                    }
                } else if self.looped || self.spammy {
                    // A forward that would loop or spread spam: keep it
                    // here rather than lose it.
                    self.file_default(Vec::new());
                } else {
                    self.plan.send.push(Outgoing::Forward { to });
                }
            }
        }
        Input::True
    }
}

/// The folder for a special-use name (RFC 8579).
fn special_folder(su: &str) -> Option<&'static str> {
    Some(match su.to_ascii_lowercase().as_str() {
        "\\inbox" => "INBOX",
        "\\junk" => "Junk",
        "\\archive" => "Archive",
        "\\trash" => "Trash",
        "\\sent" => "Sent",
        "\\drafts" => "Drafts",
        _ => return None,
    })
}

/// Rebuilds the interpreter's automatic reply as a proper MIME message:
/// encoded subject and body, In-Reply-To and References from the
/// original, and Auto-Submitted.
fn build_reply(created: &[u8], original: &[u8], hostname: &str) -> Option<Vec<u8>> {
    use mail_builder::{MessageBuilder, headers::address::Address, headers::raw::Raw};
    let parsed = MessageParser::default().parse(created)?;
    let msg = parsed.root();
    let from = msg.from()?.mailboxes().next()?;
    let from_addr = from.address()?.to_owned();
    let from: Address<'static> = match from.name() {
        Some(n) if !n.is_empty() => Address::from((n.to_owned(), from_addr)),
        _ => Address::from(from_addr),
    };
    let to = msg.to()?.mailboxes().next()?.address()?.to_owned();
    let subject = msg.subject().unwrap_or("Automatic reply").to_owned();
    let body = msg.body_text(0).map(|t| t.into_owned()).unwrap_or_default();

    let orig = MessageParser::default().parse_headers(original);
    let orig = orig.as_ref().map(|o| o.root());
    let in_reply_to = orig.and_then(|o| o.message_id().map(str::to_owned));
    let mut refs: Vec<String> = orig
        .and_then(|o| {
            o.references()
                .map(|l| l.iter().map(str::to_owned).collect())
        })
        .unwrap_or_default();
    if let Some(id) = &in_reply_to {
        refs.push(id.clone());
    }
    if refs.len() > 20 {
        refs.drain(..refs.len() - 20);
    }
    let t = now();
    let mut b = MessageBuilder::new()
        .from(from)
        .to(Address::from(to))
        .subject(subject)
        .date(t)
        .message_id(format!("auto.{t:x}.{}@{hostname}", rand_tag(created)))
        .header("Auto-Submitted", Raw::new("auto-replied"))
        .header("X-Auto-Response-Suppress", Raw::new("All"))
        .text_body(body.replace("\r\n", "\n").replace('\n', "\r\n"));
    if let Some(id) = in_reply_to {
        b = b.in_reply_to(id);
    }
    if !refs.is_empty() {
        b = b.references(refs);
    }
    b.write_to_vec().ok()
}

/// The notice for a sender whose message a Sieve `reject` refused: a
/// plain message from the mailer daemon quoting the reason and the
/// original headers (RFC 5429 allows this in place of a DSN).
pub fn reject_notice(hostname: &str, to: &str, reason: &str, original: &[u8]) -> Option<Vec<u8>> {
    use mail_builder::{MessageBuilder, headers::address::Address, headers::raw::Raw};
    let end = original
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(original.len())
        .min(16 * 1024);
    let headers = String::from_utf8_lossy(&original[..end]);
    let subject = MessageParser::default()
        .parse_headers(original)
        .and_then(|m| m.root().subject().map(str::to_owned))
        .unwrap_or_default();
    let t = now();
    let body = format!(
        "Your message was refused by the recipient's mail filter.\r\n\r\n\
         Reason: {reason}\r\n\r\n\
         The message's headers follow.\r\n\r\n{headers}\r\n"
    );
    MessageBuilder::new()
        .from(Address::from((
            "Mail Delivery System".to_owned(),
            format!("mailer-daemon@{hostname}"),
        )))
        .to(Address::from(to.to_owned()))
        .subject(if subject.is_empty() {
            "Message refused".to_owned()
        } else {
            format!("Message refused: {subject}")
        })
        .date(t)
        .message_id(format!("reject.{t:x}.{}@{hostname}", rand_tag(original)))
        .header("Auto-Submitted", Raw::new("auto-replied"))
        .text_body(body)
        .write_to_vec()
        .ok()
}

/// A short tag that differs between replies, for their Message-IDs.
fn rand_tag(seed: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{:x}", h ^ u64::from(nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_sieve_strings() {
        assert_eq!(quote(r#"a "b" \c"#), r#""a \"b\" \\c""#);
    }

    #[test]
    fn checks_scripts() {
        assert!(check("require \"fileinto\"; fileinto \"Lists\";").is_ok());
        assert!(check("if header :contains \"subject\" \"x\" { discard; }").is_ok());
        let e = check("fileinto \"x\";").unwrap_err();
        assert!(!e.is_empty());
        let e = check("require \"enotify\"; keep;").unwrap_err();
        assert!(e.contains("not available"), "{e}");
        assert!(check("if true {").is_err());
    }

    #[test]
    fn finds_earlier_delivery() {
        let a = vec!["ana@example.com".to_string()];
        assert!(delivered_before(
            b"Delivered-To: Ana@Example.com\r\nSubject: x\r\n\r\nDelivered-To: no\r\n",
            &a
        ));
        assert!(!delivered_before(
            b"Subject: x\r\n\r\nDelivered-To: ana@example.com\r\n",
            &a
        ));
    }
}

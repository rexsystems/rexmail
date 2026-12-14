//! Where accepted mail goes: into local mailboxes or onto the outbound
//! queue. SMTP, the webmail, JMAP and the HTTP API all hand mail over
//! here, so the rules on what a signed-in user may send live in one place.
//!
//! Mail from a signed-in user must carry a From address that user may send
//! as. It gets the Date and Message-ID headers it lacks, a Received
//! header, and a DKIM signature when some of it leaves the server.

use rexmail_mailauth::{Signer, header_facts};
use rexmail_store::{
    BccKind, DeliveryStatus, Destination, Direction, LoggedDelivery, PlusMode, SendLimitHit,
    SpamCheck, Store, StoreError, domain_of, normalize_address, now, time::rfc5322,
};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::Notify;
use tracing::{info, warn};

mod addressing;
pub mod autocrypt;
mod booking;
pub mod dmarc_reports;
mod later;
pub mod lists;
pub mod push;
pub mod webhooks;

pub use addressing::{add_footer, tag_subject};
pub use later::{Held, without_date};

/// Hands accepted mail to mailboxes and the queue.
pub struct Delivery {
    pub store: Store,
    /// Forwarding, automatic replies and Sieve scripts.
    pub rules: rexmail_rules::Rules,
    /// This server's name, for Received and Message-ID.
    pub hostname: String,
    pub dkim: Signer,
    /// Wakes the queue runner when new outbound mail is waiting.
    pub queue_wake: Arc<Notify>,
    /// Scans mail sent from the webmail and the APIs. `None`, the
    /// default, scans nothing.
    pub antivirus: Option<Antivirus>,
    /// Wakes the webhook runner when new posts are waiting.
    pub webhook_wake: Arc<Notify>,
    /// Wakes the Web Push runner when notifications are waiting.
    pub push_wake: Arc<Notify>,
    /// Who push services can reach about this server's notifications
    /// (the VAPID `sub`): a `mailto:` or `https:` address.
    pub push_contact: String,
    /// Lets notifications go to plain http and private addresses. Only
    /// for tests, which run push services on this machine.
    pub push_private_ok: bool,
    /// The panel's address, for links in list mail.
    pub public_url: String,
    /// How fast and how much mailing lists send.
    pub lists: lists::ListLimits,
    /// Wakes the list runner when a post starts.
    pub list_wake: Arc<Notify>,
}

/// Virus scanning settings.
#[derive(Debug, Clone)]
pub struct Antivirus {
    pub clamd: rexmail_filter::antivirus::Clamd,
    /// When clamd can't be reached or can't scan a message: `true` refuses
    /// it for now, `false` takes the message unscanned.
    pub retry_on_error: bool,
}

/// One accepted recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipient {
    /// An account on this server.
    Local(i64),
    /// An account on this server, reached at a tagged address
    /// (`name+tag@`) whose domain accepts such mail. Sieve sees the tag
    /// as the recipient's `:detail`; some modes also file or mark it.
    Tagged(i64, String, PlusMode),
    /// An address somewhere else.
    Remote(String),
}

impl Recipient {
    /// The account on this server, for a local recipient.
    pub fn account(&self) -> Option<i64> {
        match self {
            Recipient::Local(id) | Recipient::Tagged(id, ..) => Some(*id),
            Recipient::Remote(_) => None,
        }
    }
}

/// Who handed a message over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Source {
    /// The account that signed in to send it, if one did.
    pub account: Option<i64>,
    /// The server or mail app it came from.
    pub peer: Option<IpAddr>,
}

/// Where an address leads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    Local(i64),
    /// The domain is ours but nobody has that address.
    NoSuchUser,
    Remote,
}

/// Why mail from a signed-in user was refused.
#[derive(Debug, thiserror::Error)]
pub enum SubmitError {
    #[error("the From header must show an address you may send as")]
    FromNotAllowed,
    #[error("the message has no recipients")]
    NoRecipients,
    #[error("{0} is not an email address")]
    BadAddress(String),
    #[error("there's no mailbox {0} on this server")]
    NoSuchUser(String),
    #[error("too many recipients")]
    TooManyRecipients,
    #[error("{0}")]
    SendLimit(SendLimitHit),
    #[error("the message carries a virus ({0})")]
    Virus(String),
    #[error("the message couldn't be scanned for viruses, try again later")]
    ScanFailed,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A message from a signed-in user, checked and given its missing headers.
#[derive(Debug)]
pub struct Prepared {
    pub message: Vec<u8>,
    /// The domain to sign for: the From address's.
    pub sign_as: Option<String>,
    /// The first From address, used as the envelope sender when there is
    /// no other.
    pub from: String,
    pub message_id: Option<String>,
}

/// What became of a submitted message.
#[derive(Debug, Clone)]
pub struct Submitted {
    pub message_id: Option<String>,
    pub local: usize,
    pub queued: usize,
    /// UID of the copy kept in the sender's Sent folder, if one was asked for.
    pub sent_uid: Option<u32>,
}

static MESSAGE_IDS: AtomicU64 = AtomicU64::new(1);

/// How many different addresses on other servers are among `rcpts`.
pub fn remote_count(rcpts: &[Recipient]) -> u64 {
    let mut seen: Vec<&str> = Vec::new();
    for r in rcpts {
        if let Recipient::Remote(a) = r
            && !seen.contains(&a.as_str())
        {
            seen.push(a);
        }
    }
    seen.len() as u64
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1_048_576.0)
}

/// The note a full or nearly full mailbox gets.
fn quota_notice(hostname: &str, to: &str, level: u8, used: u64, quota: u64) -> Vec<u8> {
    let (subject, body) = if level >= 100 {
        (
            "Your mailbox is full",
            "Your mailbox has reached its storage limit. Other servers can't deliver new mail to you until you delete some messages or empty the Trash and Junk folders.",
        )
    } else {
        (
            "Your mailbox is almost full",
            "Your mailbox has used 90% of its storage. Delete some messages or empty the Trash and Junk folders so new mail keeps arriving.",
        )
    };
    format!(
        "From: Mail server <postmaster@{domain}>\r\nTo: <{to}>\r\nSubject: {subject}\r\nDate: {date}\r\nMessage-ID: <quota.{ts:x}@{hostname}>\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n\r\nUsed: {used} of {quota}.\r\n",
        domain = domain_of(to),
        date = rfc5322(now()),
        ts = now(),
        used = mib(used),
        quota = mib(quota),
    )
    .into_bytes()
}

/// How many times a message may be forwarded on from this server.
const MAX_FORWARD_DEPTH: u8 = 3;

/// The message without the Return-Path header this server put on top.
fn strip_return_path(m: &[u8]) -> &[u8] {
    if m.len() >= 12 && m[..12].eq_ignore_ascii_case(b"return-path:") {
        match m.windows(2).position(|w| w == b"\r\n") {
            Some(i) => &m[i + 2..],
            None => m,
        }
    } else {
        m
    }
}

/// Most recipients one message may have when sent through the web or an API.
pub const MAX_RECIPIENTS: usize = 100;

/// Looks up where an address leads.
pub fn route(st: &Store, address: &str) -> rexmail_store::Result<Route> {
    if !st.accepts_domain(domain_of(address))? {
        return Ok(Route::Remote);
    }
    Ok(match st.resolve_recipient(address)? {
        Some(id) => Route::Local(id),
        None => Route::NoSuchUser,
    })
}

/// The recipient for an address that `route` found at account `id`,
/// with the tag it carried when its domain accepts tagged mail.
pub fn local_recipient(st: &Store, address: &str, id: i64) -> rexmail_store::Result<Recipient> {
    Ok(match st.resolve_detail(address)? {
        Some(r) if r.account_id == id && r.plus_mode != PlusMode::Off => match r.tag {
            Some(tag) => Recipient::Tagged(id, tag, r.plus_mode),
            None => Recipient::Local(id),
        },
        _ => Recipient::Local(id),
    })
}

impl Delivery {
    pub fn new(store: Store, hostname: &str) -> Self {
        Delivery {
            store,
            rules: rexmail_rules::Rules::new(hostname),
            hostname: hostname.to_owned(),
            dkim: Signer::new(),
            queue_wake: Arc::new(Notify::new()),
            antivirus: None,
            webhook_wake: Arc::new(Notify::new()),
            push_wake: Arc::new(Notify::new()),
            push_contact: format!("mailto:postmaster@{hostname}"),
            push_private_ok: false,
            public_url: format!("https://{hostname}"),
            lists: lists::ListLimits::default(),
            list_wake: Arc::new(Notify::new()),
        }
    }

    /// Scans a message a signed-in account sends, when scanning is on.
    async fn scan(&self, account_id: i64, message: &[u8]) -> Result<(), SubmitError> {
        use rexmail_filter::antivirus::Scan;
        let Some(av) = &self.antivirus else {
            return Ok(());
        };
        match av.clamd.scan(message).await {
            Ok(Scan::Clean) => Ok(()),
            Ok(Scan::Infected(name)) => {
                warn!(account_id, virus = %name, "refused to send a message with a virus");
                Err(SubmitError::Virus(name))
            }
            Err(e) if av.retry_on_error => {
                warn!(account_id, "virus scan failed, not sending: {e}");
                Err(SubmitError::ScanFailed)
            }
            Err(e) => {
                warn!(account_id, "virus scan failed, sending unscanned: {e}");
                Ok(())
            }
        }
    }

    /// A fresh Message-ID, unique on this server.
    pub fn message_id(&self, tag: u64) -> String {
        format!(
            "<{:x}.{:x}.{}@{}>",
            now(),
            tag,
            MESSAGE_IDS.fetch_add(1, Ordering::Relaxed),
            self.hostname
        )
    }

    /// Checks the From header of mail from a signed-in account and adds
    /// the Date and Message-ID headers it lacks.
    pub fn prepare(
        &self,
        st: &Store,
        account_id: i64,
        mut message: Vec<u8>,
        tag: u64,
    ) -> Result<Prepared, SubmitError> {
        let facts = header_facts(&message);
        if facts.from.is_empty() {
            return Err(SubmitError::FromNotAllowed);
        }
        for a in &facts.from {
            if !st.may_send_as(account_id, a)? {
                return Err(SubmitError::FromNotAllowed);
            }
        }
        let mut added = String::new();
        // The sender's OpenPGP key, when they asked for it to go with their
        // mail and it is published for this From address.
        if let [from] = &facts.from[..]
            && !autocrypt::has_field(&message, "autocrypt")
            && let Some(key) = st.autocrypt_key(account_id, from)?
            && key.len() <= autocrypt::MAX_KEY
        {
            added.push_str(&autocrypt::header(&from.to_lowercase(), &key));
        }
        if !facts.has_date {
            added.push_str(&format!("Date: {}\r\n", rfc5322(now())));
        }
        let mut message_id = None;
        if !facts.has_message_id {
            let id = self.message_id(tag);
            added.push_str(&format!("Message-ID: {id}\r\n"));
            message_id = Some(id);
        }
        if !added.is_empty() {
            let mut with_headers = added.into_bytes();
            with_headers.extend_from_slice(&message);
            message = with_headers;
        }
        let from = facts.from[0].clone();
        Ok(Prepared {
            message,
            sign_as: Some(domain_of(&from).to_owned()),
            from,
            message_id,
        })
    }

    /// A Received header for mail taken in by this server.
    pub fn received(&self, from: &str, with: &str, tag: u64) -> String {
        let ts = now();
        format!(
            "Received: from {from} by {} with {with} id {ts:x}{tag:x}; {}\r\n",
            self.hostname,
            rfc5322(ts)
        )
    }

    /// Signs the message when some of it leaves this server, then stores
    /// it for local recipients and queues it for remote ones. Returns how
    /// many local accounts got it and how many remote addresses it was
    /// queued for.
    #[allow(clippy::too_many_arguments)]
    pub fn finish(
        &self,
        st: &Store,
        mail_from: &str,
        rcpts: &[Recipient],
        received: &str,
        message: &[u8],
        sign_as: Option<&str>,
        spam: Option<&SpamCheck>,
        source: Source,
    ) -> rexmail_store::Result<(usize, usize)> {
        // DKIM only matters to other servers, so only mail leaving this
        // server is signed.
        let has_remote = rcpts.iter().any(|r| matches!(r, Recipient::Remote(_)));
        // A domain's footer goes on mail its accounts send to other
        // servers, before the signature, so the signature covers it.
        let footed;
        let out_message = match (source.account, has_remote) {
            (Some(_), true) => {
                let d = st.domain_options(domain_of(mail_from))?;
                if d.footer_on {
                    footed = add_footer(message, &d.footer_text, &d.footer_html);
                    &footed[..]
                } else {
                    message
                }
            }
            _ => message,
        };
        let signature = match (sign_as, has_remote) {
            (Some(domain), true) => self
                .dkim
                .sign(st, domain, out_message)
                .map_err(|e| StoreError::Invalid(e.to_string()))?,
            _ => Vec::new(),
        };
        let mut outbound = Vec::with_capacity(received.len() + signature.len() + out_message.len());
        outbound.extend_from_slice(received.as_bytes());
        outbound.extend_from_slice(&signature);
        outbound.extend_from_slice(out_message);
        let mut local = format!("Return-Path: <{mail_from}>\r\n").into_bytes();
        local.extend_from_slice(received.as_bytes());
        local.extend_from_slice(message);
        let counts = self.deliver_at(st, mail_from, rcpts, &local, &outbound, spam, source, 0)?;
        if counts.1 > 0 {
            self.queue_wake.notify_one();
        }
        Ok(counts)
    }

    /// Stores `local` for local recipients and queues `outbound` for
    /// remote ones, each address once. With a spam check, each local
    /// recipient's settings decide between the inbox, Junk and the
    /// quarantine.
    pub fn deliver(
        &self,
        st: &Store,
        mail_from: &str,
        rcpts: &[Recipient],
        local: &[u8],
        outbound: &[u8],
        spam: Option<&SpamCheck>,
    ) -> rexmail_store::Result<(usize, usize)> {
        let source = Source::default();
        self.deliver_at(st, mail_from, rcpts, local, outbound, spam, source, 0)
    }

    /// `deliver`, `depth` forwards deep, for mail that came from `source`.
    #[allow(clippy::too_many_arguments)]
    fn deliver_at(
        &self,
        st: &Store,
        mail_from: &str,
        rcpts: &[Recipient],
        local: &[u8],
        outbound: &[u8],
        spam: Option<&SpamCheck>,
        source: Source,
        depth: u8,
    ) -> rexmail_store::Result<(usize, usize)> {
        let mut accounts: Vec<(i64, Option<(&str, PlusMode)>)> = Vec::new();
        let mut remote: Vec<&str> = Vec::new();
        for r in rcpts {
            match r {
                Recipient::Local(id) => {
                    if !accounts.iter().any(|(a, _)| a == id) {
                        accounts.push((*id, None));
                    }
                }
                Recipient::Tagged(id, tag, mode) => {
                    if !accounts.iter().any(|(a, _)| a == id) {
                        accounts.push((*id, Some((tag.as_str(), *mode))));
                    }
                }
                Recipient::Remote(a) => {
                    if !remote.contains(&a.as_str()) {
                        remote.push(a);
                    }
                }
            }
        }
        if !accounts.is_empty() {
            let plain = st.put_blob(local)?;
            let peer = source.peer.map(|ip| ip.to_string()).unwrap_or_default();
            let log = |id: i64, status, detail: &str| {
                st.log_delivery(&LoggedDelivery {
                    direction: if source.account.is_some() || depth > 0 {
                        Direction::Local
                    } else {
                        Direction::In
                    },
                    status,
                    sender: mail_from,
                    recipient: &st.account_address(id).unwrap_or_default(),
                    server: &peer,
                    detail,
                });
            };
            for (id, tag) in &accounts {
                let id = *id;
                // Subject tags change the message, so that copy gets a
                // blob of its own.
                let tagged;
                let (message, blob, folder) = match tag {
                    Some((t, PlusMode::Subject)) => {
                        tagged = tag_subject(local, t);
                        let b = st.put_blob(&tagged)?;
                        (&tagged[..], b, None)
                    }
                    Some((t, PlusMode::Folder)) => {
                        (local, plain.clone(), rexmail_store::tag_folder(t))
                    }
                    _ => (local, plain.clone(), None),
                };
                let size = message.len() as u32;
                let to = match spam {
                    Some(check) => st.spam_destination(id, check)?,
                    None => Destination::Inbox,
                };
                if spam.is_some() {
                    rexmail_metrics::SPAM.inc([match &to {
                        Destination::Inbox => "inbox",
                        Destination::Junk => "junk",
                        Destination::Quarantine(_) => "quarantine",
                    }]);
                }
                if let Destination::Quarantine(reason) = &to {
                    if let Some(check) = spam {
                        st.quarantine_add(id, &blob, size, check, reason)?;
                    }
                    log(id, DeliveryStatus::Held, reason);
                    continue;
                }
                if let Some(from) = source.account
                    && depth == 0
                {
                    self.answer_invitation(st, id, from, message);
                }
                let junk = matches!(to, Destination::Junk);
                let (status, detail) = self.apply_rules(
                    st,
                    id,
                    mail_from,
                    message,
                    &blob,
                    junk,
                    spam,
                    depth,
                    folder.as_deref(),
                    tag.map(|(t, _)| t),
                )?;
                log(id, status, &detail);
                self.warn_about_quota(st, id)?;
            }
        }
        if !remote.is_empty() {
            let blob = st.put_blob(outbound)?;
            for r in &remote {
                st.enqueue(mail_from, r, &blob)?;
            }
        }
        if depth == 0 {
            let ids: Vec<i64> = accounts.iter().map(|(id, _)| *id).collect();
            self.copy_by_bcc_maps(st, mail_from, source.account, &ids, local, outbound)?;
        }
        Ok((accounts.len(), remote.len()))
    }

    /// Sends the copies that BCC maps ask for: of mail an account here
    /// sent while signed in, and of mail that reached accounts here.
    /// Copies skip the receiving account's rules and are never copied
    /// again, so maps can't loop.
    fn copy_by_bcc_maps(
        &self,
        st: &Store,
        mail_from: &str,
        sender: Option<i64>,
        accounts: &[i64],
        local: &[u8],
        outbound: &[u8],
    ) -> rexmail_store::Result<()> {
        // (copy to, envelope sender for a copy that leaves the server)
        let mut copies: Vec<(String, String)> = Vec::new();
        if sender.is_some() && !mail_from.is_empty() {
            for b in st.bcc_for(BccKind::Sender, mail_from)? {
                if !copies.iter().any(|(c, _)| *c == b) {
                    copies.push((b, mail_from.to_owned()));
                }
            }
        }
        for id in accounts {
            let Some(info) = st.account_info(*id)? else {
                continue;
            };
            for b in st.bcc_for(BccKind::Recipient, &info.address)? {
                if !copies.iter().any(|(c, _)| *c == b) {
                    copies.push((b, info.address.clone()));
                }
            }
        }
        let mut queued = false;
        for (to, envelope) in copies {
            match route(st, &to)? {
                Route::Local(id) => {
                    let b = st.put_blob(local)?;
                    st.deliver_to_inbox(id, &b, local.len() as u32)?;
                    st.log_delivery(&LoggedDelivery {
                        direction: Direction::Local,
                        status: DeliveryStatus::Delivered,
                        sender: mail_from,
                        recipient: &to,
                        server: "",
                        detail: "copied by a BCC map",
                    });
                }
                Route::NoSuchUser => {
                    info!(to, "BCC map points at a missing local address");
                    continue;
                }
                Route::Remote => {
                    let b = st.put_blob(strip_return_path(outbound))?;
                    st.enqueue(&envelope, &to, &b)?;
                    queued = true;
                }
            }
            info!(to, "copied by a BCC map");
        }
        if queued {
            self.queue_wake.notify_one();
        }
        Ok(())
    }

    /// Lets a resource account answer a meeting invitation. A failure
    /// here never stops the message from arriving.
    fn answer_invitation(&self, st: &Store, account_id: i64, sender: i64, message: &[u8]) {
        let resource = match st.resource(account_id) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(e) => {
                warn!("can't read resource {account_id}: {e}");
                return;
            }
        };
        let answer = booking::answer(st, &self.hostname, account_id, &resource, sender, message)
            .and_then(|r| {
                if let Some((to, reply)) = r {
                    let mut m = b"Return-Path: <>\r\n".to_vec();
                    m.extend_from_slice(&reply);
                    let blob = st.put_blob(&m)?;
                    st.deliver_to_inbox(to, &blob, m.len() as u32)?;
                }
                Ok(())
            });
        if let Err(e) = answer {
            warn!("resource {account_id} couldn't answer an invitation: {e}");
        }
    }

    /// Tells an account in its inbox when its mailbox reaches 90% and
    /// 100% of its quota. Mail keeps arriving at a full mailbox once a
    /// server took it; SMTP refuses new mail for it before that.
    fn warn_about_quota(&self, st: &Store, account_id: i64) -> rexmail_store::Result<()> {
        let Some(level) = st.quota_warning_due(account_id)? else {
            return Ok(());
        };
        let Some(info) = st.account_info(account_id)? else {
            return Ok(());
        };
        let notice = quota_notice(
            &self.hostname,
            &info.address,
            level,
            info.used_bytes,
            info.quota_bytes,
        );
        let blob = st.put_blob(&notice)?;
        st.deliver_to_inbox(account_id, &blob, notice.len() as u32)?;
        st.set_quota_notice(account_id, level)?;
        info!(account = info.address, level, "quota warning sent");
        Ok(())
    }

    /// Counts the different addresses on other servers among `rcpts` and
    /// checks them against the account's and its domain's sending limits.
    pub fn check_send_limit(
        &self,
        st: &Store,
        account_id: i64,
        rcpts: &[Recipient],
    ) -> Result<u64, SubmitError> {
        let n = remote_count(rcpts);
        match st.send_limit_check(account_id, n)? {
            Some(hit) => Err(SubmitError::SendLimit(hit)),
            None => Ok(n),
        }
    }

    /// Runs the account's forwarding, away reply and Sieve script on a
    /// message stored as `blob`, then files it and sends what they asked
    /// for. Whatever goes wrong with the rules, the message is kept.
    /// Returns what came of it, for the log.
    #[allow(clippy::too_many_arguments)]
    fn apply_rules(
        &self,
        st: &Store,
        account_id: i64,
        mail_from: &str,
        local: &[u8],
        blob: &str,
        junk: bool,
        spam: Option<&SpamCheck>,
        depth: u8,
        tag_folder: Option<&str>,
        tag: Option<&str>,
    ) -> rexmail_store::Result<(DeliveryStatus, String)> {
        let size = local.len() as u32;
        let Some(info) = st.account_info(account_id)? else {
            return Ok((DeliveryStatus::Rejected, "the account is gone".into()));
        };
        let mut addresses = st.account_addresses(account_id)?;
        if addresses.is_empty() {
            addresses.push(info.address.clone());
        }
        let plan = self.rules.plan(
            st,
            &rexmail_rules::Incoming {
                account_id,
                address: &info.address,
                display_name: &info.display_name,
                addresses: &addresses,
                detail: tag,
                mail_from,
                message: local,
                spam_score: spam.map(|s| s.score),
                spammy: junk,
            },
        );
        let mut folders: Vec<String> = Vec::new();
        // Where the INBOX copy went, for notifications.
        let mut inbox_copy: Option<(i64, u32)> = None;
        for f in &plan.keep {
            let mailbox = match &f.folder {
                None if junk => st.mailbox(account_id, "Junk")?,
                // A tagged address files into its folder, unless the
                // account's own rules chose one.
                None => match tag_folder {
                    Some(name) => match st.mailbox(account_id, name)? {
                        Some(m) => Some(m),
                        None => st.create_mailbox(account_id, name).ok(),
                    },
                    None => None,
                },
                Some(name) => match st.mailbox(account_id, name)? {
                    Some(m) => Some(m),
                    None if f.create => st.create_mailbox(account_id, name).ok(),
                    None => None,
                },
            };
            let mailbox = match mailbox {
                Some(m) => m,
                None => st
                    .mailbox(account_id, "INBOX")?
                    .ok_or_else(|| StoreError::NotFound("INBOX".into()))?,
            };
            let uid = st.append(mailbox.id, blob, size, now(), &f.flags)?;
            if mailbox.name == "INBOX" && inbox_copy.is_none() {
                inbox_copy = Some((mailbox.id, uid));
            }
            folders.push(mailbox.name);
        }
        // Spam never buzzes a phone, even when a rule kept it in INBOX.
        if let Some((mailbox_id, uid)) = inbox_copy
            && !junk
        {
            self.queue_push(st, account_id, local, mailbox_id, uid);
        }
        if let Some(first) = folders.first() {
            self.queue_webhooks(
                st,
                account_id,
                &info.address,
                mail_from,
                first,
                junk && first == "Junk",
                spam,
                local,
            );
        }
        let mut status = DeliveryStatus::Delivered;
        let mut detail = if folders.is_empty() {
            "not kept, as the account's rules say".to_owned()
        } else {
            format!("filed in {}", folders.join(", "))
        };
        let mut queued = false;
        for out in plan.send {
            match out {
                rexmail_rules::Outgoing::Forward { to } => {
                    // Marks the pass through this account, which stops
                    // loops, and leaves out our Return-Path.
                    let mut msg = format!("Delivered-To: {}\r\n", info.address).into_bytes();
                    msg.extend_from_slice(strip_return_path(local));
                    let routed = match route(st, &to)? {
                        Route::Local(id) => Recipient::Local(id),
                        Route::NoSuchUser => {
                            info!(
                                account = info.address,
                                to, "forward to a missing local address skipped"
                            );
                            continue;
                        }
                        Route::Remote => Recipient::Remote(to.clone()),
                    };
                    if depth >= MAX_FORWARD_DEPTH {
                        info!(
                            account = info.address,
                            to, "forward chain too long, not forwarded"
                        );
                        continue;
                    }
                    // The account is the envelope sender, so the
                    // receiving server checks this server's SPF and
                    // bounces come back to the person who forwarded.
                    let mut local_copy =
                        format!("Return-Path: <{}>\r\n", info.address).into_bytes();
                    local_copy.extend_from_slice(&msg);
                    let (_, r) = self.deliver_at(
                        st,
                        &info.address,
                        &[routed],
                        &local_copy,
                        &msg,
                        None,
                        Source::default(),
                        depth + 1,
                    )?;
                    queued |= r > 0;
                    info!(account = info.address, to, "forwarded");
                }
                rexmail_rules::Outgoing::Reply { to, message } => {
                    // Automatic replies go with an empty envelope sender,
                    // so no other robot answers them.
                    match route(st, &to)? {
                        Route::Local(id) => {
                            let mut m = b"Return-Path: <>\r\n".to_vec();
                            m.extend_from_slice(&message);
                            let b = st.put_blob(&m)?;
                            st.deliver_to_inbox(id, &b, m.len() as u32)?;
                        }
                        Route::NoSuchUser => {}
                        Route::Remote => {
                            let signature = self
                                .dkim
                                .sign(st, domain_of(&info.address), &message)
                                .unwrap_or_default();
                            let mut m = signature;
                            m.extend_from_slice(&message);
                            let b = st.put_blob(&m)?;
                            st.enqueue("", &to, &b)?;
                            queued = true;
                        }
                    }
                    info!(account = info.address, to, "automatic reply sent");
                }
                rexmail_rules::Outgoing::Reject { to, reason } => {
                    if folders.is_empty() {
                        status = DeliveryStatus::Rejected;
                        detail = format!("rejected by the account's filter: {reason}");
                    }
                    // Only senders on this server hear back: a notice to
                    // an outside address could go to someone whose
                    // address a spammer forged.
                    match route(st, &to)? {
                        Route::Local(id) => {
                            if let Some(m) =
                                rexmail_rules::reject_notice(&self.hostname, &to, &reason, local)
                            {
                                let b = st.put_blob(&m)?;
                                st.deliver_to_inbox(id, &b, m.len() as u32)?;
                            }
                        }
                        _ => info!(
                            account = info.address,
                            to, "rejected by the account's filter"
                        ),
                    }
                }
            }
        }
        if queued {
            self.queue_wake.notify_one();
        }
        Ok((status, detail))
    }

    /// Sends a whole message for a signed-in account, from the webmail or
    /// an API. `via` names the way it came in, for the Received header.
    /// With `keep_sent`, a copy marked as read goes to the account's Sent
    /// folder.
    pub async fn submit(
        self: &Arc<Self>,
        account_id: i64,
        rcpts: Vec<String>,
        message: Vec<u8>,
        via: &'static str,
        keep_sent: bool,
    ) -> Result<Submitted, SubmitError> {
        if rcpts.is_empty() {
            return Err(SubmitError::NoRecipients);
        }
        if rcpts.len() > MAX_RECIPIENTS {
            return Err(SubmitError::TooManyRecipients);
        }
        self.scan(account_id, &message).await?;
        let this = self.clone();
        self.store
            .clone()
            .run(move |st| {
                let mut routed = Vec::with_capacity(rcpts.len());
                for r in &rcpts {
                    let addr = normalize_address(r)
                        .map_err(|_| SubmitError::BadAddress(r.trim().to_owned()))?;
                    routed.push(match route(st, &addr)? {
                        Route::Local(id) => local_recipient(st, &addr, id)?,
                        Route::NoSuchUser => return Err(SubmitError::NoSuchUser(addr)),
                        Route::Remote => Recipient::Remote(addr),
                    });
                }
                let tag = account_id as u64;
                let p = this.prepare(st, account_id, message, tag)?;
                let remote = this.check_send_limit(st, account_id, &routed)?;
                let received = this.received("localhost", via, tag);
                let (local, queued) = this.finish(
                    st,
                    &p.from,
                    &routed,
                    &received,
                    &p.message,
                    p.sign_as.as_deref(),
                    None,
                    Source {
                        account: Some(account_id),
                        peer: None,
                    },
                )?;
                st.record_send(account_id, remote)?;
                let mut sent_uid = None;
                let mut copy = received.into_bytes();
                copy.extend_from_slice(&p.message);
                // A full mailbox doesn't stop the message, only its copy.
                let room = st.quota_check(account_id, copy.len() as u64)?.is_none();
                if keep_sent
                    && room
                    && let Some(sent) = st.mailbox(account_id, "Sent")?
                {
                    let blob = st.put_blob(&copy)?;
                    sent_uid = Some(st.append(
                        sent.id,
                        &blob,
                        copy.len() as u32,
                        now(),
                        &["\\Seen".to_owned()],
                    )?);
                }
                info!(account_id, local, queued, via, "message submitted");
                Ok(Submitted {
                    message_id: p.message_id,
                    local,
                    queued,
                    sent_uid,
                })
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, Arc<Delivery>, i64, i64) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("alice@example.com", "x").unwrap();
        let b = st.create_account("bob@example.com", "x").unwrap();
        rexmail_mailauth::ensure_keys(&st, "example.com", 1_797_086_400).unwrap();
        (
            dir,
            Arc::new(Delivery::new(st, "mail.example.com")),
            a.id,
            b.id,
        )
    }

    fn msg(from: &str) -> Vec<u8> {
        format!("From: {from}\r\nTo: bob@example.com\r\nSubject: hi\r\n\r\nhello\r\n").into_bytes()
    }

    #[tokio::test]
    async fn submit_delivers_locally_and_keeps_a_sent_copy() {
        let (_d, dl, a, b) = setup();
        let r = dl
            .submit(
                a,
                vec!["bob@example.com".into()],
                msg("alice@example.com"),
                "HTTPSA",
                true,
            )
            .await
            .unwrap();
        assert_eq!((r.local, r.queued), (1, 0));
        assert!(r.message_id.is_some());
        let st = &dl.store;
        let inbox = st.mailbox(b, "INBOX").unwrap().unwrap();
        let got = st.messages(inbox.id).unwrap();
        assert_eq!(got.len(), 1);
        let raw = String::from_utf8(st.read_blob(&got[0].blob).unwrap()).unwrap();
        assert!(raw.starts_with("Return-Path: <alice@example.com>\r\nReceived: "));
        assert!(raw.contains("Message-ID: <"));
        assert!(raw.contains("Date: "));
        assert!(!raw.contains("DKIM-Signature"), "local mail isn't signed");
        let sent = st.mailbox(a, "Sent").unwrap().unwrap();
        let kept = st.messages(sent.id).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].flags, vec!["\\Seen".to_owned()]);
    }

    #[tokio::test]
    async fn submit_signs_and_queues_remote_mail() {
        let (_d, dl, a, _) = setup();
        let r = dl
            .submit(
                a,
                vec!["x@remote.example".into()],
                msg("alice@example.com"),
                "HTTPSA",
                false,
            )
            .await
            .unwrap();
        assert_eq!((r.local, r.queued), (0, 1));
        assert_eq!(dl.store.queue_len().unwrap(), 1);
    }

    #[tokio::test]
    async fn the_senders_key_goes_with_their_mail_when_asked() {
        let (_d, dl, a, _) = setup();
        let st = &dl.store;
        st.add_alias("info@example.com", "alice@example.com")
            .unwrap();
        st.set_openpgp_key(&rexmail_store::OpenPgpKey {
            account_id: a,
            fingerprint: "AB".repeat(20),
            key: vec![0x98, 1, 2, 3],
            user_ids: vec!["Alice <alice@example.com>".into()],
            algorithm: "Ed25519".into(),
            created_at: 1,
            expires_at: None,
            uploaded_at: 0,
            stripped: false,
            autocrypt: false,
            addresses: vec!["alice@example.com".into()],
        })
        .unwrap();
        let sent = |from: &str| {
            let dl = dl.clone();
            let m = msg(from);
            async move {
                dl.submit(a, vec!["x@remote.example".into()], m, "HTTPSA", false)
                    .await
                    .unwrap();
                let item = dl.store.due(10).unwrap().pop().unwrap();
                let m = String::from_utf8(dl.store.read_blob(&item.blob).unwrap()).unwrap();
                dl.store.dequeue(item.id).unwrap();
                m
            }
        };
        // Not until the person turns it on.
        assert!(!sent("alice@example.com").await.contains("Autocrypt:"));
        st.set_openpgp_autocrypt(a, true).unwrap();
        let m = sent("Alice@Example.com").await;
        let want = autocrypt::header("alice@example.com", &[0x98, 1, 2, 3]);
        assert!(m.contains(&want), "{m}");
        // Before the DKIM signature is made, so it is in the signed copy.
        assert!(m.find("DKIM-Signature").unwrap() < m.find("Autocrypt:").unwrap());
        // Only for the key's own addresses.
        assert!(!sent("info@example.com").await.contains("Autocrypt:"));
        // A header the app already added is kept, not doubled.
        let mut own = b"Autocrypt: addr=alice@example.com; keydata=AAAA\r\n".to_vec();
        own.extend_from_slice(&msg("alice@example.com"));
        dl.submit(a, vec!["x@remote.example".into()], own, "HTTPSA", false)
            .await
            .unwrap();
        let item = dl.store.due(10).unwrap().pop().unwrap();
        let m = String::from_utf8(dl.store.read_blob(&item.blob).unwrap()).unwrap();
        assert_eq!(m.matches("Autocrypt:").count(), 1, "{m}");
    }

    fn inbox_texts(st: &Store, account: i64, folder: &str) -> Vec<String> {
        let Some(m) = st.mailbox(account, folder).unwrap() else {
            return Vec::new();
        };
        st.messages(m.id)
            .unwrap()
            .iter()
            .map(|x| String::from_utf8(st.read_blob(&x.blob).unwrap()).unwrap())
            .collect()
    }

    fn inbound(dl: &Delivery, to: &str) -> rexmail_store::Result<Route> {
        let st = &dl.store;
        let r = route(st, to)?;
        if let Route::Local(id) = r {
            let rcpt = local_recipient(st, to, id)?;
            let m =
                format!("From: friend@remote.example\r\nTo: {to}\r\nSubject: hi\r\n\r\nhello\r\n");
            dl.finish(
                st,
                "friend@remote.example",
                &[rcpt],
                "",
                m.as_bytes(),
                None,
                None,
                Source::default(),
            )?;
        }
        Ok(r)
    }

    #[tokio::test]
    async fn nothing_answers_or_copies_mail_until_someone_turns_it_on() {
        let (_d, dl, a, b) = setup();
        let st = &dl.store;
        // A reply written for an alias stays off until it is turned on.
        st.add_alias("help@example.com", "bob@example.com").unwrap();
        st.save_auto_reply(
            b,
            &rexmail_store::AutoReply::new("help@example.com", "We answer within a day."),
        )
        .unwrap();
        inbound(&dl, "help@example.com").unwrap();
        assert_eq!(st.queue_len().unwrap(), 0);
        assert_eq!(inbox_texts(st, b, "INBOX").len(), 1);
        // Unknown and tagged addresses are refused on a fresh domain.
        assert_eq!(
            inbound(&dl, "nobody@example.com").unwrap(),
            Route::NoSuchUser
        );
        assert_eq!(
            inbound(&dl, "bob+shop@example.com").unwrap(),
            Route::NoSuchUser
        );
        assert_eq!(inbound(&dl, "bob@example.net").unwrap(), Route::Remote);
        // Plain mail arrives once, and nothing goes out: no automatic
        // reply, no forward, no copy.
        inbound(&dl, "bob@example.com").unwrap();
        assert_eq!(inbox_texts(st, b, "INBOX").len(), 2);
        assert_eq!(st.queue_len().unwrap(), 0);
        assert!(inbox_texts(st, a, "INBOX").is_empty());
        // A signed-in sender's remote mail goes out once, without a footer.
        dl.submit(
            a,
            vec!["x@remote.example".into()],
            msg("alice@example.com"),
            "HTTPSA",
            false,
        )
        .await
        .unwrap();
        let q = st.due(10).unwrap();
        assert_eq!(q.len(), 1);
        let out = String::from_utf8(st.read_blob(&q[0].blob).unwrap()).unwrap();
        assert!(out.ends_with("hello\r\n"), "{out}");
    }

    #[tokio::test]
    async fn held_mail_waits_for_its_time_and_then_goes_once() {
        let (_d, dl, a, b) = setup();
        let st = &dl.store;
        let later = now() + 3600;
        let with_date = b"From: alice@example.com\r\nTo: bob@example.com\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\nSubject: Report\r\n\r\nhello\r\n".to_vec();
        // The usual checks happen when it is written.
        let e = dl
            .schedule(
                a,
                vec!["bob@example.com".into()],
                msg("bob@example.com"),
                "HTTPSA",
                true,
                later,
            )
            .await
            .unwrap_err();
        assert!(matches!(e, SubmitError::FromNotAllowed));
        let e = dl
            .schedule(
                a,
                vec!["nobody@example.com".into()],
                with_date.clone(),
                "HTTPSA",
                true,
                later,
            )
            .await
            .unwrap_err();
        assert!(matches!(e, SubmitError::NoSuchUser(_)));
        assert!(
            dl.schedule(
                a,
                vec!["bob@example.com".into()],
                with_date.clone(),
                "HTTPSA",
                true,
                now() - 1
            )
            .await
            .is_err()
        );

        let held = dl
            .schedule(
                a,
                vec!["bob@example.com".into()],
                with_date,
                "HTTPSA",
                true,
                later,
            )
            .await
            .unwrap();
        assert_eq!(dl.send_due().await, 0);
        assert!(inbox_texts(st, b, "INBOX").is_empty(), "nothing goes early");
        let list = st.scheduled_for(a).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].subject, "Report");

        assert!(st.move_scheduled(a, held.id, 0).unwrap());
        assert_eq!(dl.send_due().await, 1);
        assert_eq!(dl.send_due().await, 0, "sent once");
        let got = inbox_texts(st, b, "INBOX");
        assert_eq!(got.len(), 1);
        assert!(!got[0].contains("2024"), "dated when it went: {}", got[0]);
        assert!(got[0].contains("Date: "), "{}", got[0]);
        assert_eq!(inbox_texts(st, a, "Sent").len(), 1);
        assert!(st.scheduled_for(a).unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_reply_for_one_address_answers_only_mail_sent_there() {
        let (_d, dl, _a, b) = setup();
        let st = &dl.store;
        st.add_alias("help@example.com", "bob@example.com").unwrap();
        let mut r = rexmail_store::AutoReply::new("help@example.com", "We answer within a day.");
        r.subject = "Thanks for writing".into();
        r.active = true;
        st.save_auto_reply(b, &r).unwrap();

        // Mail to Bob's own address gets nothing back.
        inbound(&dl, "bob@example.com").unwrap();
        assert_eq!(st.queue_len().unwrap(), 0);

        // Mail to the alias is answered once, from the alias.
        inbound(&dl, "help@example.com").unwrap();
        let q = st.due(10).unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].recipient, "friend@remote.example");
        assert_eq!(
            q[0].sender, "",
            "automatic replies have an empty envelope sender"
        );
        let reply = String::from_utf8(st.read_blob(&q[0].blob).unwrap()).unwrap();
        assert!(
            reply.contains("From: <help@example.com>") || reply.contains("From: help@example.com"),
            "{reply}"
        );
        assert!(reply.contains("Thanks for writing"), "{reply}");
        assert!(reply.contains("We answer within a day."), "{reply}");
        assert!(reply.contains("Auto-Submitted: auto-replied"), "{reply}");

        // The same sender doesn't get it twice in a row.
        inbound(&dl, "help@example.com").unwrap();
        assert_eq!(st.queue_len().unwrap(), 1);
        assert_eq!(inbox_texts(st, b, "INBOX").len(), 3);
    }

    #[tokio::test]
    async fn address_options_once_turned_on() {
        let (_d, dl, a, b) = setup();
        let st = &dl.store;
        let mut o = st.domain_options("example.com").unwrap();
        o.plus_mode = PlusMode::Folder;
        o.catch_all = Some("alice@example.com".into());
        o.footer_on = true;
        o.footer_text = "Example Ltd".into();
        st.set_domain_options(&o).unwrap();
        st.add_alias_domain("example.net", "example.com").unwrap();
        st.add_bcc_map(BccKind::Recipient, "bob@example.com", "alice@example.com")
            .unwrap();

        inbound(&dl, "bob+Shop@example.net").unwrap();
        let filed = inbox_texts(st, b, "shop");
        assert_eq!(filed.len(), 1, "tagged mail is filed in its folder");
        assert!(inbox_texts(st, b, "INBOX").is_empty());
        // The BCC map copied it to Alice.
        assert_eq!(inbox_texts(st, a, "INBOX").len(), 1);

        inbound(&dl, "whoever@example.com").unwrap();
        assert_eq!(
            inbox_texts(st, a, "INBOX").len(),
            2,
            "the catch-all took it"
        );

        o.plus_mode = PlusMode::Subject;
        st.set_domain_options(&o).unwrap();
        inbound(&dl, "bob+news@example.com").unwrap();
        let inbox = inbox_texts(st, b, "INBOX");
        assert!(inbox[0].contains("Subject: [news] hi"), "{}", inbox[0]);

        dl.submit(
            a,
            vec!["x@remote.example".into()],
            msg("alice@example.com"),
            "HTTPSA",
            false,
        )
        .await
        .unwrap();
        let q = st.due(10).unwrap();
        let out = String::from_utf8(st.read_blob(&q[0].blob).unwrap()).unwrap();
        assert!(out.contains("DKIM-Signature"));
        assert!(out.ends_with("hello\r\n\r\nExample Ltd\r\n"), "{out}");
    }

    #[tokio::test]
    async fn sieve_sees_the_tag_of_the_address() {
        let (_d, dl, _a, b) = setup();
        let st = &dl.store;
        let mut o = st.domain_options("example.com").unwrap();
        o.plus_mode = PlusMode::Inbox;
        st.set_domain_options(&o).unwrap();
        let script = r#"require ["envelope", "subaddress", "fileinto", "mailbox", "variables"];
if envelope :detail :matches "to" "?*" { fileinto :create "${0}"; }
"#;
        rexmail_rules::check(script).unwrap();
        st.put_sieve_script(b, "main", script).unwrap();
        st.set_active_sieve(b, Some("main")).unwrap();

        inbound(&dl, "bob+receipts@example.com").unwrap();
        assert_eq!(inbox_texts(st, b, "receipts").len(), 1);
        inbound(&dl, "bob@example.com").unwrap();
        assert_eq!(inbox_texts(st, b, "INBOX").len(), 1);
    }

    /// A stand-in for clamd that finds a "virus" in any message holding
    /// TEST-VIRUS-MARKER.
    async fn fake_clamd() -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut cmd = [0u8; 10];
                    s.read_exact(&mut cmd).await.unwrap();
                    let mut got = Vec::new();
                    loop {
                        let mut len = [0u8; 4];
                        s.read_exact(&mut len).await.unwrap();
                        let n = u32::from_be_bytes(len) as usize;
                        if n == 0 {
                            break;
                        }
                        let mut b = vec![0; n];
                        s.read_exact(&mut b).await.unwrap();
                        got.extend(b);
                    }
                    let found = got.windows(17).any(|w| w == b"TEST-VIRUS-MARKER");
                    let answer: &[u8] = if found {
                        b"stream: Test-Marker FOUND\0"
                    } else {
                        b"stream: OK\0"
                    };
                    s.write_all(answer).await.unwrap();
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn webmail_sends_are_scanned_for_viruses() {
        use rexmail_filter::antivirus::{Clamd, ClamdAddr};
        let (_d, dl, a, b) = setup();
        let clamd = fake_clamd().await;
        let mut d = Delivery::new(dl.store.clone(), "mail.example.com");
        d.antivirus = Some(Antivirus {
            clamd: Clamd::new(
                ClamdAddr::Tcp(clamd.to_string()),
                std::time::Duration::from_secs(5),
            ),
            retry_on_error: true,
        });
        let dl = Arc::new(d);
        let mut bad = msg("alice@example.com");
        bad.extend_from_slice(b"TEST-VIRUS-MARKER\r\n");
        let e = dl
            .submit(a, vec!["bob@example.com".into()], bad, "HTTPSA", false)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, SubmitError::Virus(n) if n == "Test-Marker"),
            "{e}"
        );
        assert!(inbox_texts(&dl.store, b, "INBOX").is_empty());

        dl.submit(
            a,
            vec!["bob@example.com".into()],
            msg("alice@example.com"),
            "HTTPSA",
            false,
        )
        .await
        .unwrap();
        assert_eq!(inbox_texts(&dl.store, b, "INBOX").len(), 1);

        // Scanner down: refused for now, or sent unscanned, as configured.
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let mut d = Delivery::new(dl.store.clone(), "mail.example.com");
        d.antivirus = Some(Antivirus {
            clamd: Clamd::new(
                ClamdAddr::Tcp(dead_addr.to_string()),
                std::time::Duration::from_secs(5),
            ),
            retry_on_error: true,
        });
        let mut dl = Arc::new(d);
        let e = dl
            .submit(
                a,
                vec!["bob@example.com".into()],
                msg("alice@example.com"),
                "HTTPSA",
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(e, SubmitError::ScanFailed), "{e}");
        Arc::get_mut(&mut dl)
            .unwrap()
            .antivirus
            .as_mut()
            .unwrap()
            .retry_on_error = false;
        dl.submit(
            a,
            vec!["bob@example.com".into()],
            msg("alice@example.com"),
            "HTTPSA",
            false,
        )
        .await
        .unwrap();
        assert_eq!(inbox_texts(&dl.store, b, "INBOX").len(), 2);
    }

    #[tokio::test]
    async fn submit_refuses_bad_senders_and_recipients() {
        let (_d, dl, a, _) = setup();
        let e = dl
            .submit(
                a,
                vec!["bob@example.com".into()],
                msg("bob@example.com"),
                "HTTPSA",
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(e, SubmitError::FromNotAllowed));
        let e = dl
            .submit(
                a,
                vec!["nobody@example.com".into()],
                msg("alice@example.com"),
                "HTTPSA",
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(e, SubmitError::NoSuchUser(_)));
        let e = dl
            .submit(
                a,
                vec!["not an address".into()],
                msg("alice@example.com"),
                "HTTPSA",
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(e, SubmitError::BadAddress(_)));
        let e = dl
            .submit(a, vec![], msg("alice@example.com"), "HTTPSA", false)
            .await
            .unwrap_err();
        assert!(matches!(e, SubmitError::NoRecipients));
    }

    #[tokio::test]
    async fn rules_forward_reply_and_file() {
        let (_d, dl, a, b) = setup();
        let st = &dl.store;
        st.set_mail_rules(
            b,
            &rexmail_store::MailRules {
                forward_to: vec!["bob.home@example.net".into()],
                forward_keep: true,
                vacation: true,
                vacation_body: "Away this week".into(),
                ..Default::default()
            },
        )
        .unwrap();
        st.put_sieve_script(
            b,
            "main",
            "require [\"fileinto\", \"imap4flags\", \"mailbox\"]; fileinto :create :flags \"\\\\Flagged\" \"Friends\";",
        )
        .unwrap();
        st.set_active_sieve(b, Some("main")).unwrap();

        dl.submit(
            a,
            vec!["bob@example.com".into()],
            msg("alice@example.com"),
            "HTTPSA",
            false,
        )
        .await
        .unwrap();

        // Filed by the script, flagged, in a folder it created.
        let friends = st.mailbox(b, "Friends").unwrap().unwrap();
        let got = st.messages(friends.id).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].flags, vec!["\\Flagged".to_string()]);
        let inbox = st.mailbox(b, "INBOX").unwrap().unwrap();
        assert!(st.messages(inbox.id).unwrap().is_empty());

        // Forwarded from Bob's own address, marked as passed through him.
        let queued = st.due(10).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].sender, "bob@example.com");
        assert_eq!(queued[0].recipient, "bob.home@example.net");
        let fwd = String::from_utf8(st.read_blob(&queued[0].blob).unwrap()).unwrap();
        assert!(
            fwd.starts_with("Delivered-To: bob@example.com\r\n"),
            "{fwd}"
        );
        assert!(!fwd.contains("Return-Path"), "{fwd}");

        // Alice, who is local, got the away reply in her inbox.
        let ainbox = st.mailbox(a, "INBOX").unwrap().unwrap();
        let replies = st.messages(ainbox.id).unwrap();
        assert_eq!(replies.len(), 1);
        let reply = String::from_utf8(st.read_blob(&replies[0].blob).unwrap()).unwrap();
        assert!(reply.contains("Away this week"), "{reply}");
        assert!(reply.contains("Auto-Submitted: auto-replied"), "{reply}");

        let log = st.deliveries(&Default::default()).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(
            (log[0].direction.as_str(), log[0].status.as_str()),
            ("local", "delivered")
        );
        assert_eq!(log[0].detail, "filed in Friends");
    }

    #[test]
    fn the_log_tells_kept_mail_from_dropped_and_refused() {
        let (_d, dl, _, b) = setup();
        let st = &dl.store;
        let receive = |script: &str| {
            st.put_sieve_script(b, "main", script).unwrap();
            st.set_active_sieve(b, Some("main")).unwrap();
            dl.finish(
                st,
                "carol@example.org",
                &[Recipient::Local(b)],
                "Received: test\r\n",
                &msg("carol@example.org"),
                None,
                None,
                Source {
                    account: None,
                    peer: Some("192.0.2.7".parse().unwrap()),
                },
            )
            .unwrap();
            st.deliveries(&Default::default()).unwrap().remove(0)
        };
        let e = receive("keep;");
        assert_eq!(
            (e.direction.as_str(), e.server.as_str()),
            ("in", "192.0.2.7")
        );
        assert_eq!(
            (e.status.as_str(), e.detail.as_str()),
            ("delivered", "filed in INBOX")
        );
        let e = receive("discard;");
        assert_eq!(e.detail, "not kept, as the account's rules say");
        let e = receive("require \"reject\"; reject \"no thanks\";");
        assert_eq!(e.status, "rejected");
        assert!(e.detail.contains("no thanks"), "{e:?}");
    }

    #[tokio::test]
    async fn a_forward_loop_stops() {
        let (_d, dl, a, b) = setup();
        let st = &dl.store;
        for (id, to) in [(a, "bob@example.com"), (b, "alice@example.com")] {
            st.set_mail_rules(
                id,
                &rexmail_store::MailRules {
                    forward_to: vec![to.into()],
                    forward_keep: false,
                    ..Default::default()
                },
            )
            .unwrap();
        }
        dl.finish(
            st,
            "carol@example.org",
            &[Recipient::Local(a)],
            "Received: test\r\n",
            b"From: carol@example.org\r\nSubject: loop\r\n\r\nhi\r\n",
            None,
            None,
            Source::default(),
        )
        .unwrap();
        // Alice forwards to Bob, Bob back to Alice, who sees her own
        // Delivered-To and keeps it.
        let total: usize = [a, b]
            .iter()
            .map(|id| {
                let all = st.mailboxes(*id).unwrap();
                all.iter()
                    .map(|m| st.messages(m.id).unwrap().len())
                    .sum::<usize>()
            })
            .sum();
        assert_eq!(total, 1);
        assert!(st.due(10).unwrap().is_empty());
    }

    #[tokio::test]
    async fn sending_limits_and_full_mailboxes() {
        let (_d, dl, a, b) = setup();
        dl.store.set_default_send_limits(1, 0).unwrap();
        let send = |to: Vec<&str>| {
            dl.submit(
                a,
                to.into_iter().map(String::from).collect(),
                msg("alice@example.com"),
                "HTTPSA",
                true,
            )
        };
        send(vec!["x@remote.example", "bob@example.com"])
            .await
            .unwrap();
        let err = send(vec!["y@remote.example"]).await.unwrap_err();
        assert!(matches!(err, SubmitError::SendLimit(_)), "{err}");
        // Mail on this server is never held back.
        send(vec!["bob@example.com"]).await.unwrap();

        // A full mailbox keeps no Sent copy, and its owner hears about it
        // once.
        dl.store.set_quota(a, 300).unwrap();
        let r = send(vec!["bob@example.com"]).await.unwrap();
        assert_eq!(r.sent_uid, None);
        // Sized so the next message fills bob's mailbox past 90% and the
        // one after past 100%.
        let inbox = dl.store.mailbox(b, "INBOX").unwrap().unwrap();
        let one = u64::from(dl.store.messages(inbox.id).unwrap()[0].size);
        let used = dl.store.usage(b).unwrap().used_bytes;
        dl.store.set_quota(b, used + one + one / 20).unwrap();
        for _ in 0..2 {
            send(vec!["bob@example.com"]).await.unwrap();
        }
        let notices = dl
            .store
            .messages(inbox.id)
            .unwrap()
            .iter()
            .filter(|m| {
                String::from_utf8(dl.store.read_blob(&m.blob).unwrap())
                    .unwrap()
                    .contains("Subject: Your mailbox is")
            })
            .count();
        assert_eq!(notices, 2, "one at 90% and one when full");
    }

    fn invite(uid: &str, start: &str, end: &str, method: &str) -> Vec<u8> {
        format!(
            "From: alice@example.com\r\nTo: room@example.com\r\nSubject: Planning\r\n\
             MIME-Version: 1.0\r\nContent-Type: text/calendar; method={method}; charset=utf-8\r\n\r\n\
             BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:{method}\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
             DTSTART:{start}\r\nDTEND:{end}\r\nSUMMARY:Planning\r\n\
             ORGANIZER:mailto:alice@example.com\r\nATTENDEE:mailto:room@example.com\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        .into_bytes()
    }

    fn replies(st: &Store, account: i64) -> Vec<String> {
        let inbox = st.mailbox(account, "INBOX").unwrap().unwrap();
        st.messages(inbox.id)
            .unwrap()
            .iter()
            .map(|m| String::from_utf8(st.read_blob(&m.blob).unwrap()).unwrap())
            .filter(|m| m.contains("METHOD:REPLY"))
            .collect()
    }

    #[tokio::test]
    async fn rooms_answer_invitations() {
        let (_d, dl, a, b) = setup();
        let st = dl.store.clone();
        let room = st.create_account("room@example.com", "x").unwrap().id;
        st.set_resource(
            room,
            &rexmail_store::Resource {
                kind: rexmail_store::ResourceKind::Room,
                booking: rexmail_store::Booking::AcceptIfFree,
                capacity: 6,
            },
        )
        .unwrap();
        let send = |from: i64, m: Vec<u8>| {
            let dl = dl.clone();
            async move {
                dl.submit(from, vec!["room@example.com".into()], m, "HTTPSA", false)
                    .await
                    .unwrap()
            }
        };
        send(
            a,
            invite("m1", "20301010T090000Z", "20301010T100000Z", "REQUEST"),
        )
        .await;
        let r = replies(&st, a);
        assert_eq!(r.len(), 1);
        assert!(r[0].contains("PARTSTAT=ACCEPTED"), "{}", r[0]);
        assert!(r[0].contains("Return-Path: <>"));
        // The room keeps the invitation too.
        let inbox = st.mailbox(room, "INBOX").unwrap().unwrap();
        assert_eq!(st.messages(inbox.id).unwrap().len(), 1);

        // Overlapping: declined.
        send(
            a,
            invite("m2", "20301010T093000Z", "20301010T103000Z", "REQUEST"),
        )
        .await;
        let r = replies(&st, a);
        assert_eq!(r.len(), 2);
        assert!(r[1].contains("PARTSTAT=DECLINED"));

        // Bob can't book in Alice's name: no answer, no booking.
        let forged = String::from_utf8(invite(
            "m3",
            "20301011T090000Z",
            "20301011T100000Z",
            "REQUEST",
        ))
        .unwrap()
        .replacen("From: alice@", "From: bob@", 1);
        send(b, forged.into_bytes()).await;
        assert!(replies(&st, b).is_empty());
        assert_eq!(replies(&st, a).len(), 2);
        assert_eq!(st.resource_bookings(room, 0).unwrap().len(), 1);

        // Mail from outside, with no signed-in sender, isn't answered.
        dl.finish(
            &st,
            "alice@example.com",
            &[Recipient::Local(room)],
            "Received: test\r\n",
            &invite("m4", "20301012T090000Z", "20301012T100000Z", "REQUEST"),
            None,
            None,
            Source::default(),
        )
        .unwrap();
        assert_eq!(st.resource_bookings(room, 0).unwrap().len(), 1);

        // Cancelling frees the time.
        send(
            a,
            invite("m1", "20301010T090000Z", "20301010T100000Z", "CANCEL"),
        )
        .await;
        assert!(st.resource_bookings(room, 0).unwrap().is_empty());
        send(
            a,
            invite("m2", "20301010T093000Z", "20301010T103000Z", "REQUEST"),
        )
        .await;
        assert!(replies(&st, a)[2].contains("PARTSTAT=ACCEPTED"));
    }
}

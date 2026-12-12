//! Where accepted mail goes: into local mailboxes or onto the outbound
//! queue. SMTP, the webmail, JMAP and the HTTP API all hand mail over
//! here, so the rules on what a signed-in user may send live in one place.
//!
//! Mail from a signed-in user must carry a From address that user may send
//! as. It gets the Date and Message-ID headers it lacks, a Received
//! header, and a DKIM signature when some of it leaves the server.

use rexmail_mailauth::{Signer, header_facts};
use rexmail_store::{
    Destination, SpamCheck, Store, StoreError, domain_of, normalize_address, now, time::rfc5322,
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::Notify;
use tracing::info;

/// Hands accepted mail to mailboxes and the queue.
pub struct Delivery {
    pub store: Store,
    /// This server's name, for Received and Message-ID.
    pub hostname: String,
    pub dkim: Signer,
    /// Wakes the queue runner when new outbound mail is waiting.
    pub queue_wake: Arc<Notify>,
}

/// One accepted recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipient {
    /// An account on this server.
    Local(i64),
    /// An address somewhere else.
    Remote(String),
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

/// Most recipients one message may have when sent through the web or an API.
pub const MAX_RECIPIENTS: usize = 100;

/// Looks up where an address leads.
pub fn route(st: &Store, address: &str) -> rexmail_store::Result<Route> {
    if !st.is_local_domain(domain_of(address))? {
        return Ok(Route::Remote);
    }
    Ok(match st.resolve_recipient(address)? {
        Some(id) => Route::Local(id),
        None => Route::NoSuchUser,
    })
}

impl Delivery {
    pub fn new(store: Store, hostname: &str) -> Self {
        Delivery {
            store,
            hostname: hostname.to_owned(),
            dkim: Signer::new(),
            queue_wake: Arc::new(Notify::new()),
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
    ) -> rexmail_store::Result<(usize, usize)> {
        // DKIM only matters to other servers, so only mail leaving this
        // server is signed.
        let has_remote = rcpts.iter().any(|r| matches!(r, Recipient::Remote(_)));
        let signature = match (sign_as, has_remote) {
            (Some(domain), true) => self
                .dkim
                .sign(st, domain, message)
                .map_err(|e| StoreError::Invalid(e.to_string()))?,
            _ => Vec::new(),
        };
        let mut outbound = Vec::with_capacity(received.len() + signature.len() + message.len());
        outbound.extend_from_slice(received.as_bytes());
        outbound.extend_from_slice(&signature);
        outbound.extend_from_slice(message);
        let mut local = format!("Return-Path: <{mail_from}>\r\n").into_bytes();
        local.extend_from_slice(received.as_bytes());
        local.extend_from_slice(message);
        let counts = self.deliver(st, mail_from, rcpts, &local, &outbound, spam)?;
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
        let mut accounts: Vec<i64> = Vec::new();
        let mut remote: Vec<&str> = Vec::new();
        for r in rcpts {
            match r {
                Recipient::Local(id) => {
                    if !accounts.contains(id) {
                        accounts.push(*id);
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
            let blob = st.put_blob(local)?;
            let size = local.len() as u32;
            for id in &accounts {
                let to = match spam {
                    Some(check) => st.spam_destination(*id, check)?,
                    None => Destination::Inbox,
                };
                match to {
                    Destination::Inbox => {
                        st.deliver_to_inbox(*id, &blob, size)?;
                    }
                    Destination::Junk => {
                        st.deliver_to_junk(*id, &blob, size)?;
                    }
                    Destination::Quarantine(reason) => {
                        if let Some(check) = spam {
                            st.quarantine_add(*id, &blob, size, check, &reason)?;
                        }
                    }
                }
            }
        }
        if !remote.is_empty() {
            let blob = st.put_blob(outbound)?;
            for r in &remote {
                st.enqueue(mail_from, r, &blob)?;
            }
        }
        Ok((accounts.len(), remote.len()))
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
        let this = self.clone();
        self.store
            .clone()
            .run(move |st| {
                let mut routed = Vec::with_capacity(rcpts.len());
                for r in &rcpts {
                    let addr = normalize_address(r)
                        .map_err(|_| SubmitError::BadAddress(r.trim().to_owned()))?;
                    routed.push(match route(st, &addr)? {
                        Route::Local(id) => Recipient::Local(id),
                        Route::NoSuchUser => return Err(SubmitError::NoSuchUser(addr)),
                        Route::Remote => Recipient::Remote(addr),
                    });
                }
                let tag = account_id as u64;
                let p = this.prepare(st, account_id, message, tag)?;
                let received = this.received("localhost", via, tag);
                let (local, queued) = this.finish(
                    st,
                    &p.from,
                    &routed,
                    &received,
                    &p.message,
                    p.sign_as.as_deref(),
                    None,
                )?;
                let mut sent_uid = None;
                if keep_sent && let Some(sent) = st.mailbox(account_id, "Sent")? {
                    let mut copy = received.into_bytes();
                    copy.extend_from_slice(&p.message);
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
}

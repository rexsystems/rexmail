//! Outbound delivery: takes mail from the queue and hands it to the
//! recipient's mail server.
//!
//! Each queue entry is one recipient. Temporary failures are retried with a
//! growing delay for up to five days; permanent failures (and giving up)
//! send a bounce to the local sender, or count one for a mailing list's
//! subscriber. Each attempt is also posted to the sender's webhooks that
//! asked for it.

mod client;
pub mod dane;
mod events;
pub mod mta_sts;
mod resolve;
pub mod tlsrpt;

pub use client::Outcome;
pub use resolve::{Resolver, Target};

use rexmail_store::{
    DeliveryStatus, Direction, LoggedDelivery, QueuedMessage, Store, TlsPolicy, domain_of, now,
    time::rfc5322,
};
use std::{sync::Arc, time::Duration};
use tokio::sync::{Notify, Semaphore};
use tracing::{info, warn};

/// How long a message may stay in the queue before we give up.
pub const MAX_QUEUE_AGE: i64 = 5 * 24 * 3600;
/// Delays after the 1st, 2nd, ... failed attempt.
const BACKOFF: &[i64] = &[300, 600, 1800, 3600, 7200, 14_400, 28_800];

pub struct QueueContext {
    pub store: Store,
    /// Our host name, used in EHLO and in bounces.
    pub hostname: String,
    pub resolver: Resolver,
    /// Timeout for connecting and for each SMTP reply.
    pub timeout: Duration,
    /// Deliveries running at once.
    pub concurrency: usize,
    /// Wakes the worker early, for example right after a message is queued.
    pub wake: Arc<Notify>,
    /// TLS that checks certificates: for relay hosts, and for servers whose
    /// TLS rule or MTA-STS policy asks for a valid certificate. None checks
    /// them against the public roots, which is what real servers need.
    pub relay_tls: Option<tokio_rustls::TlsConnector>,
    /// Checks DNSSEC-signed TLSA records of other servers (RFC 7672).
    /// None skips DANE.
    pub dane: Option<Arc<dane::Dane>>,
    /// Count how TLS went with other servers and send daily TLS reports
    /// (RFC 8460) to domains that ask for them.
    pub tls_reports: bool,
    /// Where each domain wants its TLS reports, for tests without DNS.
    pub tls_report_rua: Option<RuaLookup>,
    /// Wakes the webhook runner when an event for sent mail is queued.
    /// None leaves the events for its next regular look.
    pub webhook_wake: Option<Arc<Notify>>,
}

/// Finds a domain's TLS report addresses without DNS.
pub type RuaLookup = Box<dyn Fn(&str) -> Option<Vec<String>> + Send + Sync>;

/// Runs the delivery loop forever.
pub async fn run(ctx: Arc<QueueContext>) {
    loop {
        if let Err(e) = run_once(&ctx).await {
            warn!("queue run failed: {e}");
        }
        tokio::select! {
            _ = ctx.wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(15)) => {}
        }
    }
}

/// Delivers every entry that is due now and waits for the attempts to end.
pub async fn run_once(ctx: &Arc<QueueContext>) -> rexmail_store::Result<usize> {
    let due = ctx.store.run(|s| s.due(200)).await?;
    let n = due.len();
    let slots = Arc::new(Semaphore::new(ctx.concurrency.max(1)));
    let mut tasks = tokio::task::JoinSet::new();
    for item in due {
        // Claim the entry so a parallel run does not deliver it twice.
        let id = item.id;
        ctx.store.run(move |s| s.lease(id, now() + 900)).await?;
        let permit = slots.clone().acquire_owned().await.expect("semaphore open");
        let ctx = ctx.clone();
        tasks.spawn(async move {
            let _permit = permit;
            process(&ctx, item).await;
        });
    }
    while tasks.join_next().await.is_some() {}
    Ok(n)
}

/// Tries one queue entry and records the result.
pub async fn process(ctx: &QueueContext, item: QueuedMessage) -> Outcome {
    let mut server = String::new();
    let mut head = Vec::new();
    let outcome = attempt(ctx, &item, &mut server, &mut head).await;
    let id = item.id;
    let expired = now() - item.created_at > MAX_QUEUE_AGE;
    let mut next_attempt = None;
    let res = match &outcome {
        Outcome::Delivered(reply) => {
            info!(id, to = %item.recipient, "delivered: {reply}");
            ctx.store.run(move |s| s.dequeue(id)).await
        }
        Outcome::Permanent(reason) => {
            warn!(id, to = %item.recipient, "permanent failure: {reason}");
            bounce(ctx, &item, reason).await;
            ctx.store.run(move |s| s.dequeue(id)).await
        }
        Outcome::Temporary(reason) => {
            if expired {
                warn!(id, to = %item.recipient, "giving up after 5 days: {reason}");
                bounce(ctx, &item, &format!("gave up after 5 days: {reason}")).await;
                ctx.store.run(move |s| s.dequeue(id)).await
            } else {
                let delay = BACKOFF[(item.attempts as usize).min(BACKOFF.len() - 1)];
                info!(id, to = %item.recipient, "will retry in {delay}s: {reason}");
                let reason = reason.clone();
                let at = now() + delay;
                next_attempt = Some(at);
                ctx.store.run(move |s| s.reschedule(id, at, &reason)).await
            }
        }
    };
    if let Err(e) = res {
        warn!(id, "could not update queue: {e}");
    }
    events::queue(
        ctx,
        events::Attempted {
            item: &item,
            server: &server,
            head: &head,
            outcome: &outcome,
            expired,
            next_attempt,
        },
    )
    .await;
    log(ctx, item, server, outcome.clone(), expired).await;
    outcome
}

/// Writes the attempt to the delivery log.
async fn log(
    ctx: &QueueContext,
    item: QueuedMessage,
    server: String,
    outcome: Outcome,
    expired: bool,
) {
    let (status, detail) = match outcome {
        Outcome::Delivered(reply) => (DeliveryStatus::Delivered, reply),
        Outcome::Permanent(reason) => (DeliveryStatus::Rejected, reason),
        Outcome::Temporary(reason) if expired => (
            DeliveryStatus::Rejected,
            format!("gave up after 5 days: {reason}"),
        ),
        Outcome::Temporary(reason) => (DeliveryStatus::Deferred, reason),
    };
    ctx.store
        .run(move |s| {
            s.log_delivery(&LoggedDelivery {
                direction: Direction::Out,
                status,
                sender: &item.sender,
                recipient: &item.recipient,
                server: &server,
                detail: &detail,
            })
        })
        .await;
}

/// Tries one entry; `server` is set to the name of the last server tried
/// and `head` to the message's header, for the webhook event.
async fn attempt(
    ctx: &QueueContext,
    item: &QueuedMessage,
    server: &mut String,
    head: &mut Vec<u8>,
) -> Outcome {
    let blob = item.blob.clone();
    let data = match ctx.store.run(move |s| s.read_blob(&blob)).await {
        Ok(d) => d,
        Err(e) => return Outcome::Temporary(format!("cannot read message: {e}")),
    };
    *head = events::head_of(&data);
    // A relay host set for the sender's domain (or for the whole server)
    // takes the mail instead of the recipient's servers. Bounces, which
    // have no sender, always go directly.
    if !item.sender.is_empty() {
        let sender = item.sender.clone();
        match ctx.store.run(move |s| s.relay_for(&sender)).await {
            Ok(Some(relay)) => {
                server.clone_from(&relay.host);
                return client::relay(ctx, &relay, &item.sender, &item.recipient, &data).await;
            }
            Ok(None) => {}
            Err(e) => return Outcome::Temporary(format!("cannot read relay settings: {e}")),
        }
    }
    let domain = domain_of(&item.recipient);
    let plan = match tls_plan(ctx, &item.sender, domain).await {
        Ok(p) => p,
        Err(o) => return o,
    };
    let mut targets = match ctx.resolver.resolve(domain).await {
        Ok(t) => t,
        Err(o) => return o,
    };
    if let Some(allowed) = &plan.mx {
        targets.retain(|t| mta_sts::mx_matches(allowed, &t.host));
        if targets.is_empty() {
            return Outcome::Temporary(format!(
                "no mail server of {domain} is one its MTA-STS policy lists"
            ));
        }
    }
    // DANE counts when no admin rule decides TLS for the domain and its
    // MX records are signed.
    let dane = match &ctx.dane {
        Some(d) if !plan.from_rule && d.mx_secure(domain).await => Some(d),
        _ => None,
    };
    let mut seen: Vec<(String, dane::DaneState)> = Vec::new();
    let mut last = Outcome::Temporary("no mail server reachable".into());
    for t in targets {
        server.clone_from(&t.host);
        let mut plan = plan.clone();
        if let Some(d) = dane {
            let state = match seen.iter().find(|(h, _)| *h == t.host) {
                Some((_, s)) => s.clone(),
                None => {
                    let s = d.lookup(&t.host).await;
                    seen.push((t.host.clone(), s.clone()));
                    s
                }
            };
            match state {
                dane::DaneState::None => {}
                dane::DaneState::Pinned(records) => {
                    plan.need = TlsNeed::Dane;
                    plan.dane = Some(records);
                    plan.audit_cert = false;
                    plan.why = format!("{} publishes DANE records", t.host);
                }
                dane::DaneState::EncryptOnly => {
                    if plan.need < TlsNeed::Encrypted {
                        plan.need = TlsNeed::Encrypted;
                        plan.why = format!("{} publishes DANE records", t.host);
                    }
                }
                dane::DaneState::Unusable(why) => {
                    plan.need = TlsNeed::Dane;
                    tlsrpt::count(
                        ctx,
                        domain,
                        &plan,
                        &t.host,
                        tlsrpt::Seen::Failed("dnssec-invalid"),
                    )
                    .await;
                    last = Outcome::Temporary(why);
                    continue;
                }
            }
        }
        let (o, seen) = client::deliver(ctx, &t, &plan, &item.sender, &item.recipient, &data).await;
        tlsrpt::count(ctx, domain, &plan, &t.host, seen).await;
        match o {
            Outcome::Delivered(_) | Outcome::Permanent(_) => return o,
            // A connection problem: try the next server.
            Outcome::Temporary(_) => last = o,
        }
    }
    last
}

/// How hard one delivery insists on TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsNeed {
    /// Never start TLS.
    Never,
    /// Encrypt when the server offers it; any certificate.
    Opportunistic,
    /// Encrypt or wait; any certificate.
    Encrypted,
    /// Encrypt with a certificate valid for the MX name, or wait.
    Verified,
    /// Encrypt with a certificate the server's TLSA records name, or wait.
    Dane,
}

/// The TLS rule for one delivery and where it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPlan {
    pub need: TlsNeed,
    /// MX names an MTA-STS policy allows.
    pub mx: Option<Vec<String>>,
    /// Why TLS is required, for the queue's error message.
    pub why: String,
    /// An admin's rule for the destination decided; DANE doesn't apply.
    pub from_rule: bool,
    /// The TLSA records to check, for [`TlsNeed::Dane`].
    pub dane: Option<Vec<dane::Tlsa>>,
    /// The domain's MTA-STS policy as text, for TLS reports.
    pub sts: Option<Vec<String>>,
    /// The policy is in testing mode: check the certificate for the
    /// report without refusing it.
    pub audit_cert: bool,
}

/// Works out the TLS rule for mail from `sender` to `domain`: an admin's
/// rule for the destination comes first, then the domain's MTA-STS policy;
/// a sender who asked for TLS raises either to at least "encrypted".
pub async fn tls_plan(ctx: &QueueContext, sender: &str, domain: &str) -> Result<TlsPlan, Outcome> {
    let (d, s) = (domain.to_owned(), sender.to_owned());
    let (rule, sender_tls) = ctx
        .store
        .run(move |st| {
            Ok::<_, rexmail_store::StoreError>((
                st.tls_policy_for(&d)?,
                st.sender_requires_tls(&s)?,
            ))
        })
        .await
        .map_err(|e| Outcome::Temporary(format!("cannot read TLS settings: {e}")))?;
    let mut plan = match rule {
        Some(p) => TlsPlan {
            need: match p {
                TlsPolicy::None => TlsNeed::Never,
                TlsPolicy::May => TlsNeed::Opportunistic,
                TlsPolicy::Encrypt => TlsNeed::Encrypted,
                TlsPolicy::Verify => TlsNeed::Verified,
            },
            mx: None,
            why: match p {
                TlsPolicy::Verify => {
                    format!("the TLS rule for {domain} asks for a valid certificate")
                }
                _ => format!("the TLS rule for {domain} asks for encryption"),
            },
            from_rule: true,
            dane: None,
            sts: None,
            audit_cert: false,
        },
        None => match mta_sts::policy_for(ctx, domain).await {
            Some(p) => {
                let mut lines = vec!["version: STSv1".to_owned(), format!("mode: {}", p.mode)];
                lines.extend(p.mx.iter().map(|m| format!("mx: {m}")));
                lines.push(format!("max_age: {}", p.max_age));
                let enforce = p.mode == "enforce";
                TlsPlan {
                    need: if enforce {
                        TlsNeed::Verified
                    } else {
                        TlsNeed::Opportunistic
                    },
                    mx: enforce.then_some(p.mx),
                    why: if enforce {
                        format!("{domain}'s MTA-STS policy asks for a valid certificate")
                    } else {
                        String::new()
                    },
                    from_rule: false,
                    dane: None,
                    sts: Some(lines),
                    audit_cert: !enforce,
                }
            }
            None => TlsPlan {
                need: TlsNeed::Opportunistic,
                mx: None,
                why: String::new(),
                from_rule: false,
                dane: None,
                sts: None,
                audit_cert: false,
            },
        },
    };
    if sender_tls && plan.need < TlsNeed::Encrypted {
        plan.need = TlsNeed::Encrypted;
        plan.why = format!("{sender} sends mail only over TLS");
    }
    Ok(plan)
}

/// Tells the local sender that a message could not be delivered.
async fn bounce(ctx: &QueueContext, item: &QueuedMessage, reason: &str) {
    if item.sender.is_empty() {
        return; // Never bounce a bounce.
    }
    let sender = item.sender.clone();
    let recipient = item.recipient.clone();
    let blob = item.blob.clone();
    let hostname = ctx.hostname.clone();
    let reason = reason.replace(['\r', '\n'], " ");
    let res = ctx
        .store
        .run(move |s| -> rexmail_store::Result<()> {
            // Mail from a mailing list: count the bounce for that
            // subscriber instead of telling anyone.
            if s.record_list_bounce(&sender, &recipient)? {
                return Ok(());
            }
            let Some(account) = s.resolve_recipient(&sender)? else {
                return Ok(());
            };
            let original = s.read_blob(&blob).unwrap_or_default();
            let headers_end = original
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap_or(original.len());
            let headers = String::from_utf8_lossy(&original[..headers_end.min(16 * 1024)]);
            let ts = now();
            let msg = format!(
                "Return-Path: <>\r\n\
                 From: Mail Delivery System <MAILER-DAEMON@{hostname}>\r\n\
                 To: <{sender}>\r\n\
                 Subject: Undelivered mail to {recipient}\r\n\
                 Date: {date}\r\n\
                 Message-ID: <bounce.{ts}.{id}@{hostname}>\r\n\
                 Auto-Submitted: auto-replied\r\n\
                 MIME-Version: 1.0\r\n\
                 Content-Type: text/plain; charset=utf-8\r\n\
                 \r\n\
                 Your message to {recipient} could not be delivered.\r\n\
                 \r\n\
                 Reason: {reason}\r\n\
                 \r\n\
                 The headers of your message follow.\r\n\
                 \r\n\
                 {headers}\r\n",
                date = rfc5322(ts),
                id = item_id_hex(&blob),
            );
            let b = s.put_blob(msg.as_bytes())?;
            s.deliver_to_inbox(account, &b, msg.len() as u32)?;
            Ok(())
        })
        .await;
    if let Err(e) = res {
        warn!("could not store bounce: {e}");
    }
}

fn item_id_hex(blob: &str) -> &str {
    blob.get(..16).unwrap_or(blob)
}

#[cfg(test)]
mod tests {
    #[test]
    fn backoff_is_increasing() {
        assert!(super::BACKOFF.windows(2).all(|w| w[0] < w[1]));
    }
}

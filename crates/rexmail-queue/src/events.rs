//! Webhook events for sent mail: each attempt to hand a message to another
//! server is posted to the sending account's webhooks that asked for it,
//! as `message.delivered`, `message.deferred` or `message.bounced`.
//!
//! The sending account is the one that owns the envelope sender (its own
//! address or an alias), the same account a bounce goes to. The posts go
//! through the webhook queue in the store, so rexmail-delivery's runner
//! signs, sends and retries them like any other.

use crate::{Outcome, QueueContext};
use mail_parser::MessageParser;
use rexmail_store::{
    EVENT_BOUNCED, EVENT_DEFERRED, EVENT_DELIVERED, QueuedMessage, now, webhook_event_id,
};
use serde_json::{Value, json};
use tracing::warn;

/// Most of the message's header read for its Message-ID and subject.
pub(crate) const MAX_HEAD: usize = 32 * 1024;
/// Longest reply text put in a post, in characters.
const MAX_REPLY: usize = 2000;
/// Longest subject put in a post, in characters.
const MAX_SUBJECT: usize = 1000;

/// The header of a message, up to [`MAX_HEAD`] bytes, for the event.
pub(crate) fn head_of(message: &[u8]) -> Vec<u8> {
    let window = &message[..message.len().min(MAX_HEAD)];
    let end = window
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(window.len(), |p| p + 4);
    window[..end].to_vec()
}

/// What one attempt came to, for its webhook event.
pub(crate) struct Attempted<'a> {
    pub item: &'a QueuedMessage,
    /// The last server tried, if any.
    pub server: &'a str,
    /// The message's header, empty when it couldn't be read.
    pub head: &'a [u8],
    pub outcome: &'a Outcome,
    /// Given up on after too long in the queue.
    pub expired: bool,
    /// When it will be tried again, for a deferral.
    pub next_attempt: Option<i64>,
}

impl Attempted<'_> {
    /// The event, the status in the post and the reply.
    fn event(&self) -> (&'static str, &'static str, &str) {
        match self.outcome {
            Outcome::Delivered(r) => (EVENT_DELIVERED, "delivered", r),
            Outcome::Permanent(r) => (EVENT_BOUNCED, "bounced", r),
            Outcome::Temporary(r) if self.expired => (EVENT_BOUNCED, "bounced", r),
            Outcome::Temporary(r) => (EVENT_DEFERRED, "deferred", r),
        }
    }
}

fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// The JSON body of the event for `account`.
pub(crate) fn payload(a: &Attempted<'_>, account: &str) -> String {
    let (event, status, reply) = a.event();
    let mut delivery = json!({
        "status": status,
        "remote_host": a.server,
        "reply": clip(reply.trim(), MAX_REPLY),
        // This attempt counts.
        "attempts": a.item.attempts + 1,
        "queued_at": a.item.created_at,
    });
    match event {
        EVENT_DEFERRED => delivery["next_attempt_at"] = json!(a.next_attempt),
        EVENT_BOUNCED => {
            delivery["permanent"] = json!(matches!(a.outcome, Outcome::Permanent(_)));
            delivery["gave_up"] = json!(a.expired);
        }
        _ => {}
    }
    let mut message = json!({ "message_id": Value::Null, "subject": Value::Null });
    if let Some(m) = MessageParser::default().parse_headers(a.head) {
        message["message_id"] = json!(m.message_id());
        message["subject"] = json!(m.subject().map(|s| clip(s, MAX_SUBJECT)));
    }
    json!({
        "event": event,
        "id": webhook_event_id(),
        "created_at": now(),
        "account": account,
        "envelope": { "from": a.item.sender, "to": a.item.recipient },
        "message": message,
        "delivery": delivery,
    })
    .to_string()
}

/// Queues the attempt's event for each of the sending account's webhooks
/// that asked for it. Whatever goes wrong here, the mail itself is done.
pub(crate) async fn queue(ctx: &QueueContext, a: Attempted<'_>) {
    // Bounces have no sender, and nobody to tell.
    if a.item.sender.is_empty() {
        return;
    }
    let sender = a.item.sender.clone();
    let event = a.event().0;
    let found = ctx
        .store
        .run(
            move |s| -> rexmail_store::Result<Option<(String, Vec<i64>)>> {
                let Some(account) = s.owner_of(&sender)? else {
                    return Ok(None);
                };
                let hooks: Vec<i64> = s
                    .webhook_targets_for(account, event)?
                    .into_iter()
                    .map(|t| t.id)
                    .collect();
                if hooks.is_empty() {
                    return Ok(None);
                }
                Ok(Some((s.account_address(account)?, hooks)))
            },
        )
        .await;
    let (account, hooks) = match found {
        Ok(Some(f)) => f,
        Ok(None) => return,
        Err(e) => {
            warn!(id = a.item.id, "can't read webhooks for sent mail: {e}");
            return;
        }
    };
    let body = payload(&a, &account);
    let queued = ctx
        .store
        .run(move |s| {
            let mut queued = false;
            for id in hooks {
                match s.queue_webhook(id, event, &body) {
                    Ok(true) => queued = true,
                    Ok(false) => warn!(
                        account,
                        webhook = id,
                        "webhook has too much waiting, skipped"
                    ),
                    Err(e) => warn!(account, webhook = id, "can't queue webhook: {e}"),
                }
            }
            queued
        })
        .await;
    if queued && let Some(wake) = &ctx.webhook_wake {
        wake.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(attempts: u32) -> QueuedMessage {
        QueuedMessage {
            id: 7,
            sender: "ana@example.com".into(),
            recipient: "bob@example.org".into(),
            blob: "b".into(),
            attempts,
            next_attempt: 0,
            last_error: None,
            created_at: 1_700_000_000,
        }
    }

    const HEAD: &[u8] = b"From: ana@example.com\r\nSubject: =?utf-8?q?Caf=C3=A9?=\r\n\
Message-ID: <m1@example.com>\r\n\r\nbody text\r\n";

    fn parsed(a: &Attempted<'_>) -> Value {
        serde_json::from_str(&payload(a, "ana@example.com")).unwrap()
    }

    #[test]
    fn the_header_is_cut_where_it_ends() {
        assert!(head_of(HEAD).ends_with(b"<m1@example.com>\r\n\r\n"));
        let big = vec![b'a'; MAX_HEAD * 2];
        assert_eq!(head_of(&big).len(), MAX_HEAD);
    }

    #[test]
    fn delivered_mail() {
        let it = item(0);
        let head = head_of(HEAD);
        let o = Outcome::Delivered("250 2.0.0 Ok: queued as 1234".into());
        let v = parsed(&Attempted {
            item: &it,
            server: "mx.example.org",
            head: &head,
            outcome: &o,
            expired: false,
            next_attempt: None,
        });
        assert_eq!(v["event"], EVENT_DELIVERED);
        assert!(v["id"].as_str().unwrap().starts_with("evt_"));
        assert_eq!(v["account"], "ana@example.com");
        assert_eq!(v["envelope"]["from"], "ana@example.com");
        assert_eq!(v["envelope"]["to"], "bob@example.org");
        assert_eq!(v["message"]["message_id"], "m1@example.com");
        assert_eq!(v["message"]["subject"], "Café");
        let d = &v["delivery"];
        assert_eq!(d["status"], "delivered");
        assert_eq!(d["remote_host"], "mx.example.org");
        assert_eq!(d["reply"], "250 2.0.0 Ok: queued as 1234");
        assert_eq!(d["attempts"], 1);
        assert_eq!(d["queued_at"], 1_700_000_000);
        assert!(d.get("next_attempt_at").is_none());
    }

    #[test]
    fn deferred_and_bounced_mail() {
        let it = item(2);
        let o = Outcome::Temporary("451 4.7.1 try later".into());
        let v = parsed(&Attempted {
            item: &it,
            server: "mx.example.org",
            head: b"",
            outcome: &o,
            expired: false,
            next_attempt: Some(1_700_003_600),
        });
        assert_eq!(v["event"], EVENT_DEFERRED);
        assert_eq!(v["delivery"]["attempts"], 3);
        assert_eq!(v["delivery"]["next_attempt_at"], 1_700_003_600);
        // No header read, so nothing about the message.
        assert_eq!(v["message"]["subject"], Value::Null);

        let v = parsed(&Attempted {
            item: &it,
            server: "mx.example.org",
            head: b"",
            outcome: &o,
            expired: true,
            next_attempt: None,
        });
        assert_eq!(v["event"], EVENT_BOUNCED);
        assert_eq!(v["delivery"]["gave_up"], true);
        assert_eq!(v["delivery"]["permanent"], false);

        let long = format!("550 5.1.1 {}", "x".repeat(10_000));
        let o = Outcome::Permanent(long);
        let v = parsed(&Attempted {
            item: &it,
            server: "",
            head: b"",
            outcome: &o,
            expired: false,
            next_attempt: None,
        });
        assert_eq!(v["event"], EVENT_BOUNCED);
        assert_eq!(v["delivery"]["permanent"], true);
        assert_eq!(v["delivery"]["gave_up"], false);
        assert_eq!(
            v["delivery"]["reply"].as_str().unwrap().len(),
            MAX_REPLY,
            "long replies are cut"
        );
    }
}

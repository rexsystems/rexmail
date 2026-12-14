//! Sending later: a message is checked when it is written, held in the
//! store, and sent through [`Delivery::submit`] once its time comes, with
//! the Date of that moment.

use crate::{Delivery, Route, SubmitError, local_recipient, route};
use mail_parser::MessageParser;
use rexmail_store::{NewScheduled, Store, normalize_address, now};
use std::sync::Arc;
use tracing::{info, warn};

/// How long to wait before trying again after a sending limit.
const RETRY_AFTER_LIMIT: i64 = 15 * 60;
/// How many times a message meets a sending limit before it waits for
/// its sender instead.
const MAX_ATTEMPTS: u32 = 12;

/// A message that will be sent later.
#[derive(Debug, Clone)]
pub struct Held {
    pub id: i64,
    pub send_at: i64,
    pub message_id: Option<String>,
}

/// The message without its Date header; one is added when it goes.
pub fn without_date(raw: &[u8]) -> Vec<u8> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 2)
        .unwrap_or(raw.len());
    let (head, body) = raw.split_at(end);
    let mut out = Vec::with_capacity(raw.len());
    let mut skipping = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        let folded = line.first().is_some_and(|b| *b == b' ' || *b == b'\t');
        if !folded {
            skipping = line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"date:");
        }
        if !skipping {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(body);
    out
}

/// The Received header names how mail came in; only these few are kept.
fn via_name(via: &str) -> &'static str {
    match via {
        "ESMTPSA" => "ESMTPSA",
        "JMAP" => "JMAP",
        _ => "HTTPSA",
    }
}

impl Delivery {
    /// Checks a message as [`Delivery::submit`] would, then holds it to
    /// send at `send_at`. Recipients on this server must exist now; the
    /// sending limit is checked when it goes.
    pub async fn schedule(
        self: &Arc<Self>,
        account_id: i64,
        rcpts: Vec<String>,
        message: Vec<u8>,
        via: &'static str,
        keep_sent: bool,
        send_at: i64,
    ) -> Result<Held, SubmitError> {
        if rcpts.is_empty() {
            return Err(SubmitError::NoRecipients);
        }
        if rcpts.len() > crate::MAX_RECIPIENTS {
            return Err(SubmitError::TooManyRecipients);
        }
        let this = self.clone();
        self.store
            .clone()
            .run(move |st: &Store| {
                rexmail_store::check_send_at(send_at, now())?;
                let mut checked: Vec<String> = Vec::with_capacity(rcpts.len());
                for r in &rcpts {
                    let addr = normalize_address(r)
                        .map_err(|_| SubmitError::BadAddress(r.trim().to_owned()))?;
                    match route(st, &addr)? {
                        Route::Local(id) => {
                            local_recipient(st, &addr, id)?;
                        }
                        Route::NoSuchUser => return Err(SubmitError::NoSuchUser(addr)),
                        Route::Remote => {}
                    }
                    if !checked.contains(&addr) {
                        checked.push(addr);
                    }
                }
                let p = this.prepare(st, account_id, without_date(&message), account_id as u64)?;
                let held = without_date(&p.message);
                let subject = MessageParser::default()
                    .parse_headers(&held)
                    .and_then(|m| m.root().subject().map(str::to_owned))
                    .unwrap_or_default();
                let blob = st.put_blob(&held)?;
                let id = st.schedule_message(&NewScheduled {
                    account_id,
                    rcpts: &checked,
                    blob: &blob,
                    size: held.len() as u32,
                    subject: &subject,
                    send_at,
                    keep_sent,
                    via,
                })?;
                info!(account_id, id, send_at, "message held to send later");
                Ok(Held {
                    id,
                    send_at,
                    message_id: p.message_id,
                })
            })
            .await
    }

    /// Sends whatever held mail is due. Returns how many went.
    pub async fn send_due(self: &Arc<Self>) -> usize {
        let due = match self.store.run(|st| st.claim_due(now(), 20)).await {
            Ok(d) => d,
            Err(e) => {
                warn!("cannot read held mail: {e}");
                return 0;
            }
        };
        let mut sent = 0;
        for m in due {
            let raw = match self.store.read_blob(&m.blob) {
                Ok(r) => r,
                Err(e) => {
                    let _ = self
                        .store
                        .scheduled_failed(m.id, &format!("the message is missing: {e}"));
                    continue;
                }
            };
            let res = self
                .submit(
                    m.account_id,
                    m.rcpts.clone(),
                    raw,
                    via_name(&m.via),
                    m.keep_sent,
                )
                .await;
            let done = match res {
                Ok(_) => {
                    sent += 1;
                    info!(account_id = m.account_id, id = m.id, "held message sent");
                    self.store.scheduled_sent(m.id)
                }
                Err(SubmitError::SendLimit(hit)) if m.attempts < MAX_ATTEMPTS => self
                    .store
                    .scheduled_retry(m.id, now() + RETRY_AFTER_LIMIT, &hit.to_string()),
                Err(SubmitError::ScanFailed) if m.attempts < MAX_ATTEMPTS => {
                    self.store.scheduled_retry(
                        m.id,
                        now() + RETRY_AFTER_LIMIT,
                        &SubmitError::ScanFailed.to_string(),
                    )
                }
                Err(e) => {
                    warn!(
                        account_id = m.account_id,
                        id = m.id,
                        "held message not sent: {e}"
                    );
                    self.store.scheduled_failed(m.id, &e.to_string())
                }
            };
            if let Err(e) = done {
                warn!(id = m.id, "cannot record held mail: {e}");
            }
        }
        sent
    }

    /// Brings back snoozed mail whose time has come. Returns how many
    /// messages came back.
    pub async fn wake_snoozed(&self) -> usize {
        let mut woken = 0;
        loop {
            match self.store.run(|st| st.wake_snoozed(now(), 200)).await {
                Ok(n) => {
                    woken += n;
                    if n < 200 {
                        break;
                    }
                }
                Err(e) => {
                    warn!("cannot bring back snoozed mail: {e}");
                    break;
                }
            }
        }
        if woken > 0 {
            info!("{woken} snoozed message(s) came back");
        }
        woken
    }

    /// Sends held mail as it falls due, and brings back snoozed mail, for
    /// as long as the server runs.
    pub async fn send_later_loop(self: Arc<Self>) {
        match self.store.run(|st| st.scheduled_interrupted()).await {
            Ok(n) if n > 0 => warn!("{n} held message(s) were being sent when the server stopped"),
            Ok(_) => {}
            Err(e) => warn!("cannot check held mail: {e}"),
        }
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
        loop {
            tick.tick().await;
            while self.send_due().await == 20 {}
            self.wake_snoozed().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_is_taken_out_of_the_header_only() {
        let m = b"From: a@example.com\r\nDate: Mon, 1 Jan 2024\r\n 00:00:00 +0000\r\nSubject: x\r\n\r\nDate: stays\r\n";
        assert_eq!(
            without_date(m),
            b"From: a@example.com\r\nSubject: x\r\n\r\nDate: stays\r\n".to_vec()
        );
    }

    #[tokio::test]
    async fn snoozed_mail_comes_back_when_due() {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("ana@example.com", "x").unwrap().id;
        let inbox = st.mailbox(a, "INBOX").unwrap().unwrap();
        let blob = st.put_blob(b"Subject: hi\r\n\r\nbody\r\n").unwrap();
        let soon = st
            .append(inbox.id, &blob, 21, 1000, &["\\Seen".into()])
            .unwrap();
        let later = st.append(inbox.id, &blob, 21, 1000, &[]).unwrap();
        let dl = Delivery::new(st.clone(), "mail.example.com");
        st.snooze(a, inbox.id, &[soon], now() + 1).unwrap();
        st.snooze(a, inbox.id, &[later], now() + 3600).unwrap();
        assert_eq!(dl.wake_snoozed().await, 0);
        tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
        assert_eq!(dl.wake_snoozed().await, 1);
        let back = st.messages(inbox.id).unwrap();
        assert_eq!(back.len(), 1);
        assert!(back[0].flags.is_empty(), "back unread");
        let snoozed = st.snooze_folder(a).unwrap();
        assert_eq!(st.messages(snoozed.id).unwrap().len(), 1);
    }
}

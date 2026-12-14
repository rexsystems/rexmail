//! Mailing lists: the messages a list sends and the runner that sends a
//! post's messages a few at a time.
//!
//! Each subscriber gets a message of their own, so its unsubscribe link
//! is theirs: `List-Unsubscribe` with an https link (RFC 8058 one-click)
//! and a mailto address, `List-Id` and `Precedence: bulk`. Messages are
//! sent from the list address, signed for its domain, and go through
//! `finish` like any other mail, so local subscribers get theirs at once
//! and the rest go on the queue. Posts go out at most `per_minute` a
//! minute and `max_per_hour` an hour for each list; list mail doesn't
//! count toward the owner's own sending limits.

use crate::{Delivery, Recipient, Route, Source, local_recipient, route};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rexmail_store::{MailingList, Store, TokenPurpose, domain_of, now, time::rfc5322};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tracing::{info, warn};

/// How fast and how much lists send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListLimits {
    pub per_minute: u32,
    pub max_per_hour: u32,
    pub max_subscribers: u32,
    pub max_per_account: u32,
}

impl Default for ListLimits {
    fn default() -> Self {
        ListLimits {
            per_minute: 60,
            max_per_hour: 1000,
            max_subscribers: 10_000,
            max_per_account: 5,
        }
    }
}

/// What a post says.
#[derive(Debug, Clone, Copy)]
pub struct Post<'a> {
    pub subject: &'a str,
    pub text: &'a str,
    /// HTML besides the text, if any.
    pub html: Option<&'a str>,
}

/// A header value as is when it is plain ASCII, or as an RFC 2047
/// encoded word.
fn encoded(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    if s.is_ascii() {
        s
    } else {
        format!("=?UTF-8?B?{}?=", STANDARD.encode(s.as_bytes()))
    }
}

/// A display name, quoted when it needs to be.
fn display_name(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    if !s.is_ascii() {
        return encoded(&s);
    }
    format!("\"{}\"", s.replace(['\\', '"'], ""))
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Base64 in lines of 76.
fn base64_lines(data: &[u8]) -> String {
    let b = STANDARD.encode(data);
    let mut out = String::with_capacity(b.len() + b.len() / 38);
    for chunk in b.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push_str("\r\n");
    }
    out
}

/// The `List-Id` value: the name and the address with `@` as a dot.
pub fn list_id(list: &MailingList) -> String {
    let id = list.address.replace('@', ".");
    let name = if list.name.is_empty() {
        &list.address
    } else {
        &list.name
    };
    format!("{} <{id}>", display_name(name))
}

/// The text and HTML footers: the list's own text and the unsubscribe
/// link.
fn footers(list: &MailingList, unsubscribe: &str) -> (String, String) {
    let mut text = String::from("\r\n\r\n-- \r\n");
    let mut html = String::from(
        "<hr style=\"margin-top:2em;border:none;border-top:1px solid #ddd\">\
         <p style=\"color:#666;font-size:12px\">",
    );
    if !list.footer.is_empty() {
        text.push_str(&list.footer.replace('\n', "\r\n"));
        text.push_str("\r\n");
        html.push_str(&html_escape(&list.footer).replace('\n', "<br>"));
        html.push_str("<br>");
    }
    text.push_str(&format!("Unsubscribe: {unsubscribe}\r\n"));
    html.push_str(&format!(
        "<a href=\"{}\">Unsubscribe</a></p>",
        html_escape(unsubscribe)
    ));
    (text, html)
}

/// The body of a list message, with its content headers.
fn body(post: &Post<'_>, text_footer: &str, html_footer: &str, boundary: &str) -> String {
    let text = format!(
        "{}{text_footer}",
        post.text.replace("\r\n", "\n").replace('\n', "\r\n")
    );
    let text_part = format!(
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
        base64_lines(text.as_bytes())
    );
    match post.html.filter(|h| !h.trim().is_empty()) {
        None => text_part,
        Some(h) => {
            let lower = h.to_ascii_lowercase();
            let html = match lower.rfind("</body>") {
                Some(i) => format!("{}{html_footer}{}", &h[..i], &h[i..]),
                None => format!("{h}{html_footer}"),
            };
            format!(
                "Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n\
                 --{boundary}\r\n{text_part}--{boundary}\r\n\
                 Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n\
                 {}--{boundary}--\r\n",
                base64_lines(html.as_bytes())
            )
        }
    }
}

impl Delivery {
    /// The https unsubscribe link for a subscriber.
    pub fn list_unsubscribe_url(&self, token: &str) -> String {
        format!("{}/lists/unsubscribe?t={token}", self.public_url)
    }

    /// One message of a post, for one subscriber.
    pub fn list_message(
        &self,
        list: &MailingList,
        to: &str,
        post: &Post<'_>,
        unsubscribe_url: &str,
        unsubscribe_mailto: &str,
        tag: u64,
    ) -> Vec<u8> {
        let from_name = if list.from_name.is_empty() {
            &list.name
        } else {
            &list.from_name
        };
        let from = if from_name.is_empty() {
            format!("<{}>", list.address)
        } else {
            format!("{} <{}>", display_name(from_name), list.address)
        };
        let (text_footer, html_footer) = footers(list, unsubscribe_url);
        let boundary = format!("=_rexmail_{:x}_{tag:x}", now());
        format!(
            "From: {from}\r\nTo: <{to}>\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: {}\r\n\
             MIME-Version: 1.0\r\nList-Id: {}\r\n\
             List-Unsubscribe: <{unsubscribe_url}>, <mailto:{unsubscribe_mailto}>\r\n\
             List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\nPrecedence: bulk\r\n{}",
            encoded(post.subject),
            rfc5322(now()),
            self.message_id(tag),
            list_id(list),
            body(post, &text_footer, &html_footer, &boundary),
        )
        .into_bytes()
    }

    /// Sends one message from a list through the usual path: stored for
    /// a subscriber here, signed and queued for one elsewhere. List mail
    /// isn't counted toward anyone's own sending limits.
    pub fn send_from_list(
        &self,
        st: &Store,
        list: &MailingList,
        to: &str,
        message: &[u8],
    ) -> rexmail_store::Result<bool> {
        let rcpt = match route(st, to)? {
            Route::Local(id) => local_recipient(st, to, id)?,
            Route::NoSuchUser => return Ok(false),
            Route::Remote => Recipient::Remote(to.to_owned()),
        };
        let received = self.received("localhost", "HTTPSA", list.id as u64);
        self.finish(
            st,
            &list.address,
            &[rcpt],
            &received,
            message,
            Some(domain_of(&list.address)),
            None,
            Source::default(),
        )?;
        Ok(true)
    }

    /// Asks a new subscriber to confirm, with a link only they have.
    pub fn send_list_confirmation(
        &self,
        st: &Store,
        list: &MailingList,
        subscriber_id: i64,
        to: &str,
    ) -> rexmail_store::Result<()> {
        let token = st.list_token(subscriber_id, TokenPurpose::Confirm)?;
        let url = format!("{}/lists/confirm?t={token}", self.public_url);
        let name = if list.name.is_empty() {
            &list.address
        } else {
            &list.name
        };
        let text = format!(
            "Someone, probably you, asked for {name} ({}) to be sent to this address.\r\n\r\n\
             To confirm, open this link:\r\n{url}\r\n\r\n\
             If it wasn't you, ignore this message: nothing more will come.\r\n",
            list.address
        );
        let msg = format!(
            "From: {} <{}>\r\nTo: <{to}>\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: {}\r\n\
             Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
            display_name(name),
            list.address,
            encoded(&format!("Confirm your subscription to {name}")),
            rfc5322(now()),
            self.message_id(subscriber_id as u64),
            base64_lines(text.as_bytes()),
        );
        self.send_from_list(st, list, to, msg.as_bytes())?;
        st.confirmation_sent(subscriber_id)
    }

    /// Sends the post's messages that are due, for every list sending one,
    /// within each list's pace: what it sent in the last minute and hour
    /// counts, so waking the runner early never sends faster. Returns how
    /// many went out. Blocking: it works on the store directly.
    pub fn run_lists_once(&self) -> rexmail_store::Result<usize> {
        self.run_lists_at(now())
    }

    /// `run_lists_once` as if it were `t`.
    pub fn run_lists_at(&self, t: i64) -> rexmail_store::Result<usize> {
        let limits = self.lists;
        let st = &self.store;
        let mut budget: HashMap<i64, u64> = HashMap::new();
        let mut sent = 0;
        for c in st.sending_campaigns()? {
            let Some(list) = st.mailing_list(c.list_id)? else {
                continue;
            };
            let left = match budget.get(&list.id) {
                Some(n) => *n,
                None => {
                    let minute = st.list_sent_since(list.id, t - 59)?;
                    let hour = st.list_sent_since(list.id, t - 3599)?;
                    u64::from(limits.per_minute)
                        .saturating_sub(minute)
                        .min(u64::from(limits.max_per_hour).saturating_sub(hour))
                }
            };
            let batch = st.campaign_batch(c.id, left as usize)?;
            let post = Post {
                subject: &c.subject,
                text: &c.body_text,
                html: Some(c.body_html.as_str()),
            };
            for (sub, to) in &batch {
                let token = st.list_token(*sub, TokenPurpose::Unsubscribe)?;
                let mailto = st.list_unsubscribe_address(&list.address, *sub)?;
                let url = self.list_unsubscribe_url(&token);
                let m = self.list_message(&list, to, &post, &url, &mailto, *sub as u64);
                match self.send_from_list(st, &list, to, &m) {
                    Ok(true) => sent += 1,
                    Ok(false) => warn!(list = list.address, "{to} has no mailbox here, skipped"),
                    Err(e) => warn!(list = list.address, "can't send to {to}: {e}"),
                }
                // Marked either way: one bad address mustn't stop a post.
                st.mark_list_sent(c.id, *sub, t)?;
            }
            budget.insert(list.id, left - batch.len() as u64);
            if st.finish_campaign_if_done(c.id)? {
                info!(list = list.address, campaign = c.id, "post sent");
            }
        }
        Ok(sent)
    }

    /// Sends list posts as their pace allows, for as long as the server
    /// runs.
    pub async fn list_loop(self: Arc<Self>) {
        loop {
            let this = self.clone();
            let r = tokio::task::spawn_blocking(move || this.run_lists_once()).await;
            match r {
                Ok(Err(e)) => warn!("list posts: {e}"),
                Err(e) => warn!("list posts: {e}"),
                Ok(Ok(_)) => {}
            }
            tokio::select! {
                _ = self.list_wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rexmail_store::{ListSettings, SubscriberStatus};

    fn setup(limits: ListLimits) -> (tempfile::TempDir, Delivery, MailingList) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("x.org").unwrap();
        let ann = st.create_account("ann@x.org", "x").unwrap().id;
        rexmail_mailauth::ensure_keys(&st, "x.org", 1_797_086_400).unwrap();
        let settings = ListSettings {
            name: "Ann's news".into(),
            footer: "You get this because you asked.".into(),
            ..Default::default()
        };
        let list = st.create_list(ann, "news@x.org", &settings, 5).unwrap();
        let dl = Delivery {
            public_url: "https://mail.x.org".into(),
            lists: limits,
            ..Delivery::new(st, "mail.x.org")
        };
        (dir, dl, list)
    }

    fn queued(dl: &Delivery) -> Vec<(String, String, String)> {
        dl.store
            .due(1000)
            .unwrap()
            .into_iter()
            .map(|q| {
                let m = String::from_utf8(dl.store.read_blob(&q.blob).unwrap()).unwrap();
                (q.sender, q.recipient, m)
            })
            .collect()
    }

    fn decoded_text(m: &str) -> String {
        let p = mail_parser::MessageParser::default()
            .parse(m.as_bytes())
            .unwrap();
        p.body_text(0).unwrap().into_owned()
    }

    #[test]
    fn each_subscriber_gets_their_own_signed_message() {
        let (_d, dl, list) = setup(ListLimits::default());
        let st = &dl.store;
        let subs: Vec<String> = ["a@y.org", "b@y.org"].map(String::from).to_vec();
        st.import_subscribers(list.id, &subs, 100).unwrap();
        let c = st
            .create_campaign(list.id, "Größere News", "Hello\nthere", "<p>Hi</p></body>")
            .unwrap();
        assert_eq!(dl.run_lists_once().unwrap(), 2);
        let q = queued(&dl);
        assert_eq!(q.len(), 2);
        let mut links = Vec::new();
        for (sender, to, m) in &q {
            assert_eq!(sender, "news@x.org", "bounces come back to the list");
            assert!(
                m.contains("DKIM-Signature:") && m.contains("d=x.org"),
                "{m}"
            );
            assert!(m.contains(&format!("To: <{to}>")));
            assert!(m.contains("From: \"Ann's news\" <news@x.org>"));
            assert!(m.contains("List-Id: \"Ann's news\" <news.x.org>"));
            assert!(m.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"));
            assert!(m.contains("Precedence: bulk"));
            assert!(m.contains("Subject: =?UTF-8?B?"));
            assert!(m.contains("multipart/alternative"));
            let lu = m
                .lines()
                .find(|l| l.starts_with("List-Unsubscribe: "))
                .unwrap();
            let url = lu.split('<').nth(1).unwrap().split('>').next().unwrap();
            assert!(url.starts_with("https://mail.x.org/lists/unsubscribe?t="));
            assert!(lu.contains("<mailto:news+unsub-"));
            let token = url.split("t=").nth(1).unwrap();
            let sub = st
                .check_list_token(token, TokenPurpose::Unsubscribe)
                .unwrap()
                .unwrap();
            assert_eq!(&st.subscriber(sub).unwrap().unwrap().address, to);
            let text = decoded_text(m);
            assert!(text.contains("Hello\r\nthere"), "{text}");
            assert!(text.contains("You get this because you asked."));
            assert!(text.contains(url), "the footer has their own link");
            links.push(url.to_owned());
        }
        assert_ne!(links[0], links[1]);
        let c = st.campaign(c.id).unwrap().unwrap();
        assert_eq!((c.status.as_str(), c.sent), ("sent", 2));
        // Nobody's own sending count moved.
        let ann = st.account_by_address("ann@x.org").unwrap().unwrap().id;
        assert_eq!(st.send_limit_check(ann, 0).unwrap(), None);
    }

    #[test]
    fn posts_go_out_at_the_lists_pace() {
        let limits = ListLimits {
            per_minute: 2,
            max_per_hour: 3,
            ..Default::default()
        };
        let (_d, dl, list) = setup(limits);
        let st = &dl.store;
        let subs: Vec<String> = (0..5).map(|i| format!("s{i}@y.org")).collect();
        st.import_subscribers(list.id, &subs, 100).unwrap();
        let c = st.create_campaign(list.id, "Hi", "Hello", "").unwrap();
        let t = now();
        assert_eq!(dl.run_lists_at(t).unwrap(), 2, "two a minute");
        assert_eq!(
            dl.run_lists_at(t + 10).unwrap(),
            0,
            "not again within the minute"
        );
        // A minute later one more, and then the hourly cap is reached.
        assert_eq!(dl.run_lists_at(t + 61).unwrap(), 1);
        assert_eq!(dl.run_lists_at(t + 130).unwrap(), 0, "three an hour");
        let c = st.campaign(c.id).unwrap().unwrap();
        assert_eq!((c.sent, c.status.as_str()), (3, "sending"));
        assert_eq!(queued(&dl).len(), 3);
        // An hour later the rest go.
        assert_eq!(dl.run_lists_at(t + 3700).unwrap(), 2);
        assert_eq!(st.campaign(c.id).unwrap().unwrap().status, "sent");
    }

    #[test]
    fn local_subscribers_get_mail_and_confirmations_link_back() {
        let (_d, dl, list) = setup(ListLimits::default());
        let st = &dl.store;
        let bob = st.create_account("bob@x.org", "x").unwrap().id;
        let out = st.request_subscription(list.id, "bob@x.org", 100).unwrap();
        let rexmail_store::SubscribeOutcome::Confirm(sub) = out else {
            panic!("{out:?}")
        };
        dl.send_list_confirmation(st, &list, sub, "bob@x.org")
            .unwrap();
        let inbox = st.mailbox(bob, "INBOX").unwrap().unwrap();
        let msgs = st.messages(inbox.id).unwrap();
        assert_eq!(msgs.len(), 1);
        let m = String::from_utf8(st.read_blob(&msgs[0].blob).unwrap()).unwrap();
        assert!(m.contains("Auto-Submitted: auto-generated"));
        let text = decoded_text(&m);
        let link = text
            .lines()
            .find(|l| l.starts_with("https://"))
            .unwrap()
            .trim();
        let token = link
            .strip_prefix("https://mail.x.org/lists/confirm?t=")
            .unwrap();
        assert_eq!(
            st.check_list_token(token, TokenPurpose::Confirm).unwrap(),
            Some(sub)
        );
        st.confirm_subscriber(sub).unwrap();
        assert_eq!(
            st.subscriber(sub).unwrap().unwrap().status,
            SubscriberStatus::Confirmed
        );
    }
}

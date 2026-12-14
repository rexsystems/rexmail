//! Webhooks: mail events posted as JSON to the addresses people set.
//!
//! When a message is filed for an account, each of the account's active
//! webhooks that asked for it gets a delivery queued in the store with the
//! whole JSON body. The outbound queue does the same for what happened to
//! mail the account sent.
//! [`Delivery::webhook_loop`] posts them, signed with the webhook's secret,
//! and tries again with growing waits for about a day.
//!
//! Only admins' webhooks may reach this machine or the local network: for
//! everyone else, every address a name points to must be public, checked
//! each time and pinned for the connection so the name can't change in
//! between. Redirects are never followed.

use crate::Delivery;
use hmac::{Hmac, KeyInit, Mac};
use mail_parser::{AddressList, MessageParser, MessagePart};
use rexmail_store::{SpamCheck, Store, WebhookJob, now, webhook_event_id as event_id};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tracing::{debug, info, warn};

pub use rexmail_store::{EVENT_BOUNCED, EVENT_DEFERRED, EVENT_DELIVERED, EVENT_RECEIVED};
/// The event sent by the panel's test button.
pub const EVENT_TEST: &str = "webhook.test";

/// Longest plain text put in a post, in bytes.
const MAX_TEXT: usize = 64 * 1024;
/// Longest HTML put in a post, in bytes.
const MAX_HTML: usize = 256 * 1024;
/// Most attachments listed in a post.
const MAX_ATTACHMENTS: usize = 50;
/// How long one post may take.
const TIMEOUT: Duration = Duration::from_secs(15);
/// How long looking a name up may take.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a worker holds a delivery while it posts it.
const LEASE: i64 = 120;
/// Deliveries posted at once.
const BATCH: usize = 16;
/// Waits before each new try, in seconds; past the last one the delivery
/// is dropped. About a day in all.
const RETRY_AFTER: [i64; 8] = [
    60,
    5 * 60,
    15 * 60,
    30 * 60,
    3600,
    3 * 3600,
    6 * 3600,
    12 * 3600,
];
/// Deliveries older than this are dropped, whatever their tries.
const MAX_AGE: i64 = 3 * 86400;

/// When to try a delivery again after it failed `tries` times before
/// (this one not counted); `None` gives up.
fn retry_at(tries: u32, created_at: i64, t: i64) -> Option<i64> {
    let wait = *RETRY_AFTER.get(tries as usize)?;
    let at = t + wait;
    (at - created_at <= MAX_AGE).then_some(at)
}

/// HMAC-SHA256 of `data` under `key`, in hex.
fn hmac_hex(key: &[u8], data: &[u8]) -> String {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    hex::encode(m.finalize().into_bytes())
}

/// The `X-Rexmail-Signature` header for a body sent at `t`:
/// `t=<unix time>,v1=<hex HMAC-SHA256 of "<t>.<body>" under the secret>`.
/// Receivers compute the same and compare, and refuse old times so a
/// caught post can't be sent to them again later.
pub fn signature(secret: &str, t: i64, body: &[u8]) -> String {
    let mut data = format!("{t}.").into_bytes();
    data.extend_from_slice(body);
    format!("t={t},v1={}", hmac_hex(secret.as_bytes(), &data))
}

/// True for addresses on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_broadcast()
                || a.is_documentation()
                || a.is_unspecified()
                || a.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18))
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = a.segments();
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x64 && s[1] == 0xff9b))
        }
    }
}

/// Where a webhook's posts go: its address with the IPs it may use.
/// Web Push uses the same rules for push services.
pub(crate) struct Target {
    pub(crate) url: reqwest::Url,
    /// The name and the addresses to pin it to; `None` for an IP address.
    pin: Option<(String, Vec<SocketAddr>)>,
}

impl Target {
    /// A client that only connects to the checked addresses and never
    /// follows a redirect.
    pub(crate) fn client(&self, user_agent: &str) -> Result<reqwest::Client, String> {
        self.client_with(TIMEOUT, user_agent)
    }

    /// [`Target::client`] with its own time limit for a whole request.
    pub(crate) fn client_with(
        &self,
        timeout: Duration,
        user_agent: &str,
    ) -> Result<reqwest::Client, String> {
        let mut b = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .connect_timeout(LOOKUP_TIMEOUT)
            .no_proxy()
            .user_agent(user_agent);
        if let Some((name, addrs)) = &self.pin {
            b = b.resolve_to_addrs(name, addrs);
        }
        b.build().map_err(|e| format!("can't make a client: {e}"))
    }
}

/// Checks a webhook's address and looks it up. Without `private_ok`, an
/// address that is (or whose name points) anywhere but the public
/// internet is refused.
pub(crate) async fn target(url: &str, private_ok: bool) -> Result<Target, String> {
    let url = reqwest::Url::parse(url).map_err(|e| format!("the address isn't valid: {e}"))?;
    match url.scheme() {
        "https" => {}
        "http" if private_ok => {}
        _ => return Err("the address must start with https://".into()),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the address can't have a user name or password in it".into());
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let (addrs, pin) = match url.host() {
        Some(url::Host::Ipv4(ip)) => (vec![SocketAddr::new(ip.into(), port)], None),
        Some(url::Host::Ipv6(ip)) => (vec![SocketAddr::new(ip.into(), port)], None),
        Some(url::Host::Domain(name)) => {
            let name = name.to_owned();
            let found: Vec<SocketAddr> = tokio::time::timeout(
                LOOKUP_TIMEOUT,
                tokio::net::lookup_host((name.as_str(), port)),
            )
            .await
            .map_err(|_| format!("looking up {name} took too long"))?
            .map_err(|e| format!("{name} couldn't be found: {e}"))?
            .collect();
            if found.is_empty() {
                return Err(format!("{name} has no addresses"));
            }
            (found.clone(), Some((name, found)))
        }
        None => return Err("the address has no server name".into()),
    };
    // Every address must be public: a name that also points inside the
    // network is refused, not just filtered.
    if !private_ok && addrs.iter().any(|a| !is_public(a.ip())) {
        return Err(format!(
            "{} points to a private or local address",
            url.host_str().unwrap_or_default()
        ));
    }
    Ok(Target { url, pin })
}

/// A client for one address, under the same rules as webhooks: without
/// `private_ok` only https:// and public addresses, the name pinned to
/// the addresses that were checked, no redirects and no proxy. Other
/// outgoing requests the server makes for people (like single sign-on)
/// use it too.
pub async fn safe_client(
    url: &str,
    private_ok: bool,
    timeout: Duration,
    user_agent: &str,
) -> Result<(reqwest::Client, reqwest::Url), String> {
    let t = target(url, private_ok).await?;
    let client = t.client_with(timeout, user_agent)?;
    Ok((client, t.url))
}

/// Reads an answer's body, refusing one longer than `max` bytes.
pub async fn read_limited(mut res: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    if res.content_length().is_some_and(|n| n > max as u64) {
        return Err("the answer is too large".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|e| format!("failed: {e}"))? {
        if body.len() + chunk.len() > max {
            return Err("the answer is too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Checks that a webhook's address can be used by its owner, for the
/// panel to say so before saving it.
pub async fn check_url(url: &str, private_ok: bool) -> Result<(), String> {
    target(url, private_ok)
        .await
        .map(|_| ())
        .map_err(admin_note)
}

/// Says who may use private addresses, when that is what went wrong.
fn admin_note(e: String) -> String {
    if e.contains("private or local") {
        format!("{e}; only an admin's webhooks may")
    } else {
        e
    }
}

/// Posts one event. `Ok` holds what the webhook answered, like
/// `HTTP 200`; `Err` why it didn't take it.
pub async fn post(
    url: &str,
    secret: &str,
    event: &str,
    delivery: &str,
    body: &str,
    private_ok: bool,
) -> Result<String, String> {
    let t = target(url, private_ok).await.map_err(admin_note)?;
    let client = t.client(concat!("rexmail-webhooks/", env!("CARGO_PKG_VERSION")))?;
    let res = client
        .post(t.url)
        .header("content-type", "application/json")
        .header("x-rexmail-event", event)
        .header("x-rexmail-delivery", delivery)
        .header(
            "x-rexmail-signature",
            signature(secret, now(), body.as_bytes()),
        )
        .body(body.to_owned())
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "timed out".to_owned()
            } else if e.is_connect() {
                "couldn't connect".to_owned()
            } else {
                format!("failed: {e}")
            }
        })?;
    let status = res.status();
    if status.is_success() {
        Ok(format!("HTTP {}", status.as_u16()))
    } else if status.is_redirection() {
        Err(format!(
            "HTTP {} (redirects aren't followed)",
            status.as_u16()
        ))
    } else {
        Err(format!("HTTP {}", status.as_u16()))
    }
}

/// Cuts `s` to at most `max` bytes on a character boundary.
fn cut(s: &str, max: usize) -> (&str, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

fn people(list: Option<&AddressList<'_>>) -> Value {
    Value::Array(
        list.map(|l| {
            l.mailboxes()
                .map(|m| {
                    json!({
                        "name": m.name().unwrap_or_default(),
                        "address": m.address().unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default(),
    )
}

fn part_type(p: &MessagePart<'_>) -> String {
    p.content_type()
        .map(|c| match c.subtype() {
            Some(s) => format!("{}/{}", c.ctype(), s),
            None => c.ctype().to_owned(),
        })
        .unwrap_or_else(|| "application/octet-stream".into())
        .to_ascii_lowercase()
}

/// What a `message.received` post says about a message.
pub struct Received<'a> {
    pub account: &'a str,
    pub mail_from: &'a str,
    pub folder: &'a str,
    pub junk: bool,
    pub spam_score: Option<f64>,
    pub message: &'a [u8],
    pub include_body: bool,
}

/// The JSON body of a `message.received` post.
pub fn received_payload(r: &Received<'_>) -> String {
    let mut v = json!({
        "event": EVENT_RECEIVED,
        "id": event_id(),
        "created_at": now(),
        "account": r.account,
        "folder": r.folder,
        "junk": r.junk,
        "spam_score": r.spam_score,
        "envelope": { "from": r.mail_from, "to": r.account },
        "message": { "size": r.message.len() },
    });
    let Some(parsed) = MessageParser::default().parse(r.message) else {
        return v.to_string();
    };
    let msg = parsed.root();
    let m = &mut v["message"];
    m["message_id"] = json!(msg.message_id());
    m["subject"] = json!(msg.subject().unwrap_or_default());
    m["date"] = json!(msg.date().map(|d| d.to_timestamp()));
    m["from"] = people(msg.from().as_ref());
    m["to"] = people(msg.to().as_ref());
    m["cc"] = people(msg.cc().as_ref());
    m["reply_to"] = people(msg.reply_to().as_ref());
    m["in_reply_to"] = json!(msg.in_reply_to().and_then(|l| {
        l.iter()
            .next()
            .map(|s| s.trim_matches(['<', '>']).to_owned())
    }));
    let attachments: Vec<Value> = msg
        .attachments()
        .take(MAX_ATTACHMENTS)
        .map(|p| {
            json!({
                "filename": p.attachment_name().unwrap_or("attachment"),
                "content_type": part_type(&p),
                "size": p.decoded().len(),
                "inline": p.is_inline(),
            })
        })
        .collect();
    m["attachments"] = Value::Array(attachments);
    if r.include_body {
        let text = msg.body_text(0);
        let (t, t_cut) = cut(text.as_deref().unwrap_or_default(), MAX_TEXT);
        m["text"] = json!(text.as_ref().map(|_| t));
        m["text_truncated"] = json!(t_cut);
        // An HTML part only, not the HTML mail-parser makes from text.
        let html = msg
            .html_body()
            .next()
            .is_some_and(|p| p.is_content_type("text", "html"))
            .then(|| msg.body_html(0))
            .flatten();
        let (h, h_cut) = cut(html.as_deref().unwrap_or_default(), MAX_HTML);
        m["html"] = json!(html.as_ref().map(|_| h));
        m["html_truncated"] = json!(h_cut);
    }
    v.to_string()
}

impl Delivery {
    /// Queues a post to each of the account's webhooks that wants this
    /// message. Whatever goes wrong here, the message is already kept.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn queue_webhooks(
        &self,
        st: &Store,
        account_id: i64,
        account: &str,
        mail_from: &str,
        folder: &str,
        junk: bool,
        spam: Option<&SpamCheck>,
        message: &[u8],
    ) {
        let targets = match st.webhook_targets(account_id, junk) {
            Ok(t) => t,
            Err(e) => {
                warn!(account, "can't read webhooks: {e}");
                return;
            }
        };
        if targets.is_empty() {
            return;
        }
        let mut bodies: [Option<String>; 2] = [None, None];
        let mut queued = false;
        for t in targets {
            let body = bodies[usize::from(t.include_body)].get_or_insert_with(|| {
                received_payload(&Received {
                    account,
                    mail_from,
                    folder,
                    junk,
                    spam_score: spam.map(|s| s.score),
                    message,
                    include_body: t.include_body,
                })
            });
            match st.queue_webhook(t.id, EVENT_RECEIVED, body) {
                Ok(true) => queued = true,
                Ok(false) => warn!(
                    account,
                    webhook = t.id,
                    "webhook has too much waiting, skipped"
                ),
                Err(e) => warn!(account, webhook = t.id, "can't queue webhook: {e}"),
            }
        }
        if queued {
            self.webhook_wake.notify_one();
        }
    }

    /// Posts the deliveries that are due, all at once, and records how
    /// each went. Returns how many it tried.
    pub async fn run_webhooks_once(&self) -> rexmail_store::Result<usize> {
        let jobs = self
            .store
            .run(|st| {
                let jobs = st.due_webhook_jobs(BATCH)?;
                let until = now() + LEASE;
                for j in &jobs {
                    st.lease_webhook_job(j.id, until)?;
                }
                Ok::<_, rexmail_store::StoreError>(jobs)
            })
            .await?;
        let n = jobs.len();
        let mut set = tokio::task::JoinSet::new();
        for job in jobs {
            set.spawn(async move {
                let r = post(
                    &job.url,
                    &job.secret,
                    &job.event,
                    &format!("whd_{}", job.id),
                    &job.payload,
                    job.owner_is_admin,
                )
                .await;
                (job, r)
            });
        }
        while let Some(done) = set.join_next().await {
            let Ok((job, r)) = done else { continue };
            let WebhookJob {
                id,
                webhook_id,
                tries,
                created_at,
                account_id,
                ..
            } = job;
            let recorded = self
                .store
                .run(move |st| match r {
                    Ok(status) => {
                        debug!(webhook = webhook_id, "webhook took delivery {id}");
                        st.webhook_job_done(id, webhook_id, &status)
                    }
                    Err(error) => {
                        let again = retry_at(tries, created_at, now());
                        match again {
                            Some(_) => info!(
                                account_id,
                                webhook = webhook_id,
                                "webhook delivery {id} failed ({error}), will try again"
                            ),
                            None => warn!(
                                account_id,
                                webhook = webhook_id,
                                "webhook delivery {id} failed ({error}), given up"
                            ),
                        }
                        st.webhook_job_failed(id, webhook_id, &error, again)
                    }
                })
                .await;
            if let Err(e) = recorded {
                warn!("can't record a webhook delivery: {e}");
            }
        }
        Ok(n)
    }

    /// Posts webhook deliveries as they come due, for as long as the
    /// server runs.
    pub async fn webhook_loop(self: Arc<Self>) {
        loop {
            match self.run_webhooks_once().await {
                Ok(n) if n > 0 => continue,
                Ok(_) => {}
                Err(e) => warn!("webhook deliveries: {e}"),
            }
            let next = self
                .store
                .run(|st| st.next_webhook_job())
                .await
                .ok()
                .flatten();
            let wait = next.map_or(60, |t| (t - now()).clamp(1, 60));
            tokio::select! {
                _ = self.webhook_wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(wait as u64)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rexmail_store::{Role, WebhookSettings};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::mpsc,
    };

    #[test]
    fn hmac_matches_the_known_answer() {
        // RFC 4231 test case 2.
        assert_eq!(
            hmac_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let s = signature("Jefe", 1700000000, b"{}");
        assert_eq!(
            s,
            format!("t=1700000000,v1={}", hmac_hex(b"Jefe", b"1700000000.{}"))
        );
    }

    #[test]
    fn retries_grow_and_end() {
        let t = 1_000_000;
        assert_eq!(retry_at(0, t, t), Some(t + 60));
        assert_eq!(retry_at(4, t, t), Some(t + 3600));
        assert_eq!(retry_at(RETRY_AFTER.len() as u32, t, t), None);
        // Too old to try again, whatever the count.
        assert_eq!(retry_at(1, t - MAX_AGE, t), None);
    }

    #[test]
    fn private_addresses_are_spotted() {
        for ip in [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("fd00::1".parse().unwrap()),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("::ffff:10.0.0.1".parse().unwrap()),
        ] {
            assert!(!is_public(ip), "{ip}");
        }
        for ip in [
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V6("2606:4700::1111".parse().unwrap()),
        ] {
            assert!(is_public(ip), "{ip}");
        }
    }

    #[tokio::test]
    async fn private_targets_need_an_admin() {
        let e = check_url("https://127.0.0.1:9/x", false).await.unwrap_err();
        assert!(e.contains("private or local"), "{e}");
        let e = check_url("https://localhost:9/x", false).await.unwrap_err();
        assert!(e.contains("private or local"), "{e}");
        assert!(check_url("http://127.0.0.1:9/x", false).await.is_err());
        check_url("http://127.0.0.1:9/x", true).await.unwrap();
        check_url("https://[::1]:9/x", true).await.unwrap();
        assert!(check_url("https://u:p@127.0.0.1/", true).await.is_err());
    }

    const MAIL: &[u8] = b"From: Ana <ana@example.org>\r\nTo: bob@example.com\r\n\
Subject: Hello there\r\nMessage-ID: <m1@example.org>\r\nDate: Tue, 14 Nov 2023 22:13:20 +0000\r\n\
MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\
Content-Type: text/plain\r\n\r\nHi Bob\r\n--b\r\nContent-Type: application/pdf; name=a.pdf\r\n\
Content-Disposition: attachment; filename=a.pdf\r\n\r\n%PDF-1\r\n--b--\r\n";

    #[test]
    fn payload_describes_the_message() {
        let body = received_payload(&Received {
            account: "bob@example.com",
            mail_from: "ana@example.org",
            folder: "INBOX",
            junk: false,
            spam_score: Some(1.5),
            message: MAIL,
            include_body: true,
        });
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["event"], EVENT_RECEIVED);
        assert!(v["id"].as_str().unwrap().starts_with("evt_"));
        assert_eq!(v["envelope"]["from"], "ana@example.org");
        assert_eq!(v["spam_score"], 1.5);
        let m = &v["message"];
        assert_eq!(m["subject"], "Hello there");
        assert_eq!(m["message_id"], "m1@example.org");
        assert_eq!(m["date"], 1700000000);
        assert_eq!(m["from"][0]["name"], "Ana");
        assert_eq!(m["from"][0]["address"], "ana@example.org");
        assert_eq!(m["to"][0]["address"], "bob@example.com");
        assert_eq!(m["text"].as_str().unwrap().trim(), "Hi Bob");
        assert_eq!(m["html"], Value::Null);
        assert_eq!(m["attachments"][0]["filename"], "a.pdf");
        assert_eq!(m["attachments"][0]["content_type"], "application/pdf");
        assert_eq!(m["size"], MAIL.len());

        let short = received_payload(&Received {
            include_body: false,
            ..Received {
                account: "bob@example.com",
                mail_from: "",
                folder: "Junk",
                junk: true,
                spam_score: None,
                message: MAIL,
                include_body: true,
            }
        });
        let v: Value = serde_json::from_str(&short).unwrap();
        assert!(v["message"].get("text").is_none());
        assert!(v["message"].get("html").is_none());
        assert_eq!(v["junk"], true);
    }

    #[test]
    fn long_bodies_are_cut_on_a_character() {
        let s = "é".repeat(MAX_TEXT);
        let (c, cut_off) = cut(&s, MAX_TEXT);
        assert!(cut_off && c.len() <= MAX_TEXT && c.chars().all(|ch| ch == 'é'));
        assert_eq!(cut("short", 10), ("short", false));
    }

    /// A one-request-at-a-time HTTP server answering `status`, sending
    /// each request it gets down the channel.
    async fn receiver(status: u16) -> (String, mpsc::UnboundedReceiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", l.local_addr().unwrap());
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break;
                        }
                    }
                }
                tx.send(String::from_utf8_lossy(&buf).into_owned()).ok();
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
                s.write_all(reply.as_bytes()).await.ok();
            }
        });
        (url, rx)
    }

    fn setup(role: Role) -> (tempfile::TempDir, Arc<Delivery>, i64) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let b = st.create_account("bob@example.com", "x").unwrap().id;
        st.set_role(b, role).unwrap();
        (dir, Arc::new(Delivery::new(st, "mail.example.com")), b)
    }

    fn hook(dl: &Delivery, account: i64, url: &str) -> i64 {
        dl.store
            .add_webhook(
                account,
                &WebhookSettings {
                    url: url.into(),
                    ..WebhookSettings::default()
                },
                "whsec_test",
            )
            .unwrap()
            .id
    }

    fn deliver(dl: &Delivery, account: i64) {
        dl.deliver(
            &dl.store,
            "ana@example.org",
            &[crate::Recipient::Local(account)],
            MAIL,
            MAIL,
            None,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn new_mail_is_posted_and_signed() {
        let (_d, dl, bob) = setup(Role::Admin);
        let (url, mut rx) = receiver(200).await;
        let id = hook(&dl, bob, &url);
        deliver(&dl, bob);
        assert_eq!(dl.run_webhooks_once().await.unwrap(), 1);
        let req = rx.recv().await.unwrap();
        let (head, body) = req.split_once("\r\n\r\n").unwrap();
        let head = head.to_ascii_lowercase();
        assert!(head.starts_with("post /hook http/1.1"));
        assert!(head.contains("x-rexmail-event: message.received"));
        let sig = head
            .lines()
            .find_map(|l| l.strip_prefix("x-rexmail-signature: "))
            .unwrap();
        let t: i64 = sig
            .split(',')
            .next()
            .unwrap()
            .trim_start_matches("t=")
            .parse()
            .unwrap();
        assert_eq!(sig, signature("whsec_test", t, body.as_bytes()));
        let v: Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["account"], "bob@example.com");
        assert_eq!(v["folder"], "INBOX");
        assert_eq!(v["message"]["subject"], "Hello there");

        let w = dl.store.webhook(bob, id).unwrap().unwrap();
        assert_eq!((w.last_ok, w.pending), (Some(true), 0));
        assert_eq!(w.last_status, "HTTP 200");
        assert_eq!(dl.run_webhooks_once().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn failures_are_tried_again_later() {
        let (_d, dl, bob) = setup(Role::Admin);
        let (url, mut rx) = receiver(503).await;
        let id = hook(&dl, bob, &url);
        deliver(&dl, bob);
        assert_eq!(dl.run_webhooks_once().await.unwrap(), 1);
        rx.recv().await.unwrap();
        let w = dl.store.webhook(bob, id).unwrap().unwrap();
        assert_eq!((w.last_ok, w.pending), (Some(false), 1));
        assert_eq!(w.last_status, "HTTP 503");
        // Waiting now, not due again at once.
        assert_eq!(dl.run_webhooks_once().await.unwrap(), 0);
        assert!(dl.store.next_webhook_job().unwrap().unwrap() > now() + 30);
    }

    #[tokio::test]
    async fn people_cant_reach_the_local_network() {
        let (_d, dl, bob) = setup(Role::User);
        let (url, mut rx) = receiver(200).await;
        let https = url.replace("http://", "https://");
        let id = hook(&dl, bob, &https);
        deliver(&dl, bob);
        assert_eq!(dl.run_webhooks_once().await.unwrap(), 1);
        let w = dl.store.webhook(bob, id).unwrap().unwrap();
        assert_eq!(w.last_ok, Some(false));
        assert!(
            w.last_status.contains("private or local"),
            "{}",
            w.last_status
        );
        assert!(rx.try_recv().is_err(), "nothing reached the server");
    }

    #[tokio::test]
    async fn junk_goes_only_where_asked() {
        let (_d, dl, bob) = setup(Role::Admin);
        let plain = hook(&dl, bob, "http://127.0.0.1:9/a");
        let wants_junk = dl
            .store
            .add_webhook(
                bob,
                &WebhookSettings {
                    url: "http://127.0.0.1:9/b".into(),
                    include_junk: true,
                    include_body: false,
                    ..WebhookSettings::default()
                },
                "s",
            )
            .unwrap()
            .id;
        // Between the default Junk and quarantine scores.
        let check = SpamCheck {
            score: 8.0,
            sender: "spam@example.org".into(),
            mail_from: "spam@example.org".into(),
            subject: "Hello there".into(),
        };
        dl.deliver(
            &dl.store,
            "spam@example.org",
            &[crate::Recipient::Local(bob)],
            MAIL,
            MAIL,
            Some(&check),
        )
        .unwrap();
        let junk = dl.store.mailbox(bob, "Junk").unwrap().unwrap();
        assert_eq!(dl.store.messages(junk.id).unwrap().len(), 1);
        assert_eq!(dl.store.webhook(bob, plain).unwrap().unwrap().pending, 0);
        assert_eq!(
            dl.store.webhook(bob, wants_junk).unwrap().unwrap().pending,
            1
        );
        let job = dl.store.due_webhook_jobs(5).unwrap().remove(0);
        let v: Value = serde_json::from_str(&job.payload).unwrap();
        assert_eq!(
            (v["folder"].as_str(), v["junk"].as_bool()),
            (Some("Junk"), Some(true))
        );
        assert_eq!(v["spam_score"], 8.0);
        assert!(v["message"].get("text").is_none());
    }

    #[tokio::test]
    async fn new_mail_goes_only_to_webhooks_that_want_it() {
        let (_d, dl, bob) = setup(Role::Admin);
        let (url, mut rx) = receiver(200).await;
        let sent_only = dl
            .store
            .add_webhook(
                bob,
                &WebhookSettings {
                    url: url.clone(),
                    events: vec![EVENT_DELIVERED.into(), EVENT_BOUNCED.into()],
                    ..WebhookSettings::default()
                },
                "whsec_test",
            )
            .unwrap()
            .id;
        deliver(&dl, bob);
        assert_eq!(
            dl.store.webhook(bob, sent_only).unwrap().unwrap().pending,
            0
        );
        assert_eq!(dl.run_webhooks_once().await.unwrap(), 0);

        // An event the outbound queue queued is posted like any other.
        let body = json!({ "event": EVENT_BOUNCED, "id": event_id() }).to_string();
        assert!(
            dl.store
                .queue_webhook(sent_only, EVENT_BOUNCED, &body)
                .unwrap()
        );
        assert_eq!(dl.run_webhooks_once().await.unwrap(), 1);
        let req = rx.recv().await.unwrap();
        let (head, got) = req.split_once("\r\n\r\n").unwrap();
        assert!(
            head.to_ascii_lowercase()
                .contains("x-rexmail-event: message.bounced")
        );
        assert_eq!(got, body);
        let w = dl.store.webhook(bob, sent_only).unwrap().unwrap();
        assert_eq!((w.last_ok, w.pending), (Some(true), 0));
    }
}

//! SMTP server for rexmail, written from scratch.
//!
//! One code path serves three listeners:
//! - port 25 ([`Mode::Inbound`]): mail from other servers, only for local
//!   recipients, never relays;
//! - port 587 ([`Mode::Submission`]): your mail clients and apps, STARTTLS and
//!   login required;
//! - port 465 ([`Mode::SubmissionTls`]): the same over implicit TLS.
//!
//! Mail for local recipients is stored at once; mail for other domains goes
//! into the outbound queue.

mod address;
mod forwarders;

pub use address::{Path, parse_path};

use rexmail_auth::{Authenticator, LoginResult, decode_b64_line, decode_sasl_plain};
use rexmail_delivery::{Delivery, Recipient, Route, Source, SubmitError};
use rexmail_store::{DeliveryStatus, Direction, ListTarget, LoggedDelivery, Store, domain_of, now};
use rexmail_tls::{MaybeTls, TlsAcceptor, read_line_limited};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tracing::{debug, info, warn};

/// Which listener a connection came in on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Inbound,
    Submission,
    SubmissionTls,
}

impl Mode {
    fn is_submission(self) -> bool {
        !matches!(self, Mode::Inbound)
    }

    /// The listener's name in the metrics.
    fn name(self) -> &'static str {
        match self {
            Mode::Inbound => "smtp",
            Mode::Submission => "submission",
            Mode::SubmissionTls => "submissions",
        }
    }
}

/// Shared state for all SMTP connections.
pub struct SmtpContext {
    pub store: Store,
    pub auth: Arc<Authenticator>,
    pub hostname: String,
    pub tls: Option<TlsAcceptor>,
    pub max_message_size: usize,
    pub max_recipients: usize,
    pub timeout: Duration,
    /// Most connections handled at once per listener.
    pub max_connections: usize,
    /// Hands accepted mail to mailboxes and the queue.
    pub delivery: Arc<Delivery>,
    /// Checks mail from other servers (SPF, DKIM, DMARC). `None` skips
    /// the checks.
    pub filter: Option<Arc<rexmail_filter::Filter>>,
    /// Asks unknown senders to try again later. `None`, the default,
    /// takes mail on the first try.
    pub greylist: Option<Greylist>,
    /// Scans every message through clamd before taking it. `None`, the
    /// default, scans nothing.
    pub antivirus: Option<Antivirus>,
}

/// Virus scanning settings, shared with mail sent from the webmail.
pub use rexmail_delivery::Antivirus;

/// Greylisting: a sender, its network and a recipient seen for the first
/// time are told to come back later. Real mail servers retry; much spam
/// software doesn't.
#[derive(Debug, Clone, Copy)]
pub struct Greylist {
    /// Seconds before a retry is accepted.
    pub delay: u64,
    /// Seconds a first try is remembered while waiting for the retry.
    pub window: u64,
    /// Seconds a sender that came back passes without waiting again,
    /// counted from its last message.
    pub remember: u64,
    /// Programs on this machine never wait. The server always sets this;
    /// tests turn it off to try greylisting over the loopback.
    pub skip_loopback: bool,
}

const MAX_COMMAND_LINE: usize = 4096;
/// RFC 5321 allows 1000; real mail sometimes has longer lines, so we are a
/// little lenient but still bounded.
const MAX_DATA_LINE: usize = 64 * 1024;
const MAX_ERRORS: u32 = 10;
/// Most connections one client may hold open; big senders spread theirs
/// over many addresses.
const MAX_PER_CLIENT: usize = 50;

static SESSION_IDS: AtomicU64 = AtomicU64::new(1);

/// Accepts connections on `listener` until it fails.
pub async fn serve(listener: TcpListener, mode: Mode, ctx: Arc<SmtpContext>) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(ctx.max_connections.max(1)));
    let per_client = rexmail_auth::ConnLimiter::new(MAX_PER_CLIENT);
    rexmail_metrics::announce_listener(mode.name());
    loop {
        let (tcp, peer) = listener.accept().await?;
        let (Ok(permit), Some(slot)) = (
            slots.clone().try_acquire_owned(),
            per_client.acquire(peer.ip()),
        ) else {
            rexmail_metrics::connection_refused(mode.name());
            // Too busy: say so and hang up instead of queueing without end.
            tokio::spawn(async move {
                let mut tcp = tcp;
                let _ = tcp
                    .write_all(b"421 4.3.2 Too busy, try again later\r\n")
                    .await;
            });
            continue;
        };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _permit = (permit, slot);
            let _open = rexmail_metrics::connection(mode.name());
            if let Err(e) = handle(tcp, peer, mode, ctx).await {
                debug!(%peer, "smtp session ended: {e}");
            }
        });
    }
}

struct Session {
    id: u64,
    peer: SocketAddr,
    mode: Mode,
    helo: Option<String>,
    esmtp: bool,
    /// Logged-in account id and address.
    auth: Option<(i64, String)>,
    mail_from: Option<String>,
    /// The size the sender gave with MAIL FROM, or 0.
    size: u64,
    rcpts: Vec<Recipient>,
    /// The addresses of `rcpts`, as given.
    rcpt_addrs: Vec<String>,
    /// When to send the message, from HOLDFOR or HOLDUNTIL (RFC 4865).
    hold_until: Option<i64>,
    /// List subscribers who asked to leave by mailing their own
    /// unsubscribe address.
    unsubscribes: Vec<i64>,
    errors: u32,
}

impl Session {
    fn reset_transaction(&mut self) {
        self.mail_from = None;
        self.size = 0;
        self.rcpts.clear();
        self.rcpt_addrs.clear();
        self.hold_until = None;
        self.unsubscribes.clear();
    }
}

/// The send time a HOLDFOR or HOLDUNTIL value asks for, if it's valid
/// and within the furthest a message may be held.
fn hold_time(key: &str, value: Option<&str>, t: i64) -> Option<i64> {
    let v = value?;
    let at = match key {
        "HOLDFOR" => {
            if v.is_empty() || v.len() > 9 || !v.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            t + v.parse::<i64>().ok()?
        }
        _ => rexmail_store::time::parse_utc_date(v)?,
    };
    (at <= t + rexmail_store::MAX_SCHEDULE_AHEAD).then_some(at)
}

type Conn = BufReader<MaybeTls>;

async fn send(conn: &mut Conn, line: &str) -> io::Result<()> {
    let w = conn.get_mut();
    w.write_all(line.as_bytes()).await?;
    w.write_all(b"\r\n").await?;
    w.flush().await
}

async fn send_multi(conn: &mut Conn, code: u16, lines: &[String]) -> io::Result<()> {
    let mut out = String::new();
    for (i, l) in lines.iter().enumerate() {
        let sep = if i + 1 == lines.len() { ' ' } else { '-' };
        out.push_str(&format!("{code}{sep}{l}\r\n"));
    }
    let w = conn.get_mut();
    w.write_all(out.as_bytes()).await?;
    w.flush().await
}

fn timed_out(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, what.to_owned())
}

/// Handles one SMTP connection from start to end.
pub async fn handle(
    tcp: TcpStream,
    peer: SocketAddr,
    mode: Mode,
    ctx: Arc<SmtpContext>,
) -> io::Result<()> {
    let _ = tcp.set_nodelay(true);
    let mut stream = MaybeTls::Plain(tcp);
    if mode == Mode::SubmissionTls {
        let Some(tls) = &ctx.tls else {
            return Err(io::Error::other("port 465 needs TLS configured"));
        };
        stream = timeout(ctx.timeout, stream.upgrade(tls))
            .await
            .map_err(|_| timed_out("TLS handshake timeout"))??;
    }
    let mut conn = BufReader::new(stream);
    let mut s = Session {
        id: SESSION_IDS.fetch_add(1, Ordering::Relaxed),
        peer,
        mode,
        helo: None,
        esmtp: false,
        auth: None,
        mail_from: None,
        size: 0,
        rcpts: Vec::new(),
        rcpt_addrs: Vec::new(),
        unsubscribes: Vec::new(),
        hold_until: None,
        errors: 0,
    };

    if mode.is_submission() && ctx.auth.is_blocked(peer.ip()) {
        send(
            &mut conn,
            "421 4.7.0 Too many failed logins, try again later",
        )
        .await?;
        return Ok(());
    }
    send(&mut conn, &format!("220 {} ESMTP rexmail", ctx.hostname)).await?;

    let mut line = Vec::with_capacity(512);
    loop {
        let read = timeout(
            ctx.timeout,
            read_line_limited(&mut conn, &mut line, MAX_COMMAND_LINE),
        )
        .await;
        let got = match read {
            Err(_) => {
                send(&mut conn, "421 4.4.2 Idle too long, closing").await?;
                return Ok(());
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
                send(&mut conn, "500 5.5.2 Line too long").await?;
                return Ok(());
            }
            Ok(r) => r?,
        };
        if !got {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&line).into_owned();
        let text = text.trim_end_matches(['\r', '\n']);
        let (verb, rest) = match text.split_once(' ') {
            Some((v, r)) => (v.to_ascii_uppercase(), r.trim()),
            None => (text.to_ascii_uppercase(), ""),
        };

        match verb.as_str() {
            "EHLO" | "HELO" => {
                if rest.is_empty() {
                    send(&mut conn, "501 5.5.4 Host name required").await?;
                    continue;
                }
                s.helo = Some(sanitize(rest));
                s.esmtp = verb == "EHLO";
                s.reset_transaction();
                if s.esmtp {
                    let lines = ehlo_lines(&ctx, &s, conn.get_ref().is_tls());
                    send_multi(&mut conn, 250, &lines).await?;
                } else {
                    send(&mut conn, &format!("250 {}", ctx.hostname)).await?;
                }
            }
            "STARTTLS" => {
                let Some(tls) = ctx.tls.clone() else {
                    send(&mut conn, "502 5.5.1 TLS not available").await?;
                    continue;
                };
                if conn.get_ref().is_tls() {
                    send(&mut conn, "503 5.5.1 Already using TLS").await?;
                    continue;
                }
                if !conn.buffer().is_empty() {
                    // Data sent after STARTTLS in the same packet would be
                    // read as if it came over TLS (CVE-2011-0411 class).
                    send(&mut conn, "554 5.5.1 Data after STARTTLS is not allowed").await?;
                    return Ok(());
                }
                send(&mut conn, "220 2.0.0 Ready to start TLS").await?;
                let plain = std::mem::replace(conn.get_mut(), MaybeTls::Upgrading);
                let upgraded = timeout(ctx.timeout, plain.upgrade(&tls))
                    .await
                    .map_err(|_| timed_out("TLS handshake timeout"))??;
                conn = BufReader::new(upgraded);
                // RFC 3207: forget everything learned before TLS.
                s.helo = None;
                s.esmtp = false;
                s.auth = None;
                s.reset_transaction();
            }
            "AUTH" => cmd_auth(&mut conn, &ctx, &mut s, rest).await?,
            "MAIL" => cmd_mail(&mut conn, &ctx, &mut s, rest).await?,
            "RCPT" => cmd_rcpt(&mut conn, &ctx, &mut s, rest).await?,
            "DATA" => cmd_data(&mut conn, &ctx, &mut s).await?,
            "RSET" => {
                s.reset_transaction();
                send(&mut conn, "250 2.0.0 OK").await?;
            }
            "NOOP" => send(&mut conn, "250 2.0.0 OK").await?,
            "VRFY" | "EXPN" => {
                // Never confirm which addresses exist.
                send(&mut conn, "252 2.1.5 Cannot verify, but will try delivery").await?;
            }
            "HELP" => send(&mut conn, "214 2.0.0 See RFC 5321").await?,
            "QUIT" => {
                send(&mut conn, "221 2.0.0 Bye").await?;
                let _ = conn.get_mut().shutdown().await;
                return Ok(());
            }
            _ => {
                s.errors += 1;
                send(&mut conn, "500 5.5.2 Command not recognized").await?;
            }
        }
        if s.errors >= MAX_ERRORS {
            send(&mut conn, "421 4.7.0 Too many errors, closing").await?;
            return Ok(());
        }
    }
}

fn sanitize(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && *c != '(' && *c != ')')
        .take(255)
        .collect::<String>()
}

fn ehlo_lines(ctx: &SmtpContext, s: &Session, tls: bool) -> Vec<String> {
    let mut l = vec![
        format!("{} Hello {}", ctx.hostname, s.helo.as_deref().unwrap_or("")),
        "PIPELINING".into(),
        format!("SIZE {}", ctx.max_message_size),
        "8BITMIME".into(),
        "ENHANCEDSTATUSCODES".into(),
        "SMTPUTF8".into(),
    ];
    if ctx.tls.is_some() && !tls {
        l.push("STARTTLS".into());
    }
    if s.mode.is_submission() && tls && s.auth.is_none() {
        l.push("AUTH PLAIN LOGIN".into());
    }
    // Holding mail to send later is for submission only (RFC 4865).
    if s.mode.is_submission() {
        let max = rexmail_store::MAX_SCHEDULE_AHEAD;
        l.push(format!(
            "FUTURERELEASE {max} {}",
            rexmail_store::time::utc_date(now() + max)
        ));
    }
    l
}

async fn cmd_auth(
    conn: &mut Conn,
    ctx: &SmtpContext,
    s: &mut Session,
    rest: &str,
) -> io::Result<()> {
    if !s.mode.is_submission() {
        s.errors += 1;
        return send(
            conn,
            "503 5.5.1 AUTH is only available on the submission ports",
        )
        .await;
    }
    if !conn.get_ref().is_tls() {
        return send(conn, "530 5.7.0 Must issue a STARTTLS command first").await;
    }
    if s.helo.is_none() {
        return send(conn, "503 5.5.1 Send EHLO first").await;
    }
    if s.auth.is_some() {
        return send(conn, "503 5.5.1 Already authenticated").await;
    }
    if s.mail_from.is_some() {
        return send(conn, "503 5.5.1 AUTH not allowed during a mail transaction").await;
    }
    let (mech, initial) = match rest.split_once(' ') {
        Some((m, i)) => (m.to_ascii_uppercase(), Some(i.trim().to_owned())),
        None => (rest.to_ascii_uppercase(), None),
    };
    let creds = match mech.as_str() {
        "PLAIN" => {
            let resp = match initial {
                Some(i) if i != "=" => i.into_bytes(),
                _ => match read_sasl(conn, ctx, "334 ").await? {
                    Some(r) => r,
                    None => return Ok(()),
                },
            };
            decode_sasl_plain(&resp)
        }
        "LOGIN" => {
            let user = match initial {
                Some(i) => decode_b64_line(i.as_bytes()),
                None => match read_sasl(conn, ctx, "334 VXNlcm5hbWU6").await? {
                    Some(r) => decode_b64_line(&r),
                    None => return Ok(()),
                },
            };
            let Some(user) = user else {
                s.errors += 1;
                return send(conn, "501 5.5.2 Invalid base64").await;
            };
            match read_sasl(conn, ctx, "334 UGFzc3dvcmQ6").await? {
                Some(r) => decode_b64_line(&r).map(|p| (user, p)),
                None => return Ok(()),
            }
        }
        _ => {
            s.errors += 1;
            return send(conn, "504 5.5.4 Unsupported authentication mechanism").await;
        }
    };
    let Some((user, pass)) = creds else {
        s.errors += 1;
        return send(conn, "501 5.5.2 Invalid authentication data").await;
    };
    match ctx
        .auth
        .login(s.peer.ip(), &user, &pass, rexmail_store::Protocol::Smtp)
        .await
    {
        LoginResult::Ok(acc) => {
            info!(session = s.id, peer = %s.peer, user = %acc.address, "smtp login");
            s.auth = Some((acc.id, acc.address));
            send(conn, "235 2.7.0 Authentication successful").await
        }
        LoginResult::BadCredentials => {
            warn!(session = s.id, peer = %s.peer, "smtp login failed");
            s.errors += 2;
            tokio::time::sleep(Duration::from_millis(500)).await;
            send(conn, "535 5.7.8 Authentication credentials invalid").await
        }
        LoginResult::NeedsAppPassword => {
            info!(session = s.id, peer = %s.peer, "smtp login needs an app password");
            send(
                conn,
                "535 5.7.8 This account uses two-step sign-in; use an app password from the web panel",
            )
            .await
        }
        LoginResult::Blocked => {
            send(conn, "421 4.7.0 Too many failed logins, try again later").await?;
            Err(io::Error::other("blocked"))
        }
    }
}

/// Sends a SASL challenge and reads the reply. `None` means the client
/// cancelled with `*` (already answered).
async fn read_sasl(
    conn: &mut Conn,
    ctx: &SmtpContext,
    challenge: &str,
) -> io::Result<Option<Vec<u8>>> {
    send(conn, challenge).await?;
    let mut buf = Vec::new();
    let got = timeout(
        ctx.timeout,
        read_line_limited(conn, &mut buf, MAX_COMMAND_LINE),
    )
    .await
    .map_err(|_| timed_out("timeout"))??;
    if !got {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed"));
    }
    let trimmed: Vec<u8> = buf.trim_ascii_end().to_vec();
    if trimmed == b"*" {
        send(conn, "501 5.0.0 Authentication cancelled").await?;
        return Ok(None);
    }
    Ok(Some(trimmed))
}

fn strip_keyword<'a>(rest: &'a str, kw: &str) -> Option<&'a str> {
    let head = rest.get(..kw.len())?;
    head.eq_ignore_ascii_case(kw)
        .then(|| rest[kw.len()..].trim_start())
}

async fn cmd_mail(
    conn: &mut Conn,
    ctx: &SmtpContext,
    s: &mut Session,
    rest: &str,
) -> io::Result<()> {
    if s.helo.is_none() {
        return send(conn, "503 5.5.1 Send EHLO first").await;
    }
    if s.mail_from.is_some() {
        return send(conn, "503 5.5.1 Sender already given").await;
    }
    if s.mode.is_submission() && s.auth.is_none() {
        return send(conn, "530 5.7.0 Authentication required").await;
    }
    let Some(arg) = strip_keyword(rest, "FROM:") else {
        s.errors += 1;
        return send(conn, "501 5.5.4 Syntax: MAIL FROM:<address>").await;
    };
    let path = match parse_path(arg) {
        Ok(p) => p,
        Err(e) => {
            s.errors += 1;
            return send(conn, &format!("501 5.1.7 {e}")).await;
        }
    };
    let mut size = 0;
    let mut hold = None;
    for (k, v) in &path.params {
        match k.as_str() {
            "HOLDFOR" | "HOLDUNTIL" if s.mode.is_submission() => {
                if hold.is_some() {
                    return send(conn, "501 5.5.4 Give one of HOLDFOR and HOLDUNTIL").await;
                }
                match hold_time(k, v.as_deref(), now()) {
                    Some(at) => hold = Some(at),
                    None => {
                        return send(conn, &format!("501 5.5.4 Bad {k} value")).await;
                    }
                }
            }
            "SIZE" => match v.as_deref().and_then(|v| v.parse::<usize>().ok()) {
                Some(n) if n > ctx.max_message_size => {
                    return send(conn, "552 5.3.4 Message too big").await;
                }
                Some(n) => size = n as u64,
                None => return send(conn, "501 5.5.4 Bad SIZE value").await,
            },
            "BODY" => match v.as_deref().map(str::to_ascii_uppercase).as_deref() {
                Some("7BIT") | Some("8BITMIME") => {}
                _ => return send(conn, "501 5.5.4 Bad BODY value").await,
            },
            "SMTPUTF8" | "AUTH" => {}
            _ => return send(conn, &format!("555 5.5.4 Unsupported parameter {k}")).await,
        }
    }
    if let Some((account_id, _)) = &s.auth {
        // Logged-in users may only send as their own address or aliases.
        let addr = path.address.clone();
        let account_id = *account_id;
        let ok = !addr.is_empty()
            && ctx
                .store
                .run(move |st| st.may_send_as(account_id, &addr))
                .await
                .unwrap_or(false);
        if !ok {
            return send(conn, "553 5.7.1 You may not send as this address").await;
        }
    }
    s.mail_from = Some(path.address);
    s.size = size;
    s.hold_until = hold;
    send(conn, "250 2.1.0 OK").await
}

async fn cmd_rcpt(
    conn: &mut Conn,
    ctx: &SmtpContext,
    s: &mut Session,
    rest: &str,
) -> io::Result<()> {
    if s.mail_from.is_none() {
        return send(conn, "503 5.5.1 Send MAIL first").await;
    }
    if s.rcpts.len() >= ctx.max_recipients {
        return send(conn, "452 4.5.3 Too many recipients").await;
    }
    let Some(arg) = strip_keyword(rest, "TO:") else {
        s.errors += 1;
        return send(conn, "501 5.5.4 Syntax: RCPT TO:<address>").await;
    };
    let path = match parse_path(arg) {
        Ok(p) if !p.address.is_empty() => p,
        Ok(_) => return send(conn, "501 5.1.3 Recipient required").await,
        Err(e) => {
            s.errors += 1;
            return send(conn, &format!("501 5.1.3 {e}")).await;
        }
    };
    if let Some((k, _)) = path.params.first() {
        return send(conn, &format!("555 5.5.4 Unsupported parameter {k}")).await;
    }
    let addr = path.address;
    let from = s.mail_from.clone().unwrap_or_default();
    let to = [Recipient::Remote(addr.clone())];
    // Mailing lists come first, even before a catch-all: they are
    // announce-only, and each subscriber has an address to leave by.
    let lookup = addr.clone();
    match ctx.store.run(move |st| st.list_target(&lookup)).await {
        Ok(Some(ListTarget::Post(_))) => {
            s.errors += 1;
            let why = "announce-only list";
            log_refused(ctx, s, &from, &to, DeliveryStatus::Rejected, why).await;
            return send(
                conn,
                "550 5.7.1 This list is announce-only; mail to it isn't read",
            )
            .await;
        }
        Ok(Some(ListTarget::Unsubscribe(sub))) => {
            if !s.unsubscribes.contains(&sub) {
                s.unsubscribes.push(sub);
            }
            return send(conn, "250 2.1.5 OK").await;
        }
        Ok(None) => {}
        Err(e) => {
            warn!("store error: {e}");
            return send(conn, "451 4.3.0 Temporary server error").await;
        }
    }
    let lookup = addr.clone();
    let res = ctx
        .store
        .run(move |st| rexmail_delivery::route(st, &lookup))
        .await;
    match res {
        Err(e) => {
            warn!("store error: {e}");
            send(conn, "451 4.3.0 Temporary server error").await
        }
        Ok(Route::Local(account_id)) => {
            if !conn.get_ref().is_tls() && requires_tls(ctx, account_id).await {
                let why = "the mailbox takes mail only over TLS";
                log_refused(ctx, s, &from, &to, DeliveryStatus::Rejected, why).await;
                return send(
                    conn,
                    "530 5.7.0 This mailbox takes mail only over TLS; send STARTTLS first",
                )
                .await;
            }
            let size = s.size;
            let full = ctx
                .store
                .run(move |st| st.quota_check(account_id, size))
                .await
                .unwrap_or(None);
            if full.is_some() {
                let why = "the mailbox is full";
                log_refused(ctx, s, &from, &to, DeliveryStatus::Deferred, why).await;
                return send(conn, "452 4.2.2 The mailbox is full; try again later").await;
            }
            if let Some(g) = ctx.greylist
                && s.mode == Mode::Inbound
                && s.auth.is_none()
                && greylisted(ctx, g, s, &addr, account_id).await
            {
                info!(session = s.id, peer = %s.peer, rcpt = %addr, "greylisted");
                log_refused(ctx, s, &from, &to, DeliveryStatus::Deferred, "greylisted").await;
                return send(
                    conn,
                    "451 4.7.1 Greylisted: this sender is new here, please try again in a few minutes",
                )
                .await;
            }
            let lookup = addr.clone();
            let rcpt = ctx
                .store
                .run(move |st| rexmail_delivery::local_recipient(st, &lookup, account_id))
                .await
                .unwrap_or(Recipient::Local(account_id));
            s.rcpts.push(rcpt);
            s.rcpt_addrs.push(addr);
            send(conn, "250 2.1.5 OK").await
        }
        Ok(Route::NoSuchUser) => {
            s.errors += 1;
            let why = "no such user";
            log_refused(ctx, s, &from, &to, DeliveryStatus::Rejected, why).await;
            send(conn, "550 5.1.1 No such user here").await
        }
        Ok(Route::Remote) if s.mode.is_submission() && s.auth.is_some() => {
            let mut rcpts = s.rcpts.clone();
            rcpts.push(Recipient::Remote(addr.clone()));
            let account_id = s.auth.as_ref().map_or(0, |a| a.0);
            let n = rexmail_delivery::remote_count(&rcpts);
            let hit = ctx
                .store
                .run(move |st| st.send_limit_check(account_id, n))
                .await
                .unwrap_or(None);
            if let Some(hit) = hit {
                info!(session = s.id, "sending limit: {hit}");
                let why = hit.to_string();
                log_refused(ctx, s, &from, &to, DeliveryStatus::Deferred, &why).await;
                return send(conn, &format!("451 4.7.1 {}", capitalize(&hit.to_string()))).await;
            }
            s.rcpts = rcpts;
            s.rcpt_addrs.push(addr);
            send(conn, "250 2.1.5 OK").await
        }
        Ok(Route::Remote) => {
            s.errors += 1;
            let why = "relay access denied";
            log_refused(ctx, s, &from, &to, DeliveryStatus::Rejected, why).await;
            send(conn, "554 5.7.1 Relay access denied").await
        }
    }
}

/// Holds a submitted message to send later, as HOLDFOR or HOLDUNTIL
/// asked. It goes out like mail scheduled in the webmail.
#[allow(clippy::too_many_arguments)]
async fn hold_message(
    conn: &mut Conn,
    ctx: &SmtpContext,
    s: &Session,
    account_id: i64,
    mail_from: &str,
    rcpts: Vec<Recipient>,
    rcpt_addrs: Vec<String>,
    body: Vec<u8>,
    at: i64,
) -> io::Result<()> {
    // A time that passed while the message came in sends it right away.
    let at = at.max(now() + 1);
    let res = ctx
        .delivery
        .schedule(account_id, rcpt_addrs, body, "ESMTPSA", false, at)
        .await;
    match res {
        Ok(held) => {
            info!(
                session = s.id,
                id = held.id,
                send_at = at,
                "message held to send later"
            );
            send(
                conn,
                &format!(
                    "250 2.0.0 OK: held until {}",
                    rexmail_store::time::utc_date(held.send_at)
                ),
            )
            .await
        }
        Err(SubmitError::FromNotAllowed) => {
            let why = "the From header shows an address the account may not send as";
            log_refused(ctx, s, mail_from, &rcpts, DeliveryStatus::Rejected, why).await;
            send(
                conn,
                "550 5.7.1 The From header must show an address you may send as",
            )
            .await
        }
        Err(SubmitError::Store(rexmail_store::StoreError::Invalid(m))) => {
            log_refused(ctx, s, mail_from, &rcpts, DeliveryStatus::Rejected, &m).await;
            send(conn, &format!("552 5.3.4 {}", capitalize(&m))).await
        }
        Err(e) => {
            warn!(session = s.id, "cannot hold the message: {e}");
            let why = "temporary server error";
            log_refused(ctx, s, mail_from, &rcpts, DeliveryStatus::Deferred, why).await;
            send(conn, "451 4.3.0 Temporary server error, try again later").await
        }
    }
}

/// Whether this try has to wait. Forwarding hosts, our own machine and
/// senders on the recipient's allow list never wait, and neither does
/// anyone when the store fails, so a broken database never loses mail.
async fn greylisted(
    ctx: &SmtpContext,
    g: Greylist,
    s: &Session,
    rcpt: &str,
    account_id: i64,
) -> bool {
    let ip = s.peer.ip();
    if g.skip_loopback && ip.is_loopback() {
        return false;
    }
    if let (rexmail_filter::Origin::Forwarder { .. }, _) =
        forwarders::origin_of(&ctx.store, ip).await
    {
        return false;
    }
    let sender = s.mail_from.clone().unwrap_or_default();
    let key = greylist_key(ip, &sender, rcpt);
    let (delay, window, remember) = (g.delay as i64, g.window as i64, g.remember as i64);
    let res = ctx
        .store
        .run(move |st| {
            if st.sender_listed(account_id, &sender)? == Some(rexmail_store::ListKind::Allow) {
                return Ok(true);
            }
            st.greylist_pass(&key, delay, window, remember)
        })
        .await;
    match res {
        Ok(pass) => !pass,
        Err(e) => {
            warn!("greylisting skipped: {e}");
            false
        }
    }
}

/// The sender's network (a /24 for IPv4, a /64 for IPv6, since big
/// senders retry from another machine nearby), its address with tags and
/// numbers taken out (bounce addresses change on every try), and the
/// recipient.
pub fn greylist_key(ip: IpAddr, sender: &str, rcpt: &str) -> String {
    let net = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    };
    let sender = sender.trim().to_ascii_lowercase();
    let sender = match sender.rsplit_once('@') {
        Some((local, domain)) => {
            let local = local.split(['+', '=']).next().unwrap_or("");
            let mut out = String::new();
            for c in local.chars() {
                if c.is_ascii_digit() {
                    if !out.ends_with('#') {
                        out.push('#');
                    }
                } else {
                    out.push(c);
                }
            }
            format!("{out}@{domain}")
        }
        None if sender.is_empty() => "<>".to_owned(),
        None => sender,
    };
    format!("{net}|{sender}|{}", rcpt.trim().to_ascii_lowercase())
}

/// Writes refused recipients to the delivery log.
async fn log_refused(
    ctx: &SmtpContext,
    s: &Session,
    mail_from: &str,
    rcpts: &[Recipient],
    status: DeliveryStatus,
    why: &str,
) {
    let signed_in = s.auth.is_some();
    let server = s.peer.ip().to_string();
    let (mail_from, rcpts, why) = (mail_from.to_owned(), rcpts.to_vec(), why.to_owned());
    ctx.store
        .run(move |st| {
            for r in &rcpts {
                let recipient = match r {
                    Recipient::Local(id) | Recipient::Tagged(id, ..) => {
                        st.account_address(*id).unwrap_or_default()
                    }
                    Recipient::Remote(a) => a.clone(),
                };
                let direction = if !signed_in {
                    Direction::In
                } else if st.is_local_domain(domain_of(&recipient)).unwrap_or(false) {
                    Direction::Local
                } else {
                    Direction::Out
                };
                st.log_delivery(&LoggedDelivery {
                    direction,
                    status,
                    sender: &mail_from,
                    recipient: &recipient,
                    server: &server,
                    detail: &why,
                });
            }
        })
        .await;
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// Whether the account asked to get mail only over TLS. A store error
/// counts as no, so a broken setting never loses mail.
async fn requires_tls(ctx: &SmtpContext, account_id: i64) -> bool {
    ctx.store
        .run(move |st| st.account_tls(account_id))
        .await
        .map(|t| t.require_in)
        .unwrap_or(false)
}

/// Whether a local recipient's allow list names the sender.
async fn allowed_by_a_recipient(ctx: &SmtpContext, rcpts: &[Recipient], sender: &str) -> bool {
    let ids: Vec<i64> = rcpts.iter().filter_map(Recipient::account).collect();
    let sender = sender.to_owned();
    ctx.store
        .run(move |st| {
            ids.iter().any(|id| {
                matches!(
                    st.sender_listed(*id, &sender),
                    Ok(Some(rexmail_store::ListKind::Allow))
                )
            })
        })
        .await
}

async fn cmd_data(conn: &mut Conn, ctx: &SmtpContext, s: &mut Session) -> io::Result<()> {
    if s.mail_from.is_none() {
        return send(conn, "503 5.5.1 Send MAIL first").await;
    }
    if s.rcpts.is_empty() && s.unsubscribes.is_empty() {
        return send(conn, "554 5.5.1 No valid recipients").await;
    }
    send(conn, "354 Start mail input; end with <CRLF>.<CRLF>").await?;

    let mut body: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut too_big = false;
    let mut line = Vec::with_capacity(1024);
    let mut prev_crlf = true;
    loop {
        let read = timeout(
            ctx.timeout,
            read_line_limited(conn, &mut line, MAX_DATA_LINE),
        )
        .await;
        let got = match read {
            Err(_) => {
                send(conn, "421 4.4.2 Timeout during DATA").await?;
                return Err(timed_out("data timeout"));
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
                send(conn, "500 5.5.2 Line too long").await?;
                return Err(e);
            }
            Ok(r) => r?,
        };
        if !got {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "closed during DATA",
            ));
        }
        // Only <CRLF>.<CRLF> ends the data. A dot line with a bare LF, or
        // after a line that ended in a bare LF, is part of the message:
        // taking it as the end lets a sender smuggle a second message
        // past the server that relayed the first (SMTP smuggling).
        let crlf = line.ends_with(b"\r\n");
        let content = line.strip_suffix(b"\n").unwrap_or(&line);
        let content = content.strip_suffix(b"\r").unwrap_or(content);
        if content == b"." && crlf && prev_crlf {
            break;
        }
        prev_crlf = crlf;
        // Dot-unstuffing (RFC 5321 4.5.2).
        let content = content.strip_prefix(b".").unwrap_or(content);
        if too_big {
            continue;
        }
        if body.len() + content.len() + 2 > ctx.max_message_size {
            too_big = true;
            body = Vec::new();
            continue;
        }
        // Lines are stored with CRLF endings, as IMAP expects.
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
    }

    let mail_from = s.mail_from.clone().unwrap_or_default();
    let rcpts = std::mem::take(&mut s.rcpts);
    let rcpt_addrs = std::mem::take(&mut s.rcpt_addrs);
    let unsubscribes = std::mem::take(&mut s.unsubscribes);
    let hold_until = s.hold_until;
    s.reset_transaction();
    // Whatever the message says, mailing an unsubscribe address is the
    // request; it carries its own token.
    if !unsubscribes.is_empty() {
        let res = ctx
            .store
            .run(move |st| {
                for sub in unsubscribes {
                    st.unsubscribe(sub)?;
                }
                Ok::<_, rexmail_store::StoreError>(())
            })
            .await;
        if let Err(e) = res {
            warn!(session = s.id, "can't unsubscribe: {e}");
            return send(conn, "451 4.3.0 Temporary server error, try again later").await;
        }
        info!(session = s.id, "list subscriber left by mail");
        if rcpts.is_empty() {
            return send(conn, "250 2.0.0 OK: unsubscribed").await;
        }
    }
    if too_big {
        let why = "the message is too big";
        log_refused(ctx, s, &mail_from, &rcpts, DeliveryStatus::Rejected, why).await;
        return send(conn, "552 5.3.4 Message too big").await;
    }
    if let Some(av) = &ctx.antivirus {
        use rexmail_filter::antivirus::Scan;
        match av.clamd.scan(&body).await {
            Ok(Scan::Clean) => {}
            Ok(Scan::Infected(name)) => {
                warn!(session = s.id, peer = %s.peer, from = %mail_from, virus = %name, "refused a message with a virus");
                let why = format!("a virus ({name})");
                log_refused(ctx, s, &mail_from, &rcpts, DeliveryStatus::Rejected, &why).await;
                return send(
                    conn,
                    &format!("554 5.7.1 Refused: the message carries a virus ({name})"),
                )
                .await;
            }
            Err(e) if av.retry_on_error => {
                warn!(session = s.id, "virus scan failed, asking to retry: {e}");
                let why = "the virus scanner couldn't be reached";
                log_refused(ctx, s, &mail_from, &rcpts, DeliveryStatus::Deferred, why).await;
                return send(
                    conn,
                    "451 4.3.0 The message couldn't be scanned for viruses, try again later",
                )
                .await;
            }
            Err(e) => warn!(
                session = s.id,
                "virus scan failed, taking the message unscanned: {e}"
            ),
        }
    }

    if let (Some(at), Some((account_id, _))) = (hold_until, &s.auth) {
        return hold_message(
            conn,
            ctx,
            s,
            *account_id,
            &mail_from,
            rcpts,
            rcpt_addrs,
            body,
            at,
        )
        .await;
    }

    let tls = conn.get_ref().is_tls();
    let with = match (s.mode.is_submission(), tls, s.esmtp) {
        (true, true, _) => "ESMTPSA",
        (true, false, _) => "ESMTPA",
        (false, true, _) => "ESMTPS",
        (false, false, true) => "ESMTP",
        (false, false, false) => "SMTP",
    };
    let session = s.id;
    let received = ctx.delivery.received(
        &format!(
            "{} ({})",
            s.helo.as_deref().unwrap_or("unknown"),
            s.peer.ip()
        ),
        with,
        session,
    );
    let account = s.auth.as_ref().map(|(id, _)| *id);
    // Mail from other servers: check who sent it and score it before
    // taking it.
    let mut spam_check = None;
    let body = match (&ctx.filter, account) {
        (Some(filter), None) => {
            let body = filter.strip_forged(&body);
            let (origin, forwarder) = forwarders::origin_of(&ctx.store, s.peer.ip()).await;
            if let Some(host) = &forwarder {
                info!(session, host = %host, "mail from a forwarding host");
            }
            let verdict = filter
                .check_from(
                    origin,
                    s.peer.ip(),
                    s.helo.as_deref().unwrap_or(""),
                    &mail_from,
                    &body,
                )
                .await;
            if let Some(reject) = &verdict.reject {
                let allowed = reject.allow_list_overrides
                    && allowed_by_a_recipient(ctx, &rcpts, &verdict.sender).await;
                if !allowed {
                    info!(session, from = %mail_from, "refused: {}", reject.text);
                    // Only a spam verdict gives way to an allow list.
                    let action = if reject.allow_list_overrides {
                        "refused"
                    } else {
                        "refused_dmarc"
                    };
                    rexmail_metrics::SPAM.add([action], rcpts.len());
                    let status = DeliveryStatus::Rejected;
                    log_refused(ctx, s, &mail_from, &rcpts, status, &reject.text).await;
                    return send(conn, &reject.reply()).await;
                }
            }
            if let Some(score) = &verdict.spam {
                info!(session, from = %mail_from, score = score.total, "spam score");
                spam_check = Some(rexmail_store::SpamCheck {
                    score: score.total,
                    sender: verdict.sender.clone(),
                    mail_from: mail_from.clone(),
                    subject: verdict.subject.clone(),
                });
            }
            let mut out = verdict.headers.into_bytes();
            out.extend_from_slice(&body);
            out
        }
        _ => body,
    };
    let delivery = ctx.delivery.clone();
    let source = Source {
        account,
        peer: Some(s.peer.ip()),
    };
    let (from, to) = (mail_from.clone(), rcpts.clone());
    let res = ctx
        .store
        .run(move |st| {
            // Mail from logged-in users: the From header must be theirs
            // too, and the message gets the Date and Message-ID headers it
            // lacks.
            let (body, sign_as, remote) = match account {
                Some(id) => {
                    let p = delivery.prepare(st, id, body, session)?;
                    let remote = delivery.check_send_limit(st, id, &rcpts)?;
                    (p.message, p.sign_as, remote)
                }
                None => (body, None, 0),
            };
            let counts = delivery.finish(
                st,
                &mail_from,
                &rcpts,
                &received,
                &body,
                sign_as.as_deref(),
                spam_check.as_ref(),
                source,
            )?;
            if let Some(id) = account {
                st.record_send(id, remote)?;
            }
            // The mail is kept; DMARC reports in it are read on top.
            rexmail_delivery::dmarc_reports::collect(st, &rcpt_addrs, &body);
            Ok::<_, SubmitError>(counts)
        })
        .await;
    match res {
        Ok((n_local, n_remote)) => {
            info!(
                session,
                local = n_local,
                queued = n_remote,
                "message accepted"
            );
            send(conn, "250 2.0.0 OK: message accepted").await
        }
        Err(SubmitError::FromNotAllowed) => {
            let why = "the From header shows an address the account may not send as";
            log_refused(ctx, s, &from, &to, DeliveryStatus::Rejected, why).await;
            send(
                conn,
                "550 5.7.1 The From header must show an address you may send as",
            )
            .await
        }
        Err(SubmitError::SendLimit(hit)) => {
            info!(session, "sending limit: {hit}");
            let why = hit.to_string();
            log_refused(ctx, s, &from, &to, DeliveryStatus::Deferred, &why).await;
            send(conn, &format!("451 4.7.1 {}", capitalize(&hit.to_string()))).await
        }
        Err(e) => {
            warn!(session, "delivery failed: {e}");
            let why = "temporary server error";
            log_refused(ctx, s, &from, &to, DeliveryStatus::Deferred, why).await;
            send(conn, "451 4.3.0 Temporary server error, try again later").await
        }
    }
}

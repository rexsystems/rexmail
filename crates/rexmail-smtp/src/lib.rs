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

pub use address::{Path, parse_path};

use rexmail_auth::{Authenticator, LoginResult, decode_b64_line, decode_sasl_plain};
use rexmail_store::{Store, domain_of, now, time::rfc5322};
use rexmail_tls::{MaybeTls, TlsAcceptor, read_line_limited};
use std::{
    io,
    net::SocketAddr,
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
    /// Notified when mail is queued for other servers.
    pub queue_wake: Arc<tokio::sync::Notify>,
    /// Signs mail that logged-in users send to other servers.
    pub dkim: Arc<rexmail_mailauth::Signer>,
}

const MAX_COMMAND_LINE: usize = 4096;
/// RFC 5321 allows 1000; real mail sometimes has longer lines, so we are a
/// little lenient but still bounded.
const MAX_DATA_LINE: usize = 64 * 1024;
const MAX_ERRORS: u32 = 10;

static SESSION_IDS: AtomicU64 = AtomicU64::new(1);
static MESSAGE_IDS: AtomicU64 = AtomicU64::new(1);

/// Accepts connections on `listener` until it fails.
pub async fn serve(listener: TcpListener, mode: Mode, ctx: Arc<SmtpContext>) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(ctx.max_connections.max(1)));
    loop {
        let (tcp, peer) = listener.accept().await?;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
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
            let _permit = permit;
            if let Err(e) = handle(tcp, peer, mode, ctx).await {
                debug!(%peer, "smtp session ended: {e}");
            }
        });
    }
}

#[derive(Debug, Clone)]
enum Recipient {
    Local(i64),
    Remote(String),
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
    rcpts: Vec<Recipient>,
    errors: u32,
}

impl Session {
    fn reset_transaction(&mut self) {
        self.mail_from = None;
        self.rcpts.clear();
    }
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
        rcpts: Vec::new(),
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
    match ctx.auth.login(s.peer.ip(), &user, &pass).await {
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
    for (k, v) in &path.params {
        match k.as_str() {
            "SIZE" => match v.as_deref().and_then(|v| v.parse::<usize>().ok()) {
                Some(n) if n > ctx.max_message_size => {
                    return send(conn, "552 5.3.4 Message too big").await;
                }
                Some(_) => {}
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
    let lookup = addr.clone();
    let res = ctx
        .store
        .run(move |st| -> rexmail_store::Result<(bool, Option<i64>)> {
            let local = st.is_local_domain(domain_of(&lookup))?;
            let acc = if local {
                st.resolve_recipient(&lookup)?
            } else {
                None
            };
            Ok((local, acc))
        })
        .await;
    match res {
        Err(e) => {
            warn!("store error: {e}");
            send(conn, "451 4.3.0 Temporary server error").await
        }
        Ok((true, Some(account_id))) => {
            s.rcpts.push(Recipient::Local(account_id));
            send(conn, "250 2.1.5 OK").await
        }
        Ok((true, None)) => {
            s.errors += 1;
            send(conn, "550 5.1.1 No such user here").await
        }
        Ok((false, _)) if s.mode.is_submission() && s.auth.is_some() => {
            s.rcpts.push(Recipient::Remote(addr));
            send(conn, "250 2.1.5 OK").await
        }
        Ok((false, _)) => {
            s.errors += 1;
            send(conn, "554 5.7.1 Relay access denied").await
        }
    }
}

async fn cmd_data(conn: &mut Conn, ctx: &SmtpContext, s: &mut Session) -> io::Result<()> {
    if s.mail_from.is_none() {
        return send(conn, "503 5.5.1 Send MAIL first").await;
    }
    if s.rcpts.is_empty() {
        return send(conn, "554 5.5.1 No valid recipients").await;
    }
    send(conn, "354 Start mail input; end with <CRLF>.<CRLF>").await?;

    let mut body: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut too_big = false;
    let mut line = Vec::with_capacity(1024);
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
        let content = line.strip_suffix(b"\n").unwrap_or(&line);
        let content = content.strip_suffix(b"\r").unwrap_or(content);
        if content == b"." {
            break;
        }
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
    s.reset_transaction();
    if too_big {
        return send(conn, "552 5.3.4 Message too big").await;
    }

    // Mail from logged-in users: the From header must be theirs too, and
    // the message gets the Date and Message-ID headers it lacks.
    let mut sign_as = None;
    if let Some((account_id, _)) = &s.auth {
        let facts = rexmail_mailauth::header_facts(&body);
        let account_id = *account_id;
        let from = facts.from.clone();
        let allowed = !from.is_empty()
            && ctx
                .store
                .run(move |st| {
                    for a in &from {
                        if !st.may_send_as(account_id, a)? {
                            return Ok(false);
                        }
                    }
                    Ok::<_, rexmail_store::StoreError>(true)
                })
                .await
                .unwrap_or(false);
        if !allowed {
            return send(
                conn,
                "550 5.7.1 The From header must show an address you may send as",
            )
            .await;
        }
        let mut added = String::new();
        if !facts.has_date {
            added.push_str(&format!("Date: {}\r\n", rfc5322(now())));
        }
        if !facts.has_message_id {
            added.push_str(&format!(
                "Message-ID: <{:x}.{:x}.{}@{}>\r\n",
                now(),
                s.id,
                MESSAGE_IDS.fetch_add(1, Ordering::Relaxed),
                ctx.hostname
            ));
        }
        if !added.is_empty() {
            let mut with_headers = added.into_bytes();
            with_headers.extend_from_slice(&body);
            body = with_headers;
        }
        sign_as = facts.from.first().map(|a| domain_of(a).to_owned());
    }

    let tls = conn.get_ref().is_tls();
    let with = match (s.mode.is_submission(), tls, s.esmtp) {
        (true, true, _) => "ESMTPSA",
        (true, false, _) => "ESMTPA",
        (false, true, _) => "ESMTPS",
        (false, false, true) => "ESMTP",
        (false, false, false) => "SMTP",
    };
    let ts = now();
    let received = format!(
        "Received: from {} ({}) by {} with {} id {:x}{:x}; {}\r\n",
        s.helo.as_deref().unwrap_or("unknown"),
        s.peer.ip(),
        ctx.hostname,
        with,
        ts,
        s.id,
        rfc5322(ts)
    );
    let session = s.id;
    let signer = ctx.dkim.clone();
    let res = ctx
        .store
        .run(move |st| {
            // DKIM only matters to other servers, so only mail leaving
            // this server is signed.
            let has_remote = rcpts.iter().any(|r| matches!(r, Recipient::Remote(_)));
            let signature = match (&sign_as, has_remote) {
                (Some(domain), true) => signer
                    .sign(st, domain, &body)
                    .map_err(|e| rexmail_store::StoreError::Invalid(e.to_string()))?,
                _ => Vec::new(),
            };
            let mut outbound = Vec::with_capacity(received.len() + signature.len() + body.len());
            outbound.extend_from_slice(received.as_bytes());
            outbound.extend_from_slice(&signature);
            outbound.extend_from_slice(&body);
            let mut local = format!("Return-Path: <{mail_from}>\r\n").into_bytes();
            local.extend_from_slice(received.as_bytes());
            local.extend_from_slice(&body);
            deliver(st, &mail_from, &rcpts, &local, &outbound)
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
        Err(e) => {
            warn!(session, "delivery failed: {e}");
            send(conn, "451 4.3.0 Temporary server error, try again later").await
        }
    }
}

/// Stores the message for local recipients and queues it for remote ones.
fn deliver(
    st: &Store,
    mail_from: &str,
    rcpts: &[Recipient],
    local: &[u8],
    outbound: &[u8],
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
        for id in &accounts {
            st.deliver_to_inbox(*id, &blob, local.len() as u32)?;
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

//! IMAP4rev1 server (RFC 3501) with the extensions mail apps expect:
//! LITERAL+, SASL-IR, IDLE, UIDPLUS, MOVE, UNSELECT, SPECIAL-USE, NAMESPACE,
//! ID, ENABLE, QUOTA and ACL (RFC 4314). Folders other people share appear
//! under `Shared/<owner>/`.
//!
//! Logins are only accepted over TLS. Every connection works on a snapshot
//! of the selected mailbox (sequence numbers to UIDs) and learns of changes
//! made elsewhere through the store's version counter.

mod envelope;
mod fetch;
mod mime;
mod parse;
mod search;
mod write;

use fetch::{Item, flag_list};
use parse::{Command, SeqSet, Token, parse_command, trailing_literal};
use rexmail_auth::{Authenticator, LoginResult, decode_sasl_plain};
use rexmail_store::{
    Account, GRANTABLE_RIGHTS, Mailbox, MessageMeta, OWNER_RIGHTS, Store, StoreError,
    normalize_rights,
};
use rexmail_tls::{MaybeTls, read_line_limited};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info};
use write::astring;

/// Shared state for all IMAP connections.
pub struct ImapContext {
    pub store: Store,
    pub auth: Arc<Authenticator>,
    pub hostname: String,
    pub tls: Option<TlsAcceptor>,
    /// Inactivity limit once logged in (RFC 3501 asks for at least 30 minutes).
    pub timeout: Duration,
    pub max_message_size: usize,
    /// Most connections handled at once per listener.
    pub max_connections: usize,
}

const MAX_LINE: usize = 16 * 1024;
/// Most connections one client may hold open: a phone, a laptop and a
/// desktop each keep several, and an office may share one address.
const MAX_PER_CLIENT: usize = 100;
const MAX_LITERALS: usize = 64;
const MAX_ERRORS: u32 = 20;
/// Literals in commands other than APPEND stay small.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(60);
const IDLE_POLL: Duration = Duration::from_millis(500);
const FETCH_CHUNK: usize = 64;
const SYSTEM_FLAGS: &[&str] = &["\\Answered", "\\Flagged", "\\Deleted", "\\Seen", "\\Draft"];
/// The namespace other people's shared folders live in.
const SHARED: &str = "Shared";

/// A folder as an IMAP name reaches it: the account's own, or one shared
/// with it as `Shared/<owner>/<name>`, with the rights the account holds.
struct Opened {
    mailbox: Mailbox,
    rights: String,
}

impl Opened {
    fn may(&self, right: char) -> bool {
        self.rights.contains(right)
    }
}

/// Owner and folder of a name in the shared namespace.
fn shared_name(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix(SHARED)?.strip_prefix('/')?;
    let (owner, folder) = rest.split_once('/')?;
    (!owner.is_empty() && !folder.is_empty()).then_some((owner, folder))
}

/// True for `Shared` itself and anything under it.
fn in_shared_namespace(name: &str) -> bool {
    name == SHARED || name.starts_with("Shared/")
}

/// Looks a folder up by its IMAP name for `account`.
fn open_mailbox(st: &Store, account: i64, name: &str) -> Result<Option<Opened>, StoreError> {
    if let Some((owner, folder)) = shared_name(name)
        && let Some(s) = st.shared_mailbox(account, owner, folder)?
    {
        return Ok(Some(Opened {
            mailbox: s.mailbox,
            rights: s.rights,
        }));
    }
    // Otherwise an own folder of that name, like one called `Shared` made
    // before, or through the webmail, stays reachable.
    Ok(st.mailbox(account, name)?.map(|mailbox| Opened {
        mailbox,
        rights: OWNER_RIGHTS.to_owned(),
    }))
}

/// The right a flag change needs: `s` for \Seen, `t` for \Deleted and
/// `w` for everything else.
fn right_for_flag(flag: &str) -> char {
    match flag {
        "\\Seen" => 's',
        "\\Deleted" => 't',
        _ => 'w',
    }
}

fn no_permission<T>(what: &str) -> Result<T, Failure> {
    Err(Failure::No(format!(
        "[NOPERM] You may not {what} in this folder"
    )))
}

/// Accepts connections on `listener` until it fails. With `implicit_tls`
/// the TLS handshake runs before anything else (port 993).
pub async fn serve(
    listener: TcpListener,
    implicit_tls: bool,
    ctx: Arc<ImapContext>,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(ctx.max_connections.max(1)));
    let per_client = rexmail_auth::ConnLimiter::new(MAX_PER_CLIENT);
    let name = if implicit_tls { "imaps" } else { "imap" };
    rexmail_metrics::announce_listener(name);
    loop {
        let (tcp, peer) = listener.accept().await?;
        let (Ok(permit), Some(slot)) = (
            slots.clone().try_acquire_owned(),
            per_client.acquire(peer.ip()),
        ) else {
            rexmail_metrics::connection_refused(name);
            tokio::spawn(async move {
                let mut tcp = tcp;
                let _ = tcp.write_all(b"* BYE Too busy, try again later\r\n").await;
            });
            continue;
        };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _permit = (permit, slot);
            let _open = rexmail_metrics::connection(name);
            if let Err(e) = handle(tcp, peer, implicit_tls, ctx).await {
                debug!(%peer, "imap session ended: {e}");
            }
        });
    }
}

struct Selected {
    id: i64,
    name: String,
    read_only: bool,
    uids: Vec<u32>,
    flags: Vec<Vec<String>>,
    version: u64,
    /// What this account may do here (RFC 4314 letters).
    rights: String,
}

impl Selected {
    fn max_uid(&self) -> u32 {
        self.uids.last().copied().unwrap_or(0)
    }

    /// Snapshot positions (0-based) that a set names.
    fn resolve(&self, set: &SeqSet, uid_mode: bool) -> Vec<usize> {
        if uid_mode {
            let max = self.max_uid();
            (0..self.uids.len())
                .filter(|&i| set.contains(self.uids[i], max))
                .collect()
        } else {
            let n = self.uids.len() as u32;
            (0..self.uids.len())
                .filter(|&i| set.contains(i as u32 + 1, n))
                .collect()
        }
    }

    fn position(&self, uid: u32) -> Option<usize> {
        self.uids.binary_search(&uid).ok()
    }

    /// Removes expunged UIDs and writes their EXPUNGE responses.
    fn expunged(&mut self, removed: &[u32], out: &mut Vec<u8>) {
        let mut pos: Vec<usize> = removed.iter().filter_map(|u| self.position(*u)).collect();
        pos.sort_unstable();
        for &i in pos.iter().rev() {
            out.extend_from_slice(format!("* {} EXPUNGE\r\n", i + 1).as_bytes());
            self.uids.remove(i);
            self.flags.remove(i);
        }
    }
}

struct Session {
    peer: SocketAddr,
    account: Option<Account>,
    selected: Option<Selected>,
    errors: u32,
}

type Conn = BufReader<MaybeTls>;

enum Flow {
    Continue,
    Close,
    StartTls,
}

enum Read {
    Command(Vec<u8>),
    Eof,
    TimedOut,
    /// The command is too large; `close` when its data is already coming.
    TooBig {
        tag: Option<String>,
        close: bool,
    },
}

fn timed_out(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, what.to_owned())
}

async fn write_out(conn: &mut Conn, out: &[u8]) -> io::Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    let w = conn.get_mut();
    w.write_all(out).await?;
    w.flush().await
}

fn line(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.extend_from_slice(b"\r\n");
}

fn tag_of(buf: &[u8]) -> Option<String> {
    let end = buf
        .iter()
        .position(|&c| c == b' ' || c == b'\r' || c == b'\n')?;
    std::str::from_utf8(&buf[..end]).ok().map(str::to_owned)
}

async fn read_command(conn: &mut Conn, limit: usize, wait: Duration) -> io::Result<Read> {
    let mut buf = Vec::new();
    let mut line_buf = Vec::with_capacity(256);
    let mut literals = 0;
    loop {
        let wait_for = if buf.is_empty() { wait } else { LOGIN_TIMEOUT };
        let got = match timeout(wait_for, read_line_limited(conn, &mut line_buf, MAX_LINE)).await {
            Err(_) => return Ok(Read::TimedOut),
            Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
                return Ok(Read::TooBig {
                    tag: tag_of(&buf).or_else(|| tag_of(&line_buf)),
                    close: true,
                });
            }
            Ok(r) => r?,
        };
        if !got {
            return Ok(Read::Eof);
        }
        buf.extend_from_slice(&line_buf);
        let Some((n, plus)) = trailing_literal(&line_buf) else {
            return Ok(Read::Command(buf));
        };
        literals += 1;
        if literals > MAX_LITERALS || buf.len().saturating_add(n) > limit {
            return Ok(Read::TooBig {
                tag: tag_of(&buf),
                close: plus,
            });
        }
        if !plus {
            write_out(conn, b"+ Ready for literal data\r\n").await?;
        }
        let start = buf.len();
        buf.resize(start + n, 0);
        timeout(
            LOGIN_TIMEOUT.max(Duration::from_secs(300)),
            conn.read_exact(&mut buf[start..]),
        )
        .await
        .map_err(|_| timed_out("literal timeout"))??;
    }
}

fn capabilities(ctx: &ImapContext, tls: bool, authed: bool) -> String {
    let mut c = String::from("IMAP4rev1 LITERAL+ SASL-IR ID ENABLE IDLE NAMESPACE UNSELECT");
    if authed {
        c.push_str(" UIDPLUS MOVE SPECIAL-USE CHILDREN QUOTA QUOTA=RES-STORAGE ACL RIGHTS=texk");
    } else if tls {
        c.push_str(" AUTH=PLAIN");
    } else {
        if ctx.tls.is_some() {
            c.push_str(" STARTTLS");
        }
        c.push_str(" LOGINDISABLED");
    }
    c
}

/// Handles one IMAP connection from start to end.
pub async fn handle(
    tcp: TcpStream,
    peer: SocketAddr,
    implicit_tls: bool,
    ctx: Arc<ImapContext>,
) -> io::Result<()> {
    let _ = tcp.set_nodelay(true);
    let mut stream = MaybeTls::Plain(tcp);
    if implicit_tls {
        let Some(tls) = &ctx.tls else {
            return Err(io::Error::other("port 993 needs TLS configured"));
        };
        stream = timeout(LOGIN_TIMEOUT, stream.upgrade(tls))
            .await
            .map_err(|_| timed_out("TLS handshake timeout"))??;
    }
    let mut conn = BufReader::new(stream);
    let mut s = Session {
        peer,
        account: None,
        selected: None,
        errors: 0,
    };
    if ctx.auth.is_blocked(peer.ip()) {
        write_out(
            &mut conn,
            b"* BYE Too many failed logins, try again later\r\n",
        )
        .await?;
        return Ok(());
    }
    let caps = capabilities(&ctx, conn.get_ref().is_tls(), false);
    write_out(
        &mut conn,
        format!(
            "* OK [CAPABILITY {caps}] {} rexmail IMAP ready\r\n",
            ctx.hostname
        )
        .as_bytes(),
    )
    .await?;

    loop {
        let (limit, wait) = if s.account.is_some() {
            (ctx.max_message_size.saturating_add(64 * 1024), ctx.timeout)
        } else {
            (MAX_LINE * 2, LOGIN_TIMEOUT)
        };
        let buf = match read_command(&mut conn, limit, wait).await? {
            Read::Eof => return Ok(()),
            Read::TimedOut => {
                write_out(&mut conn, b"* BYE Idle too long, closing\r\n").await?;
                return Ok(());
            }
            Read::TooBig { tag, close } => {
                let mut out = Vec::new();
                match tag {
                    Some(t) => line(
                        &mut out,
                        &format!("{t} NO [TOOBIG] Command or message too large"),
                    ),
                    None => line(&mut out, "* BAD Command too large"),
                }
                if close {
                    line(&mut out, "* BYE Closing");
                }
                write_out(&mut conn, &out).await?;
                if close {
                    return Ok(());
                }
                continue;
            }
            Read::Command(b) => b,
        };
        let cmd = match parse_command(&buf) {
            Ok(c) => c,
            Err((tag, msg)) => {
                s.errors += 1;
                let mut out = Vec::new();
                line(
                    &mut out,
                    &format!("{} BAD {msg}", tag.as_deref().unwrap_or("*")),
                );
                if s.errors >= MAX_ERRORS {
                    line(&mut out, "* BYE Too many errors");
                    write_out(&mut conn, &out).await?;
                    return Ok(());
                }
                write_out(&mut conn, &out).await?;
                continue;
            }
        };
        let tag = cmd.tag.clone();
        let flow = match dispatch(&mut conn, &ctx, &mut s, cmd).await {
            Ok(f) => f,
            Err(Failure::Io(e)) => return Err(e),
            Err(Failure::Bad(msg)) => {
                s.errors += 1;
                let mut out = Vec::new();
                line(&mut out, &format!("{tag} BAD {msg}"));
                if s.errors >= MAX_ERRORS {
                    line(&mut out, "* BYE Too many errors");
                    write_out(&mut conn, &out).await?;
                    return Ok(());
                }
                write_out(&mut conn, &out).await?;
                Flow::Continue
            }
            Err(Failure::No(msg)) => {
                write_out(&mut conn, format!("{tag} NO {msg}\r\n").as_bytes()).await?;
                Flow::Continue
            }
        };
        match flow {
            Flow::Continue => {}
            Flow::Close => return Ok(()),
            Flow::StartTls => {
                let tls = ctx.tls.clone().ok_or_else(|| io::Error::other("no TLS"))?;
                let plain = std::mem::replace(conn.get_mut(), MaybeTls::Upgrading);
                let upgraded = timeout(LOGIN_TIMEOUT, plain.upgrade(&tls))
                    .await
                    .map_err(|_| timed_out("TLS handshake timeout"))??;
                conn = BufReader::new(upgraded);
            }
        }
    }
}

enum Failure {
    Io(io::Error),
    Bad(String),
    No(String),
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Failure::Io(e)
    }
}

impl From<StoreError> for Failure {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound(_) => Failure::No(format!("[NONEXISTENT] {e}")),
            StoreError::Exists(_) => Failure::No(format!("[ALREADYEXISTS] {e}")),
            StoreError::Invalid(_) => Failure::No(format!("[CANNOT] {e}")),
            other => {
                tracing::error!("imap storage error: {other}");
                Failure::No("[SERVERBUG] Storage error".into())
            }
        }
    }
}

type Res = Result<Flow, Failure>;

/// New flags per UID.
type FlagChanges = Vec<(u32, Vec<String>)>;

fn bad<T>(msg: &str) -> Result<T, Failure> {
    Err(Failure::Bad(msg.to_owned()))
}

fn arg_text(cmd: &Command, i: usize) -> Result<String, Failure> {
    cmd.args
        .get(i)
        .and_then(Token::text)
        .ok_or_else(|| Failure::Bad(format!("{} needs more arguments", cmd.name)))
}

fn mailbox_arg(cmd: &Command, i: usize) -> Result<String, Failure> {
    let name = arg_text(cmd, i)?;
    let name = name.trim_end_matches('/').to_owned();
    if name.eq_ignore_ascii_case("INBOX") {
        return Ok("INBOX".into());
    }
    if name.is_empty()
        || name.len() > 255
        || name.contains("//")
        || name.starts_with('/')
        || name
            .bytes()
            .any(|b| !(0x20..0x7f).contains(&b) || b == b'*' || b == b'%')
    {
        return Err(Failure::No("[CANNOT] Invalid mailbox name".into()));
    }
    Ok(name)
}

async fn dispatch(conn: &mut Conn, ctx: &Arc<ImapContext>, s: &mut Session, cmd: Command) -> Res {
    let tls = conn.get_ref().is_tls();
    let name = cmd.name.clone();
    let authed = s.account.is_some();
    match name.as_str() {
        "CAPABILITY" => {
            let mut out = Vec::new();
            line(
                &mut out,
                &format!("* CAPABILITY {}", capabilities(ctx, tls, authed)),
            );
            line(&mut out, &format!("{} OK CAPABILITY completed", cmd.tag));
            write_out(conn, &out).await?;
            Ok(Flow::Continue)
        }
        "NOOP" | "CHECK" => {
            let mut out = Vec::new();
            refresh(ctx, s, &mut out, true).await?;
            line(&mut out, &format!("{} OK {name} completed", cmd.tag));
            write_out(conn, &out).await?;
            Ok(Flow::Continue)
        }
        "LOGOUT" => {
            write_out(
                conn,
                format!(
                    "* BYE rexmail says goodbye\r\n{} OK LOGOUT completed\r\n",
                    cmd.tag
                )
                .as_bytes(),
            )
            .await?;
            Ok(Flow::Close)
        }
        "ID" => {
            write_out(
                conn,
                format!(
                    "* ID (\"name\" \"rexmail\")\r\n{} OK ID completed\r\n",
                    cmd.tag
                )
                .as_bytes(),
            )
            .await?;
            Ok(Flow::Continue)
        }
        "STARTTLS" => {
            if tls || ctx.tls.is_none() {
                return bad("TLS is not available here");
            }
            if !conn.buffer().is_empty() {
                // Data sent after STARTTLS in the same packet would be read
                // as if it came over TLS.
                write_out(conn, b"* BYE Data after STARTTLS is not allowed\r\n").await?;
                return Ok(Flow::Close);
            }
            write_out(
                conn,
                format!("{} OK Begin TLS negotiation now\r\n", cmd.tag).as_bytes(),
            )
            .await?;
            Ok(Flow::StartTls)
        }
        "LOGIN" | "AUTHENTICATE" if authed => bad("Already logged in"),
        "LOGIN" => {
            if !tls {
                return Err(Failure::No(
                    "[PRIVACYREQUIRED] Use STARTTLS or port 993 first".into(),
                ));
            }
            let user = arg_text(&cmd, 0)?;
            let pass = arg_text(&cmd, 1)?;
            login(conn, ctx, s, &cmd.tag, &user, &pass).await
        }
        "AUTHENTICATE" => {
            if !tls {
                return Err(Failure::No(
                    "[PRIVACYREQUIRED] Use STARTTLS or port 993 first".into(),
                ));
            }
            let mech = arg_text(&cmd, 0)?;
            if !mech.eq_ignore_ascii_case("PLAIN") {
                return Err(Failure::No("Only AUTHENTICATE PLAIN is supported".into()));
            }
            let response = match cmd.args.get(1).and_then(Token::text) {
                Some(ir) if ir == "=" => String::new(),
                Some(ir) => ir,
                None => {
                    write_out(conn, b"+ \r\n").await?;
                    let mut l = Vec::new();
                    let ok = timeout(LOGIN_TIMEOUT, read_line_limited(conn, &mut l, MAX_LINE))
                        .await
                        .map_err(|_| timed_out("authentication timeout"))??;
                    if !ok {
                        return Ok(Flow::Close);
                    }
                    String::from_utf8_lossy(&l).trim().to_owned()
                }
            };
            if response == "*" {
                return bad("Authentication cancelled");
            }
            match decode_sasl_plain(response.as_bytes()) {
                Some((user, pass)) => login(conn, ctx, s, &cmd.tag, &user, &pass).await,
                None => bad("Invalid PLAIN response"),
            }
        }
        _ if !authed => bad("Log in first"),
        "ENABLE" => {
            write_out(
                conn,
                format!("* ENABLED\r\n{} OK ENABLE completed\r\n", cmd.tag).as_bytes(),
            )
            .await?;
            Ok(Flow::Continue)
        }
        "NAMESPACE" => {
            write_out(
                conn,
                format!(
                    "* NAMESPACE ((\"\" \"/\")) NIL ((\"Shared/\" \"/\"))\r\n{} OK NAMESPACE completed\r\n",
                    cmd.tag
                )
                .as_bytes(),
            )
            .await?;
            Ok(Flow::Continue)
        }
        "SELECT" | "EXAMINE" => select(conn, ctx, s, &cmd, name == "EXAMINE").await,
        "LIST" | "LSUB" => list(conn, ctx, s, &cmd, name == "LSUB").await,
        "STATUS" => status(conn, ctx, s, &cmd).await,
        "CREATE" | "DELETE" | "RENAME" | "SUBSCRIBE" | "UNSUBSCRIBE" => {
            manage(conn, ctx, s, &cmd).await
        }
        "APPEND" => append(conn, ctx, s, &cmd).await,
        "IDLE" => idle(conn, ctx, s, &cmd).await,
        "GETQUOTA" | "GETQUOTAROOT" => get_quota(conn, ctx, s, &cmd, name == "GETQUOTAROOT").await,
        "MYRIGHTS" | "GETACL" | "SETACL" | "DELETEACL" | "LISTRIGHTS" => {
            acl(conn, ctx, s, &cmd).await
        }
        "SETQUOTA" => Err(Failure::No(
            "[NOPERM] Only an administrator can change quotas".into(),
        )),
        _ if s.selected.is_none() => bad("Select a mailbox first"),
        "CLOSE" | "UNSELECT" => {
            let sel = s.selected.take().expect("selected");
            if name == "CLOSE" && !sel.read_only && sel.rights.contains('e') {
                let id = sel.id;
                ctx.store.run(move |st| st.expunge(id, None)).await?;
            }
            write_out(
                conn,
                format!("{} OK {name} completed\r\n", cmd.tag).as_bytes(),
            )
            .await?;
            Ok(Flow::Continue)
        }
        "EXPUNGE" | "UID EXPUNGE" => expunge(conn, ctx, s, &cmd, name == "UID EXPUNGE").await,
        "SEARCH" | "UID SEARCH" => search(conn, ctx, s, &cmd, name == "UID SEARCH").await,
        "FETCH" | "UID FETCH" => fetch(conn, ctx, s, &cmd, name == "UID FETCH").await,
        "STORE" | "UID STORE" => store(conn, ctx, s, &cmd, name == "UID STORE").await,
        "COPY" | "UID COPY" | "MOVE" | "UID MOVE" => {
            let uid_mode = name.starts_with("UID ");
            let is_move = name.ends_with("MOVE");
            copy(conn, ctx, s, &cmd, uid_mode, is_move).await
        }
        _ => bad(&format!("Unknown command {name}")),
    }
}

async fn login(
    conn: &mut Conn,
    ctx: &Arc<ImapContext>,
    s: &mut Session,
    tag: &str,
    user: &str,
    pass: &str,
) -> Res {
    match ctx
        .auth
        .login(s.peer.ip(), user, pass, rexmail_store::Protocol::Imap)
        .await
    {
        LoginResult::Ok(acc) => {
            info!(peer = %s.peer, user = %acc.address, "imap login");
            s.account = Some(acc);
            let caps = capabilities(ctx, true, true);
            write_out(
                conn,
                format!("{tag} OK [CAPABILITY {caps}] Logged in\r\n").as_bytes(),
            )
            .await?;
            Ok(Flow::Continue)
        }
        LoginResult::BadCredentials => {
            info!(peer = %s.peer, "imap login failed");
            Err(Failure::No(
                "[AUTHENTICATIONFAILED] Wrong user name or password".into(),
            ))
        }
        LoginResult::NeedsAppPassword => {
            info!(peer = %s.peer, "imap login needs an app password");
            Err(Failure::No(
                "[AUTHENTICATIONFAILED] This account uses two-step sign-in; use an app password from the web panel".into(),
            ))
        }
        LoginResult::Blocked => {
            write_out(
                conn,
                format!(
                    "{tag} NO [UNAVAILABLE] Too many failed logins\r\n* BYE Try again later\r\n"
                )
                .as_bytes(),
            )
            .await?;
            Ok(Flow::Close)
        }
    }
}

fn account_id(s: &Session) -> i64 {
    s.account.as_ref().map_or(0, |a| a.id)
}

/// Reports changes made by other connections: new messages, flag changes
/// and, when allowed, expunges.
async fn refresh(
    ctx: &ImapContext,
    s: &mut Session,
    out: &mut Vec<u8>,
    allow_expunge: bool,
) -> Result<(), Failure> {
    let Some(sel) = s.selected.as_mut() else {
        return Ok(());
    };
    let version = ctx.store.version();
    if version == sel.version {
        return Ok(());
    }
    let id = sel.id;
    let msgs = ctx.store.run(move |st| st.messages(id)).await?;
    let present: HashMap<u32, &Vec<String>> = msgs.iter().map(|m| (m.uid, &m.flags)).collect();
    let mut pending = false;
    if allow_expunge {
        let gone: Vec<u32> = sel
            .uids
            .iter()
            .copied()
            .filter(|u| !present.contains_key(u))
            .collect();
        sel.expunged(&gone, out);
    }
    for i in 0..sel.uids.len() {
        match present.get(&sel.uids[i]) {
            Some(f) if **f != sel.flags[i] => {
                sel.flags[i] = (*f).clone();
                let mut l = format!("* {} FETCH (UID {} FLAGS ", i + 1, sel.uids[i]).into_bytes();
                flag_list(&sel.flags[i], &mut l);
                l.extend_from_slice(b")\r\n");
                out.extend_from_slice(&l);
            }
            Some(_) => {}
            None => pending = true,
        }
    }
    let max = sel.max_uid();
    let before = sel.uids.len();
    for m in msgs.iter().filter(|m| m.uid > max) {
        sel.uids.push(m.uid);
        sel.flags.push(m.flags.clone());
    }
    if sel.uids.len() != before {
        line(out, &format!("* {} EXISTS", sel.uids.len()));
    }
    if !pending {
        sel.version = version;
    }
    Ok(())
}

fn mailbox_flags(msgs: &[MessageMeta]) -> Vec<String> {
    let mut flags: Vec<String> = SYSTEM_FLAGS.iter().map(|f| (*f).to_owned()).collect();
    for m in msgs {
        for f in &m.flags {
            if !flags.iter().any(|x| x.eq_ignore_ascii_case(f)) && flags.len() < 256 {
                flags.push(f.clone());
            }
        }
    }
    flags
}

async fn select(
    conn: &mut Conn,
    ctx: &ImapContext,
    s: &mut Session,
    cmd: &Command,
    read_only: bool,
) -> Res {
    let name = mailbox_arg(cmd, 0)?;
    let name_arg = name.clone();
    s.selected = None;
    let acc = account_id(s);
    let version = ctx.store.version();
    let found = ctx
        .store
        .run(move |st| -> Result<_, StoreError> {
            match open_mailbox(st, acc, &name)? {
                Some(o) if o.may('r') => {
                    let msgs = st.messages(o.mailbox.id)?;
                    Ok(Some((o, msgs)))
                }
                _ => Ok(None),
            }
        })
        .await?;
    let Some((opened, msgs)) = found else {
        return Err(Failure::No("[NONEXISTENT] No such mailbox".into()));
    };
    // Read-write only with a right that changes something.
    let read_only = read_only
        || !["s", "w", "t", "e", "i"]
            .iter()
            .any(|r| opened.rights.contains(r));
    let mut permanent: Vec<&str> = SYSTEM_FLAGS
        .iter()
        .copied()
        .filter(|f| opened.may(right_for_flag(f)))
        .collect();
    if opened.may('w') {
        permanent.push("\\*");
    }
    let mb = &opened.mailbox;
    let mut out = Vec::new();
    let flags = mailbox_flags(&msgs);
    line(&mut out, &format!("* FLAGS ({})", flags.join(" ")));
    line(&mut out, &format!("* {} EXISTS", msgs.len()));
    line(&mut out, "* 0 RECENT");
    if let Some(i) = msgs
        .iter()
        .position(|m| !m.flags.iter().any(|f| f == "\\Seen"))
    {
        line(&mut out, &format!("* OK [UNSEEN {}] First unseen", i + 1));
    }
    line(
        &mut out,
        &format!("* OK [UIDVALIDITY {}] UIDs valid", mb.uid_validity),
    );
    line(
        &mut out,
        &format!("* OK [UIDNEXT {}] Predicted next UID", mb.uid_next),
    );
    if read_only {
        line(&mut out, "* OK [PERMANENTFLAGS ()] Read-only mailbox");
    } else {
        line(
            &mut out,
            &format!(
                "* OK [PERMANENTFLAGS ({})] Flags permitted",
                permanent.join(" ")
            ),
        );
    }
    line(
        &mut out,
        &format!(
            "{} OK [{}] {} completed",
            cmd.tag,
            if read_only { "READ-ONLY" } else { "READ-WRITE" },
            cmd.name
        ),
    );
    let display = if opened.mailbox.account_id == acc {
        mb.name.clone()
    } else {
        name_arg
    };
    s.selected = Some(Selected {
        id: mb.id,
        name: display,
        read_only,
        rights: opened.rights.clone(),
        uids: msgs.iter().map(|m| m.uid).collect(),
        flags: msgs.iter().map(|m| m.flags.clone()).collect(),
        version,
    });
    write_out(conn, &out).await?;
    Ok(Flow::Continue)
}

/// IMAP LIST wildcard match: `*` matches anything, `%` anything but `/`.
fn wildcard(pat: &[u8], name: &[u8]) -> bool {
    // Dynamic programming over (pattern, name) positions; no backtracking.
    let mut prev = vec![false; name.len() + 1];
    prev[0] = true;
    for &p in pat {
        let mut cur = vec![false; name.len() + 1];
        match p {
            b'*' | b'%' => {
                cur[0] = prev[0];
                for j in 1..=name.len() {
                    let can_extend = p == b'*' || name[j - 1] != b'/';
                    cur[j] = prev[j] || (cur[j - 1] && can_extend);
                }
            }
            c => {
                for j in 1..=name.len() {
                    cur[j] = prev[j - 1] && name[j - 1] == c;
                }
            }
        }
        prev = cur;
    }
    prev[name.len()]
}

fn special_use(name: &str) -> Option<&'static str> {
    match name {
        "Sent" => Some("\\Sent"),
        "Drafts" => Some("\\Drafts"),
        "Junk" => Some("\\Junk"),
        "Trash" => Some("\\Trash"),
        "Archive" => Some("\\Archive"),
        _ => None,
    }
}

async fn list(
    conn: &mut Conn,
    ctx: &ImapContext,
    s: &mut Session,
    cmd: &Command,
    lsub: bool,
) -> Res {
    // LIST-EXTENDED selection options in front are ignored.
    let plain: Vec<String> = cmd
        .args
        .iter()
        .filter(|t| !matches!(t, Token::List(_)))
        .filter_map(Token::text)
        .collect();
    let (reference, pattern) = match plain.as_slice() {
        [r, p, ..] => (r.clone(), p.clone()),
        _ => return bad("LIST needs a reference and a pattern"),
    };
    let mut out = Vec::new();
    if pattern.is_empty() {
        line(&mut out, "* LIST (\\Noselect) \"/\" \"\"");
        line(&mut out, &format!("{} OK {} completed", cmd.tag, cmd.name));
        write_out(conn, &out).await?;
        return Ok(Flow::Continue);
    }
    let full = format!("{reference}{pattern}");
    let acc = account_id(s);
    let (mut boxes, shared) = ctx
        .store
        .run(move |st| -> Result<_, StoreError> { Ok((st.mailboxes(acc)?, st.shared_with(acc)?)) })
        .await?;
    // INBOX first, the rest by name.
    boxes.sort_by(|a, b| (a.name != "INBOX", &a.name).cmp(&(b.name != "INBOX", &b.name)));
    // (name, selectable, special use); own folders, then shared ones with
    // the levels above them that can't be selected.
    let mut entries: Vec<(String, bool, Option<&str>)> = boxes
        .iter()
        .filter(|b| !lsub || b.subscribed)
        .map(|b| (b.name.clone(), true, special_use(&b.name)))
        .collect();
    let mut owners: Vec<&str> = Vec::new();
    for sh in &shared {
        if !owners.contains(&sh.owner.as_str()) {
            if owners.is_empty() {
                entries.push((SHARED.to_owned(), false, None));
            }
            owners.push(&sh.owner);
            entries.push((format!("{SHARED}/{}", sh.owner), false, None));
        }
        entries.push((
            format!("{SHARED}/{}/{}", sh.owner, sh.mailbox.name),
            true,
            None,
        ));
    }
    // An own folder that has the name of a level above shared ones stands
    // in for it.
    let mut seen = std::collections::HashSet::new();
    entries.retain(|e| seen.insert(e.0.clone()));
    let names: Vec<String> = entries.iter().map(|e| e.0.clone()).collect();
    for (name, selectable, special) in &entries {
        let matched = if name == "INBOX" {
            wildcard(full.to_ascii_uppercase().as_bytes(), b"INBOX")
        } else {
            wildcard(full.as_bytes(), name.as_bytes())
        };
        if !matched {
            continue;
        }
        let prefix = format!("{name}/");
        let mut attrs = vec![if names.iter().any(|n| n.starts_with(&prefix)) {
            "\\HasChildren"
        } else {
            "\\HasNoChildren"
        }];
        if !selectable {
            attrs.insert(0, "\\Noselect");
        }
        if let Some(u) = special {
            attrs.push(u);
        }
        if lsub {
            attrs.retain(|a| !a.starts_with("\\Has"));
        }
        let mut l = format!("* {} ({}) \"/\" ", cmd.name, attrs.join(" ")).into_bytes();
        astring(&mut l, name);
        l.extend_from_slice(b"\r\n");
        out.extend_from_slice(&l);
    }
    line(&mut out, &format!("{} OK {} completed", cmd.tag, cmd.name));
    write_out(conn, &out).await?;
    Ok(Flow::Continue)
}

async fn status(conn: &mut Conn, ctx: &ImapContext, s: &mut Session, cmd: &Command) -> Res {
    let name = mailbox_arg(cmd, 0)?;
    let Some(Token::List(items)) = cmd.args.get(1) else {
        return bad("STATUS needs a list of items");
    };
    let items: Vec<String> = items.iter().filter_map(Token::atom_upper).collect();
    let acc = account_id(s);
    let n2 = name.clone();
    let found = ctx
        .store
        .run(move |st| -> Result<_, StoreError> {
            match open_mailbox(st, acc, &n2)? {
                Some(o) if o.may('r') => {
                    let msgs = st.messages(o.mailbox.id)?;
                    Ok(Some((o.mailbox, msgs)))
                }
                _ => Ok(None),
            }
        })
        .await?;
    let Some((mb, msgs)) = found else {
        return Err(Failure::No("[NONEXISTENT] No such mailbox".into()));
    };
    let mut parts = Vec::new();
    for it in &items {
        let v: u64 = match it.as_str() {
            "MESSAGES" => msgs.len() as u64,
            "RECENT" => 0,
            "UIDNEXT" => mb.uid_next.into(),
            "UIDVALIDITY" => mb.uid_validity.into(),
            "UNSEEN" => msgs
                .iter()
                .filter(|m| !m.flags.iter().any(|f| f == "\\Seen"))
                .count() as u64,
            "SIZE" => msgs.iter().map(|m| u64::from(m.size)).sum(),
            _ => return bad(&format!("Unknown STATUS item {it}")),
        };
        parts.push(format!("{it} {v}"));
    }
    let mut l = b"* STATUS ".to_vec();
    astring(
        &mut l,
        if mb.account_id == acc {
            &mb.name
        } else {
            &name
        },
    );
    l.extend_from_slice(format!(" ({})\r\n", parts.join(" ")).as_bytes());
    l.extend_from_slice(format!("{} OK STATUS completed\r\n", cmd.tag).as_bytes());
    write_out(conn, &l).await?;
    Ok(Flow::Continue)
}

async fn manage(conn: &mut Conn, ctx: &ImapContext, s: &mut Session, cmd: &Command) -> Res {
    let acc = account_id(s);
    let name = mailbox_arg(cmd, 0)?;
    let op = cmd.name.clone();
    let target = if op == "RENAME" {
        Some(mailbox_arg(cmd, 1)?)
    } else {
        None
    };
    // Own folders under `Shared` made before (or through the webmail) can
    // still be renamed away, deleted and subscribed; no new ones go there.
    let own = if in_shared_namespace(&name) && op != "CREATE" {
        let n = name.clone();
        ctx.store
            .run(move |st| Ok::<_, StoreError>(st.mailbox(acc, &n)?.is_some()))
            .await?
    } else {
        false
    };
    if (in_shared_namespace(&name) && !own) || target.as_deref().is_some_and(in_shared_namespace) {
        if op == "SUBSCRIBE" || op == "UNSUBSCRIBE" {
            // Shared folders always show; nothing to keep.
            let n = name.clone();
            let found = ctx
                .store
                .run(move |st| Ok::<_, StoreError>(open_mailbox(st, acc, &n)?.is_some()))
                .await?;
            if !found {
                return Err(Failure::No("[NONEXISTENT] No such mailbox".into()));
            }
            write_out(
                conn,
                format!("{} OK {} completed\r\n", cmd.tag, cmd.name).as_bytes(),
            )
            .await?;
            return Ok(Flow::Continue);
        }
        return Err(Failure::No(format!(
            "[NOPERM] Folders under {SHARED}/ belong to the people who share them"
        )));
    }
    if op == "DELETE" && s.selected.as_ref().is_some_and(|sel| sel.name == name) {
        s.selected = None;
    }
    ctx.store
        .run(move |st| -> Result<(), StoreError> {
            match op.as_str() {
                "CREATE" => {
                    // Create missing parents too, as RFC 3501 suggests.
                    let mut path = String::new();
                    for (i, part) in name.split('/').enumerate() {
                        if i > 0 {
                            path.push('/');
                        }
                        path.push_str(part);
                        if st.mailbox(acc, &path)?.is_none() {
                            st.create_mailbox(acc, &path)?;
                        } else if path == name {
                            return Err(StoreError::Exists(name.clone()));
                        }
                    }
                    Ok(())
                }
                "DELETE" => st.delete_mailbox(acc, &name),
                "RENAME" => {
                    let to = target.expect("target");
                    let prefix = format!("{name}/");
                    let children: Vec<String> = st
                        .mailboxes(acc)?
                        .into_iter()
                        .map(|b| b.name)
                        .filter(|n| n.starts_with(&prefix))
                        .collect();
                    st.rename_mailbox(acc, &name, &to)?;
                    for c in children {
                        let new = format!("{to}/{}", &c[prefix.len()..]);
                        st.rename_mailbox(acc, &c, &new)?;
                    }
                    Ok(())
                }
                "SUBSCRIBE" => st.set_subscribed(acc, &name, true),
                _ => st.set_subscribed(acc, &name, false),
            }
        })
        .await?;
    write_out(
        conn,
        format!("{} OK {} completed\r\n", cmd.tag, cmd.name).as_bytes(),
    )
    .await?;
    Ok(Flow::Continue)
}

fn normalize_flag(f: &str) -> Result<String, Failure> {
    if let Some(sys) = SYSTEM_FLAGS.iter().find(|s| s.eq_ignore_ascii_case(f)) {
        return Ok((*sys).to_owned());
    }
    let keyword = !f.is_empty()
        && f.len() <= 64
        && !f.starts_with('\\')
        && f.bytes().all(|c| {
            c.is_ascii_graphic()
                && !matches!(c, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
        });
    if keyword {
        Ok(f.to_owned())
    } else {
        Err(Failure::Bad(format!("Invalid flag {f}")))
    }
}

fn parse_flags(tokens: &[Token]) -> Result<Vec<String>, Failure> {
    let mut out: Vec<String> = Vec::new();
    for t in tokens {
        match t {
            Token::List(items) => {
                for i in items {
                    let Token::Atom(a) = i else {
                        return bad("Invalid flag");
                    };
                    out.push(normalize_flag(a)?);
                }
            }
            Token::Atom(a) => out.push(normalize_flag(a)?),
            _ => return bad("Invalid flag"),
        }
    }
    out.dedup();
    if out.len() > 64 {
        return bad("Too many flags");
    }
    Ok(out)
}

async fn append(conn: &mut Conn, ctx: &ImapContext, s: &mut Session, cmd: &Command) -> Res {
    let name = mailbox_arg(cmd, 0)?;
    let Some(Token::Str(message)) = cmd.args.last() else {
        return bad("APPEND needs the message as a literal");
    };
    if cmd.args.len() < 2 || cmd.args.len() > 4 {
        return bad("Wrong APPEND arguments");
    }
    let mut flags = Vec::new();
    let mut date = None;
    for t in &cmd.args[1..cmd.args.len() - 1] {
        match t {
            Token::List(_) => flags = parse_flags(std::slice::from_ref(t))?,
            Token::Str(d) => {
                date = Some(
                    rexmail_store::time::parse_imap_datetime(&String::from_utf8_lossy(d))
                        .ok_or_else(|| Failure::Bad("Invalid date-time".into()))?,
                )
            }
            _ => return bad("Wrong APPEND arguments"),
        }
    }
    if message.len() > ctx.max_message_size {
        return Err(Failure::No("[TOOBIG] Message too large".into()));
    }
    if message.is_empty() {
        return bad("Empty message");
    }
    let acc = account_id(s);
    let message = message.clone();
    let date = date.unwrap_or_else(rexmail_store::now);
    let res = ctx
        .store
        .run(move |st| -> Result<_, StoreError> {
            let Some(o) = open_mailbox(st, acc, &name)? else {
                return Ok(None);
            };
            if !o.may('i') {
                return Ok(Some(Err(())));
            }
            // Flags this account may not set are left off (RFC 4314).
            let flags: Vec<String> = flags
                .into_iter()
                .filter(|f| o.may(right_for_flag(f)))
                .collect();
            let mb = o.mailbox;
            if st
                .quota_check(mb.account_id, message.len() as u64)?
                .is_some()
            {
                return Ok(Some(Ok(None)));
            }
            let blob = st.put_blob(&message)?;
            let uid = st.append(mb.id, &blob, message.len() as u32, date, &flags)?;
            Ok(Some(Ok(Some((mb.uid_validity, uid)))))
        })
        .await?;
    let Some(res) = res else {
        return Err(Failure::No("[TRYCREATE] No such mailbox".into()));
    };
    let Ok(res) = res else {
        return no_permission("add messages");
    };
    let Some((validity, uid)) = res else {
        return Err(Failure::No("[OVERQUOTA] The mailbox is full".into()));
    };
    let mut out = Vec::new();
    refresh(ctx, s, &mut out, true).await?;
    line(
        &mut out,
        &format!(
            "{} OK [APPENDUID {validity} {uid}] APPEND completed",
            cmd.tag
        ),
    );
    write_out(conn, &out).await?;
    Ok(Flow::Continue)
}

/// GETQUOTA and GETQUOTAROOT (RFC 9208). The account has one quota root,
/// "", which counts every mailbox: its own quota, or its domain's when it
/// has none of its own.
async fn get_quota(
    conn: &mut Conn,
    ctx: &ImapContext,
    s: &mut Session,
    cmd: &Command,
    by_mailbox: bool,
) -> Res {
    let arg = if by_mailbox {
        mailbox_arg(cmd, 0)?
    } else {
        arg_text(cmd, 0)?
    };
    let acc = account_id(s);
    let mailbox = arg.clone();
    let (exists, usage) = ctx
        .store
        .run(move |st| -> Result<_, StoreError> {
            let exists = !by_mailbox || open_mailbox(st, acc, &mailbox)?.is_some();
            Ok((exists, st.usage(acc)?))
        })
        .await?;
    if !exists {
        return Err(Failure::No("[NONEXISTENT] No such mailbox".into()));
    }
    let limit = if usage.quota_bytes > 0 {
        Some((usage.used_bytes, usage.quota_bytes))
    } else if usage.domain_quota_bytes > 0 {
        Some((usage.domain_used_bytes, usage.domain_quota_bytes))
    } else {
        None
    };
    let mut out = Vec::new();
    if by_mailbox {
        let mut l = b"* QUOTAROOT ".to_vec();
        write::astring(&mut l, &arg);
        if limit.is_some() {
            l.extend_from_slice(b" \"\"");
        }
        l.extend_from_slice(b"\r\n");
        out.extend_from_slice(&l);
    } else if !arg.is_empty() || limit.is_none() {
        return Err(Failure::No("[NONEXISTENT] No such quota root".into()));
    }
    if let Some((used, max)) = limit {
        line(
            &mut out,
            &format!(
                "* QUOTA \"\" (STORAGE {} {})",
                used.div_ceil(1024),
                max / 1024
            ),
        );
    }
    line(&mut out, &format!("{} OK {} completed", cmd.tag, cmd.name));
    write_out(conn, &out).await?;
    Ok(Flow::Continue)
}

async fn idle(conn: &mut Conn, ctx: &ImapContext, s: &mut Session, cmd: &Command) -> Res {
    write_out(conn, b"+ idling\r\n").await?;
    let deadline = Instant::now() + ctx.timeout;
    loop {
        enum Ev {
            Input,
            Tick,
        }
        let ev = tokio::select! {
            r = conn.fill_buf() => {
                if r?.is_empty() {
                    return Ok(Flow::Close);
                }
                Ev::Input
            }
            _ = sleep(IDLE_POLL) => Ev::Tick,
        };
        match ev {
            Ev::Input => {
                let mut l = Vec::new();
                let ok = timeout(LOGIN_TIMEOUT, read_line_limited(conn, &mut l, MAX_LINE))
                    .await
                    .map_err(|_| timed_out("idle timeout"))??;
                if !ok {
                    return Ok(Flow::Close);
                }
                let mut out = Vec::new();
                refresh(ctx, s, &mut out, true).await?;
                if String::from_utf8_lossy(&l)
                    .trim()
                    .eq_ignore_ascii_case("DONE")
                {
                    line(&mut out, &format!("{} OK IDLE terminated", cmd.tag));
                    write_out(conn, &out).await?;
                    return Ok(Flow::Continue);
                }
                line(&mut out, &format!("{} BAD Expected DONE", cmd.tag));
                write_out(conn, &out).await?;
                return Ok(Flow::Continue);
            }
            Ev::Tick => {
                if Instant::now() >= deadline {
                    write_out(conn, b"* BYE Idle too long, closing\r\n").await?;
                    return Ok(Flow::Close);
                }
                let mut out = Vec::new();
                refresh(ctx, s, &mut out, true).await?;
                write_out(conn, &out).await?;
            }
        }
    }
}

fn set_arg(cmd: &Command, i: usize) -> Result<SeqSet, Failure> {
    let t = arg_text(cmd, i)?;
    SeqSet::parse(&t).ok_or_else(|| Failure::Bad("Invalid sequence set".into()))
}

/// Writes a UID list compactly, like `3:5,9`.
fn uid_set(uids: &[u32]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < uids.len() {
        let start = uids[i];
        let mut end = start;
        while i + 1 < uids.len() && uids[i + 1] == end + 1 {
            i += 1;
            end = uids[i];
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}:{end}"));
        }
        i += 1;
    }
    out
}

async fn expunge(
    conn: &mut Conn,
    ctx: &ImapContext,
    s: &mut Session,
    cmd: &Command,
    uid_mode: bool,
) -> Res {
    let sel = s.selected.as_ref().expect("selected");
    if sel.read_only {
        return Err(Failure::No("[READ-ONLY] Mailbox is read-only".into()));
    }
    if !sel.rights.contains('e') {
        return no_permission("expunge messages");
    }
    let only = if uid_mode {
        let set = set_arg(cmd, 0)?;
        Some(
            sel.resolve(&set, true)
                .into_iter()
                .map(|i| sel.uids[i])
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };
    let id = sel.id;
    let removed = ctx
        .store
        .run(move |st| st.expunge(id, only.as_deref()))
        .await?;
    let mut out = Vec::new();
    s.selected
        .as_mut()
        .expect("selected")
        .expunged(&removed, &mut out);
    refresh(ctx, s, &mut out, true).await?;
    line(&mut out, &format!("{} OK {} completed", cmd.tag, cmd.name));
    write_out(conn, &out).await?;
    Ok(Flow::Continue)
}

async fn search(
    conn: &mut Conn,
    ctx: &ImapContext,
    s: &mut Session,
    cmd: &Command,
    uid_mode: bool,
) -> Res {
    let mut args = &cmd.args[..];
    if args.first().and_then(Token::atom_upper).as_deref() == Some("CHARSET") {
        let cs = args.get(1).and_then(Token::text).unwrap_or_default();
        if !cs.eq_ignore_ascii_case("UTF-8") && !cs.eq_ignore_ascii_case("US-ASCII") {
            return Err(Failure::No(
                "[BADCHARSET (UTF-8 US-ASCII)] Unsupported charset".into(),
            ));
        }
        args = &args[2.min(args.len())..];
    }
    let key = search::parse_keys(args).map_err(Failure::Bad)?;
    let mut out = Vec::new();
    refresh(ctx, s, &mut out, uid_mode).await?;
    let sel = s.selected.as_ref().expect("selected");
    let id = sel.id;
    let uids = sel.uids.clone();
    let need = search::needs_content(&key);
    let hits = ctx
        .store
        .run(move |st| -> Result<Vec<(u32, u32)>, StoreError> {
            let metas: HashMap<u32, MessageMeta> =
                st.messages(id)?.into_iter().map(|m| (m.uid, m)).collect();
            let max_seq = uids.len() as u32;
            let max_uid = uids.last().copied().unwrap_or(0);
            let mut hits = Vec::new();
            for (i, uid) in uids.iter().enumerate() {
                let Some(meta) = metas.get(uid) else { continue };
                let raw = if need {
                    st.read_blob(&meta.blob).ok()
                } else {
                    None
                };
                let c = search::Candidate {
                    seq: i as u32 + 1,
                    max_seq,
                    max_uid,
                    meta,
                    raw: raw.as_deref(),
                };
                if search::matches(&key, &c) {
                    hits.push((i as u32 + 1, *uid));
                }
            }
            Ok(hits)
        })
        .await?;
    let mut l = String::from("* SEARCH");
    for (seq, uid) in hits {
        l.push(' ');
        l.push_str(&(if uid_mode { uid } else { seq }).to_string());
    }
    line(&mut out, &l);
    line(&mut out, &format!("{} OK {} completed", cmd.tag, cmd.name));
    write_out(conn, &out).await?;
    Ok(Flow::Continue)
}

async fn fetch(
    conn: &mut Conn,
    ctx: &ImapContext,
    s: &mut Session,
    cmd: &Command,
    uid_mode: bool,
) -> Res {
    let set = set_arg(cmd, 0)?;
    let Some(spec) = cmd.args.get(1) else {
        return bad("FETCH needs data items");
    };
    let mut items = fetch::parse_items(spec).map_err(Failure::Bad)?;
    if uid_mode && !items.contains(&Item::Uid) {
        items.insert(0, Item::Uid);
    }
    let mut out = Vec::new();
    refresh(ctx, s, &mut out, uid_mode).await?;
    write_out(conn, &out).await?;
    let sel = s.selected.as_ref().expect("selected");
    let read_only = sel.read_only;
    let id = sel.id;
    let targets: Vec<(usize, u32)> = sel
        .resolve(&set, uid_mode)
        .into_iter()
        .map(|i| (i, sel.uids[i]))
        .collect();
    let need = items.iter().any(Item::needs_content);
    let set_seen = !read_only && sel.rights.contains('s') && items.iter().any(Item::sets_seen);
    let mut items_with_flags = items.clone();
    if set_seen && !items.contains(&Item::Flags) {
        items_with_flags.push(Item::Flags);
    }
    let metas: Arc<HashMap<u32, MessageMeta>> = Arc::new(
        ctx.store
            .run(move |st| st.messages(id))
            .await?
            .into_iter()
            .map(|m| (m.uid, m))
            .collect(),
    );
    for chunk in targets.chunks(FETCH_CHUNK) {
        let chunk = chunk.to_vec();
        let metas = metas.clone();
        let items = items.clone();
        let items_with_flags = items_with_flags.clone();
        let (buf, seen) = ctx
            .store
            .run(move |st| -> Result<(Vec<u8>, FlagChanges), StoreError> {
                let mut buf = Vec::new();
                let mut seen = Vec::new();
                for (i, uid) in chunk {
                    let Some(meta) = metas.get(&uid) else {
                        continue;
                    };
                    let mut meta = meta.clone();
                    let mut list = &items;
                    if set_seen && !meta.flags.iter().any(|f| f == "\\Seen") {
                        meta.flags.push("\\Seen".into());
                        seen.push((uid, meta.flags.clone()));
                        list = &items_with_flags;
                    }
                    let raw = if need {
                        match st.read_blob(&meta.blob) {
                            Ok(r) => Some(r),
                            Err(e) => {
                                tracing::error!(uid, "cannot read message: {e}");
                                continue;
                            }
                        }
                    } else {
                        None
                    };
                    fetch::write_fetch(i + 1, &meta, raw.as_deref(), list, &mut buf);
                }
                if !seen.is_empty() {
                    st.set_flags_many(id, &seen)?;
                }
                Ok((buf, seen))
            })
            .await?;
        if let Some(sel) = s.selected.as_mut() {
            for (uid, flags) in seen {
                if let Some(p) = sel.position(uid) {
                    sel.flags[p] = flags;
                }
            }
        }
        write_out(conn, &buf).await?;
    }
    write_out(
        conn,
        format!("{} OK {} completed\r\n", cmd.tag, cmd.name).as_bytes(),
    )
    .await?;
    Ok(Flow::Continue)
}

async fn store(
    conn: &mut Conn,
    ctx: &ImapContext,
    s: &mut Session,
    cmd: &Command,
    uid_mode: bool,
) -> Res {
    let set = set_arg(cmd, 0)?;
    let what = cmd
        .args
        .get(1)
        .and_then(Token::atom_upper)
        .ok_or_else(|| Failure::Bad("STORE needs FLAGS, +FLAGS or -FLAGS".into()))?;
    let (op, silent) = match what.as_str() {
        "FLAGS" => ('=', false),
        "FLAGS.SILENT" => ('=', true),
        "+FLAGS" => ('+', false),
        "+FLAGS.SILENT" => ('+', true),
        "-FLAGS" => ('-', false),
        "-FLAGS.SILENT" => ('-', true),
        _ => return bad("STORE needs FLAGS, +FLAGS or -FLAGS"),
    };
    let flags = parse_flags(&cmd.args[2..])?;
    let mut out = Vec::new();
    refresh(ctx, s, &mut out, uid_mode).await?;
    let sel = s.selected.as_ref().expect("selected");
    if sel.read_only {
        return Err(Failure::No("[READ-ONLY] Mailbox is read-only".into()));
    }
    // Replacing every flag may touch any of them.
    let needed: Vec<char> = if op == '=' {
        vec!['s', 't', 'w']
    } else {
        flags.iter().map(|f| right_for_flag(f)).collect()
    };
    if needed.iter().any(|r| !sel.rights.contains(*r)) {
        return no_permission("change these flags");
    }
    let id = sel.id;
    let targets: Vec<(usize, u32)> = sel
        .resolve(&set, uid_mode)
        .into_iter()
        .map(|i| (i, sel.uids[i]))
        .collect();
    let updated = ctx
        .store
        .run(
            move |st| -> Result<Vec<(usize, u32, Vec<String>)>, StoreError> {
                let metas: HashMap<u32, MessageMeta> =
                    st.messages(id)?.into_iter().map(|m| (m.uid, m)).collect();
                let mut changes = Vec::new();
                let mut result = Vec::new();
                for (i, uid) in targets {
                    let Some(m) = metas.get(&uid) else { continue };
                    let mut f = m.flags.clone();
                    match op {
                        '=' => f = flags.clone(),
                        '+' => {
                            for x in &flags {
                                if !f.contains(x) {
                                    f.push(x.clone());
                                }
                            }
                        }
                        _ => f.retain(|x| !flags.contains(x)),
                    }
                    f.sort();
                    f.dedup();
                    if f != m.flags {
                        changes.push((uid, f.clone()));
                    }
                    result.push((i, uid, f));
                }
                st.set_flags_many(id, &changes)?;
                Ok(result)
            },
        )
        .await?;
    let sel = s.selected.as_mut().expect("selected");
    for (i, uid, f) in updated {
        if !silent {
            let mut l = format!("* {} FETCH (", i + 1).into_bytes();
            if uid_mode {
                l.extend_from_slice(format!("UID {uid} ").as_bytes());
            }
            l.extend_from_slice(b"FLAGS ");
            flag_list(&f, &mut l);
            l.extend_from_slice(b")\r\n");
            out.extend_from_slice(&l);
        }
        if let Some(p) = sel.position(uid) {
            sel.flags[p] = f;
        }
    }
    line(&mut out, &format!("{} OK {} completed", cmd.tag, cmd.name));
    write_out(conn, &out).await?;
    Ok(Flow::Continue)
}

async fn copy(
    conn: &mut Conn,
    ctx: &ImapContext,
    s: &mut Session,
    cmd: &Command,
    uid_mode: bool,
    is_move: bool,
) -> Res {
    let set = set_arg(cmd, 0)?;
    let target = mailbox_arg(cmd, 1)?;
    let mut out = Vec::new();
    refresh(ctx, s, &mut out, uid_mode || is_move).await?;
    let sel = s.selected.as_ref().expect("selected");
    if is_move && sel.read_only {
        return Err(Failure::No("[READ-ONLY] Mailbox is read-only".into()));
    }
    if is_move && !(sel.rights.contains('t') && sel.rights.contains('e')) {
        return no_permission("move messages out");
    }
    let id = sel.id;
    let uids: Vec<u32> = sel
        .resolve(&set, uid_mode)
        .into_iter()
        .map(|i| sel.uids[i])
        .collect();
    let acc = account_id(s);
    let res = ctx
        .store
        .run(move |st| -> Result<_, StoreError> {
            let Some(to) = open_mailbox(st, acc, &target)? else {
                return Ok(None);
            };
            if !to.may('i') {
                return Ok(Some(Err(())));
            }
            let to = to.mailbox;
            let from_owner = st.mailbox_by_id(id)?.map(|m| m.account_id);
            // Copies, and moves into someone else's folders, count against
            // the quota of whoever owns the folder they land in.
            if !is_move || from_owner != Some(to.account_id) {
                let size: u64 = st
                    .messages(id)?
                    .iter()
                    .filter(|m| uids.contains(&m.uid))
                    .map(|m| u64::from(m.size))
                    .sum();
                if st.quota_check(to.account_id, size)?.is_some() {
                    return Ok(Some(Ok(None)));
                }
            }
            let pairs = if is_move {
                st.move_messages(id, &uids, to.id)?
            } else {
                st.copy(id, &uids, to.id)?
            };
            Ok(Some(Ok(Some((to.uid_validity, pairs)))))
        })
        .await?;
    let Some(res) = res else {
        return Err(Failure::No("[TRYCREATE] No such mailbox".into()));
    };
    let Ok(res) = res else {
        return no_permission("add messages");
    };
    let Some((validity, pairs)) = res else {
        return Err(Failure::No(
            "[OVERQUOTA] The mailbox has no room for these messages".into(),
        ));
    };
    let code = if pairs.is_empty() {
        String::new()
    } else {
        let src: Vec<u32> = pairs.iter().map(|p| p.0).collect();
        let dst: Vec<u32> = pairs.iter().map(|p| p.1).collect();
        format!("[COPYUID {validity} {} {}] ", uid_set(&src), uid_set(&dst))
    };
    if is_move {
        if !code.is_empty() {
            line(&mut out, &format!("* OK {code}Moved"));
        }
        let moved: Vec<u32> = pairs.iter().map(|p| p.0).collect();
        s.selected
            .as_mut()
            .expect("selected")
            .expunged(&moved, &mut out);
        line(&mut out, &format!("{} OK {} completed", cmd.tag, cmd.name));
    } else {
        line(
            &mut out,
            &format!("{} OK {code}{} completed", cmd.tag, cmd.name),
        );
    }
    write_out(conn, &out).await?;
    Ok(Flow::Continue)
}

/// The ACL commands of RFC 4314. Anyone can ask for their own rights;
/// only a folder's owner sees and changes who else has access.
async fn acl(conn: &mut Conn, ctx: &ImapContext, s: &mut Session, cmd: &Command) -> Res {
    let acc = account_id(s);
    let me = s
        .account
        .as_ref()
        .map(|a| a.address.clone())
        .unwrap_or_default();
    let name = mailbox_arg(cmd, 0)?;
    let op = cmd.name.clone();
    let who = match op.as_str() {
        "SETACL" | "DELETEACL" | "LISTRIGHTS" => Some(arg_text(cmd, 1)?.to_ascii_lowercase()),
        _ => None,
    };
    let change = if op == "SETACL" {
        Some(arg_text(cmd, 2)?)
    } else {
        None
    };
    let n = name.clone();
    let opened = ctx.store.run(move |st| open_mailbox(st, acc, &n)).await?;
    let Some(opened) = opened else {
        return Err(Failure::No("[NONEXISTENT] No such mailbox".into()));
    };
    let mut out = Vec::new();
    let mut l = Vec::new();
    match op.as_str() {
        "MYRIGHTS" => {
            l.extend_from_slice(b"* MYRIGHTS ");
            astring(&mut l, &name);
            l.push(b' ');
            astring(&mut l, &opened.rights);
            l.extend_from_slice(b"\r\n");
        }
        _ if !opened.may('a') => {
            return no_permission("see or change who has access");
        }
        "LISTRIGHTS" => {
            let who = who.expect("identifier");
            l.extend_from_slice(b"* LISTRIGHTS ");
            astring(&mut l, &name);
            l.push(b' ');
            astring(&mut l, &who);
            if who == me {
                l.push(b' ');
                astring(&mut l, OWNER_RIGHTS);
            } else {
                l.extend_from_slice(b" \"\"");
                for r in GRANTABLE_RIGHTS.chars() {
                    l.push(b' ');
                    l.push(r as u8);
                }
            }
            l.extend_from_slice(b"\r\n");
        }
        "GETACL" => {
            let id = opened.mailbox.id;
            let shares = ctx.store.run(move |st| st.mailbox_acl(id)).await?;
            l.extend_from_slice(b"* ACL ");
            astring(&mut l, &name);
            l.push(b' ');
            astring(&mut l, &me);
            l.push(b' ');
            astring(&mut l, OWNER_RIGHTS);
            for sh in shares {
                l.push(b' ');
                astring(&mut l, &sh.address);
                l.push(b' ');
                astring(&mut l, &sh.rights);
            }
            l.extend_from_slice(b"\r\n");
        }
        _ => {
            let who = who.expect("identifier");
            if who == me {
                return Err(Failure::No(
                    "[CANNOT] The owner always keeps every right".into(),
                ));
            }
            let id = opened.mailbox.id;
            let folder = opened.mailbox.name.clone();
            ctx.store
                .run(move |st| -> Result<(), StoreError> {
                    let current = st
                        .mailbox_acl(id)?
                        .into_iter()
                        .find(|sh| sh.address == who)
                        .map(|sh| sh.rights)
                        .unwrap_or_default();
                    let next = match change.as_deref() {
                        None => String::new(),
                        Some(c) => {
                            if let Some(add) = c.strip_prefix('+') {
                                normalize_rights(add, GRANTABLE_RIGHTS)?;
                                format!("{current}{add}")
                            } else if let Some(drop) = c.strip_prefix('-') {
                                normalize_rights(drop, GRANTABLE_RIGHTS)?;
                                let drop = drop.replace('d', "te");
                                current.chars().filter(|r| !drop.contains(*r)).collect()
                            } else {
                                c.to_owned()
                            }
                        }
                    };
                    st.share_mailbox(acc, &folder, &who, &next)
                })
                .await?;
        }
    }
    out.extend_from_slice(&l);
    line(&mut out, &format!("{} OK {} completed", cmd.tag, cmd.name));
    write_out(conn, &out).await?;
    Ok(Flow::Continue)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(wildcard(b"*", b"a/b/c"));
        assert!(wildcard(b"%", b"Sent"));
        assert!(!wildcard(b"%", b"a/b"));
        assert!(wildcard(b"a/%", b"a/b"));
        assert!(wildcard(b"a*c", b"a/b/c"));
        assert!(!wildcard(b"a%c", b"a/b/c"));
        assert!(!wildcard(b"INBOX", b"Sent"));
    }

    #[test]
    fn uid_sets() {
        assert_eq!(uid_set(&[1, 2, 3, 5, 7, 8]), "1:3,5,7:8");
        assert_eq!(uid_set(&[4]), "4");
    }
}

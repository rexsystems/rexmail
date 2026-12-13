//! ManageSieve (RFC 5804): mail apps such as Thunderbird's Sieve add-on
//! or Roundcube's managesieve plugin list, edit and switch on a person's
//! Sieve scripts over port 4190.
//!
//! Logins need TLS first (STARTTLS) and use SASL PLAIN, checked by the
//! same authenticator as IMAP, with the same failure limits. Scripts are
//! checked with the same rules as the panel's editor before they're kept.

use rexmail_auth::{Authenticator, LoginResult, decode_sasl_plain};
use rexmail_store::{
    Account, MAX_SCRIPT_BYTES, MAX_SCRIPTS, Protocol, Store, StoreError, valid_script_name,
};
use rexmail_tls::{MaybeTls, read_line_limited};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info};

/// Shared state for all ManageSieve connections.
pub struct SieveContext {
    pub store: Store,
    pub auth: Arc<Authenticator>,
    pub hostname: String,
    pub tls: Option<TlsAcceptor>,
    /// Inactivity limit once logged in.
    pub timeout: Duration,
    pub max_connections: usize,
}

const MAX_LINE: usize = 8 * 1024;
/// A command with its literal: the largest script and some room.
const MAX_COMMAND: usize = MAX_SCRIPT_BYTES + 16 * 1024;
const LOGIN_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_ERRORS: u32 = 20;
/// Most connections one client may hold open.
const MAX_PER_CLIENT: usize = 20;

/// Accepts connections on `listener` until it fails.
pub async fn serve(listener: TcpListener, ctx: Arc<SieveContext>) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(ctx.max_connections.max(1)));
    let per_client = rexmail_auth::ConnLimiter::new(MAX_PER_CLIENT);
    rexmail_metrics::announce_listener("managesieve");
    loop {
        let (tcp, peer) = listener.accept().await?;
        let (Ok(permit), Some(slot)) = (
            slots.clone().try_acquire_owned(),
            per_client.acquire(peer.ip()),
        ) else {
            rexmail_metrics::connection_refused("managesieve");
            tokio::spawn(async move {
                let mut tcp = tcp;
                let _ = tcp
                    .write_all(b"BYE (TRYLATER) \"Too busy, try again later\"\r\n")
                    .await;
            });
            continue;
        };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _permit = (permit, slot);
            let _open = rexmail_metrics::connection("managesieve");
            if let Err(e) = handle(tcp, peer, ctx).await {
                debug!(%peer, "managesieve session ended: {e}");
            }
        });
    }
}

type Conn = BufReader<MaybeTls>;

/// One argument of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Arg {
    Atom(String),
    Str(Vec<u8>),
    Number(u64),
}

impl Arg {
    fn text(&self) -> Option<String> {
        match self {
            Arg::Str(b) => String::from_utf8(b.clone()).ok(),
            _ => None,
        }
    }
}

enum Read {
    Command(Vec<Arg>),
    Eof,
    TimedOut,
    Bad(String),
}

/// Reads one command: a line, with any literals (`{n+}` or `{n}`) it
/// announces, cut into arguments.
async fn read_command(conn: &mut Conn, wait: Duration) -> io::Result<Read> {
    let mut args = Vec::new();
    let mut line = Vec::new();
    let mut total = 0usize;
    let mut first = true;
    loop {
        let got = match timeout(
            if first { wait } else { LOGIN_TIMEOUT },
            read_line_limited(conn, &mut line, MAX_LINE),
        )
        .await
        {
            Err(_) => return Ok(Read::TimedOut),
            Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
                return Ok(Read::Bad("Line too long".into()));
            }
            Ok(r) => r?,
        };
        if !got {
            return Ok(Read::Eof);
        }
        first = false;
        total += line.len();
        let text = line.strip_suffix(b"\r\n").or(line.strip_suffix(b"\n"));
        let Some(text) = text else {
            return Ok(Read::Bad("Lines end in CRLF".into()));
        };
        match tokenize(text, &mut args) {
            Ok(None) => return Ok(Read::Command(args)),
            Ok(Some(n)) => {
                total += n;
                if total > MAX_COMMAND {
                    return Ok(Read::Bad("Command too large".into()));
                }
                let mut data = vec![0u8; n];
                match timeout(LOGIN_TIMEOUT, conn.read_exact(&mut data)).await {
                    Err(_) => return Ok(Read::TimedOut),
                    Ok(r) => {
                        r?;
                    }
                }
                args.push(Arg::Str(data));
            }
            Err(e) => return Ok(Read::Bad(e)),
        }
    }
}

/// Splits a line into arguments. Returns the size of a literal that
/// follows the line, if it ends by announcing one.
fn tokenize(line: &[u8], args: &mut Vec<Arg>) -> Result<Option<usize>, String> {
    let mut i = 0;
    while i < line.len() {
        match line[i] {
            b' ' => i += 1,
            b'"' => {
                let mut s = Vec::new();
                i += 1;
                loop {
                    match line.get(i) {
                        None => return Err("Unterminated string".into()),
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        Some(b'\\') => {
                            match line.get(i + 1) {
                                Some(c @ (b'"' | b'\\')) => s.push(*c),
                                _ => return Err("Bad escape in string".into()),
                            }
                            i += 2;
                        }
                        Some(c) => {
                            s.push(*c);
                            i += 1;
                        }
                    }
                }
                args.push(Arg::Str(s));
            }
            b'{' => {
                let end = line[i..]
                    .iter()
                    .position(|&c| c == b'}')
                    .ok_or("Bad literal")?
                    + i;
                if end + 1 != line.len() {
                    return Err("A literal ends the line".into());
                }
                let inner = &line[i + 1..end];
                let digits = inner.strip_suffix(b"+").unwrap_or(inner);
                let n: usize = std::str::from_utf8(digits)
                    .ok()
                    .and_then(|d| d.parse().ok())
                    .ok_or("Bad literal size")?;
                if n > MAX_COMMAND {
                    return Err("Literal too large".into());
                }
                return Ok(Some(n));
            }
            _ => {
                let end = line[i..]
                    .iter()
                    .position(|&c| c == b' ')
                    .map_or(line.len(), |p| p + i);
                let word = std::str::from_utf8(&line[i..end]).map_err(|_| "Bad atom")?;
                args.push(match word.parse::<u64>() {
                    Ok(n) => Arg::Number(n),
                    Err(_) => Arg::Atom(word.to_owned()),
                });
                i = end;
            }
        }
    }
    Ok(None)
}

/// A quoted string, or a literal when the text needs one.
fn string(s: &str) -> String {
    if s.len() > 1000 || s.contains(['\r', '\n', '\0']) {
        format!("{{{}}}\r\n{s}", s.len())
    } else {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn capabilities(ctx: &SieveContext, tls: bool, account: Option<&Account>) -> String {
    let mut out = String::new();
    out.push_str("\"IMPLEMENTATION\" \"rexmail\"\r\n");
    out.push_str(&format!(
        "\"SIEVE\" \"{}\"\r\n",
        rexmail_rules::extensions().join(" ")
    ));
    if tls {
        out.push_str("\"SASL\" \"PLAIN\"\r\n");
    } else {
        out.push_str("\"SASL\" \"\"\r\n");
        if ctx.tls.is_some() {
            out.push_str("\"STARTTLS\"\r\n");
        }
    }
    out.push_str(&format!(
        "\"MAXREDIRECTS\" \"{}\"\r\n",
        rexmail_store::MAX_FORWARDS
    ));
    if let Some(a) = account {
        out.push_str(&format!("\"OWNER\" {}\r\n", string(&a.address)));
    }
    out.push_str("\"VERSION\" \"1.0\"\r\n");
    out
}

fn ok(text: &str) -> String {
    format!("OK {}\r\n", string(text))
}

fn no(code: Option<&str>, text: &str) -> String {
    match code {
        Some(c) => format!("NO ({c}) {}\r\n", string(text)),
        None => format!("NO {}\r\n", string(text)),
    }
}

fn store_no(e: StoreError) -> String {
    match e {
        StoreError::NotFound(_) => no(Some("NONEXISTENT"), "No such script"),
        StoreError::Exists(_) => no(Some("ALREADYEXISTS"), "A script with that name exists"),
        StoreError::Invalid(m) if m.starts_with("switch the script off") => no(Some("ACTIVE"), &m),
        StoreError::Invalid(m) if m.contains("scripts at most") => no(Some("QUOTA/MAXSCRIPTS"), &m),
        StoreError::Invalid(m) if m.contains("KB at most") => no(Some("QUOTA/MAXSIZE"), &m),
        StoreError::Invalid(m) => no(None, &m),
        other => {
            info!("managesieve store error: {other}");
            no(Some("TRYLATER"), "Server error, try again later")
        }
    }
}

async fn write_out(conn: &mut Conn, out: &str) -> io::Result<()> {
    let w = conn.get_mut();
    w.write_all(out.as_bytes()).await?;
    w.flush().await
}

enum Flow {
    Continue,
    Close,
    StartTls,
}

struct Session {
    peer: SocketAddr,
    account: Option<Account>,
    errors: u32,
}

pub async fn handle(tcp: TcpStream, peer: SocketAddr, ctx: Arc<SieveContext>) -> io::Result<()> {
    let _ = tcp.set_nodelay(true);
    let mut conn = BufReader::new(MaybeTls::Plain(tcp));
    if ctx.auth.is_blocked(peer.ip()) {
        write_out(
            &mut conn,
            "BYE (TRYLATER) \"Too many failed logins, try again later\"\r\n",
        )
        .await?;
        return Ok(());
    }
    let mut s = Session {
        peer,
        account: None,
        errors: 0,
    };
    let greeting = format!(
        "{}{}",
        capabilities(&ctx, false, None),
        ok(&format!("{} rexmail ManageSieve ready", ctx.hostname))
    );
    write_out(&mut conn, &greeting).await?;
    loop {
        let wait = if s.account.is_some() {
            ctx.timeout
        } else {
            LOGIN_TIMEOUT
        };
        let args = match read_command(&mut conn, wait).await? {
            Read::Eof => return Ok(()),
            Read::TimedOut => {
                write_out(&mut conn, "BYE \"Idle too long\"\r\n").await?;
                return Ok(());
            }
            Read::Bad(why) => {
                write_out(&mut conn, &format!("BYE {}\r\n", string(&why))).await?;
                return Ok(());
            }
            Read::Command(a) => a,
        };
        let (out, flow) = command(&ctx, &mut s, conn.get_ref().is_tls(), args).await;
        write_out(&mut conn, &out).await?;
        match flow {
            Flow::Continue => {}
            Flow::Close => return Ok(()),
            Flow::StartTls => {
                let tls = ctx.tls.clone().ok_or_else(|| io::Error::other("no TLS"))?;
                if !conn.buffer().is_empty() {
                    return Err(io::Error::other("data sent before the TLS handshake"));
                }
                let plain = std::mem::replace(conn.get_mut(), MaybeTls::Upgrading);
                let upgraded = timeout(LOGIN_TIMEOUT, plain.upgrade(&tls))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake"))??;
                conn = BufReader::new(upgraded);
                // RFC 5804 2.2: capabilities again once TLS is up.
                let caps = format!("{}{}", capabilities(&ctx, true, None), ok("TLS is on"));
                write_out(&mut conn, &caps).await?;
            }
        }
        if s.errors > MAX_ERRORS {
            write_out(&mut conn, "BYE \"Too many errors\"\r\n").await?;
            return Ok(());
        }
    }
}

async fn command(ctx: &SieveContext, s: &mut Session, tls: bool, args: Vec<Arg>) -> (String, Flow) {
    let Some(Arg::Atom(name)) = args.first() else {
        s.errors += 1;
        return (no(None, "Expected a command"), Flow::Continue);
    };
    let name = name.to_ascii_uppercase();
    let rest = &args[1..];
    match (name.as_str(), &s.account) {
        ("CAPABILITY", _) => (
            format!(
                "{}{}",
                capabilities(ctx, tls, s.account.as_ref()),
                ok("Done")
            ),
            Flow::Continue,
        ),
        ("NOOP", _) => (ok("Done"), Flow::Continue),
        ("LOGOUT", _) => (ok("Bye"), Flow::Close),
        ("STARTTLS", None) if !tls && ctx.tls.is_some() => (ok("Begin TLS"), Flow::StartTls),
        ("STARTTLS", _) => (no(None, "TLS is not available now"), Flow::Continue),
        ("AUTHENTICATE", None) => {
            if !tls {
                return (
                    no(Some("ENCRYPT-NEEDED"), "Start TLS before logging in"),
                    Flow::Continue,
                );
            }
            let mech = rest.first().and_then(Arg::text).unwrap_or_default();
            if !mech.eq_ignore_ascii_case("PLAIN") {
                s.errors += 1;
                return (no(None, "Only PLAIN is offered"), Flow::Continue);
            }
            // RFC 5804 allows a continuation round, but every client sends
            // PLAIN's response with the command.
            let Some(Arg::Str(response)) = rest.get(1) else {
                s.errors += 1;
                return (
                    no(None, "Send the PLAIN response with the command"),
                    Flow::Continue,
                );
            };
            let Some((user, password)) = decode_sasl_plain(response) else {
                s.errors += 1;
                return (no(None, "Bad PLAIN response"), Flow::Continue);
            };
            match ctx
                .auth
                .login(s.peer.ip(), &user, &password, Protocol::Sieve)
                .await
            {
                LoginResult::Ok(acc) => {
                    info!(peer = %s.peer, account = acc.address, "managesieve login");
                    s.account = Some(acc);
                    (ok("Logged in"), Flow::Continue)
                }
                LoginResult::NeedsAppPassword => (
                    no(
                        Some("AUTH-TOO-WEAK"),
                        "This account uses a second factor; use an app password",
                    ),
                    Flow::Continue,
                ),
                LoginResult::Blocked => (
                    "BYE (TRYLATER) \"Too many failed logins, try again later\"\r\n".into(),
                    Flow::Close,
                ),
                LoginResult::BadCredentials => {
                    s.errors += 1;
                    (no(None, "Wrong address or password"), Flow::Continue)
                }
            }
        }
        (_, None) => {
            s.errors += 1;
            (no(None, "Log in first"), Flow::Continue)
        }
        ("AUTHENTICATE", Some(_)) => (no(None, "Already logged in"), Flow::Continue),
        ("UNAUTHENTICATE", Some(_)) => {
            s.account = None;
            (ok("Logged out"), Flow::Continue)
        }
        (_, Some(acc)) => {
            let account_id = acc.id;
            let out = scripts(ctx, account_id, &name, rest).await;
            if out.starts_with("NO") {
                s.errors += 1;
            }
            (out, Flow::Continue)
        }
    }
}

/// The commands that work on scripts, once logged in.
async fn scripts(ctx: &SieveContext, account_id: i64, name: &str, rest: &[Arg]) -> String {
    let text = |i: usize| rest.get(i).and_then(Arg::text);
    let name = name.to_owned();
    let rest = rest.to_vec();
    let a0 = text(0);
    let a1 = text(1);
    let r = ctx
        .store
        .run(move |st| -> Result<String, StoreError> {
            Ok(match (name.as_str(), a0, a1) {
                ("LISTSCRIPTS", _, _) => {
                    let mut out = String::new();
                    for sc in st.sieve_scripts(account_id)? {
                        out.push_str(&string(&sc.name));
                        if sc.active {
                            out.push_str(" ACTIVE");
                        }
                        out.push_str("\r\n");
                    }
                    out.push_str(&ok("Done"));
                    out
                }
                ("GETSCRIPT", Some(n), _) => match st.sieve_script(account_id, &n)? {
                    Some(sc) => format!(
                        "{{{}}}\r\n{}\r\n{}",
                        sc.content.len(),
                        sc.content,
                        ok("Done")
                    ),
                    None => no(Some("NONEXISTENT"), "No such script"),
                },
                ("PUTSCRIPT", Some(n), Some(content)) => {
                    valid_script_name(&n)?;
                    match rexmail_rules::check(&content) {
                        Ok(()) => {
                            st.put_sieve_script(account_id, &n, &content)?;
                            ok("Saved")
                        }
                        Err(e) => no(None, &e),
                    }
                }
                ("CHECKSCRIPT", Some(content), _) => match rexmail_rules::check(&content) {
                    Ok(()) => ok("Looks fine"),
                    Err(e) => no(None, &e),
                },
                ("SETACTIVE", Some(n), _) => {
                    let n = (!n.is_empty()).then_some(n);
                    if let Some(n) = &n {
                        match st.sieve_script(account_id, n)? {
                            None => return Ok(no(Some("NONEXISTENT"), "No such script")),
                            Some(sc) => {
                                if let Err(e) = rexmail_rules::check(&sc.content) {
                                    return Ok(no(None, &e));
                                }
                            }
                        }
                    }
                    st.set_active_sieve(account_id, n.as_deref())?;
                    ok("Done")
                }
                ("DELETESCRIPT", Some(n), _) => {
                    st.delete_sieve_script(account_id, &n)?;
                    ok("Deleted")
                }
                ("RENAMESCRIPT", Some(from), Some(to)) => {
                    st.rename_sieve_script(account_id, &from, &to)?;
                    ok("Renamed")
                }
                ("HAVESPACE", Some(n), _) => {
                    let size = match rest.get(1) {
                        Some(Arg::Number(n)) => *n as usize,
                        _ => return Ok(no(None, "HAVESPACE takes a name and a size")),
                    };
                    let exists = st.sieve_script(account_id, &n)?.is_some();
                    if size > MAX_SCRIPT_BYTES {
                        no(Some("QUOTA/MAXSIZE"), "That script is too large")
                    } else if !exists && st.sieve_scripts(account_id)?.len() >= MAX_SCRIPTS {
                        no(Some("QUOTA/MAXSCRIPTS"), "No room for another script")
                    } else {
                        ok("Room enough")
                    }
                }
                _ => no(None, "Unknown command or wrong arguments"),
            })
        })
        .await;
    match r {
        Ok(out) => out,
        Err(e) => store_no(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_strings_numbers_and_literals() {
        let mut a = Vec::new();
        assert_eq!(
            tokenize(br#"PUTSCRIPT "my \"s\"" {12+}"#, &mut a).unwrap(),
            Some(12)
        );
        assert_eq!(
            a,
            vec![
                Arg::Atom("PUTSCRIPT".into()),
                Arg::Str(b"my \"s\"".to_vec())
            ]
        );
        let mut a = Vec::new();
        assert_eq!(tokenize(b"HAVESPACE \"x\" 500", &mut a).unwrap(), None);
        assert_eq!(a[2], Arg::Number(500));
        assert!(tokenize(b"X \"open", &mut Vec::new()).is_err());
        assert!(tokenize(b"X {5} y", &mut Vec::new()).is_err());
    }

    #[test]
    fn quotes_or_uses_literals() {
        assert_eq!(string(r#"a"b"#), r#""a\"b""#);
        assert_eq!(string("a\r\nb"), "{4}\r\na\r\nb");
    }
}

//! A small IMAP client: just what copying mail from another server needs.
//!
//! It logs in over TLS (implicit or STARTTLS), lists folders, opens them
//! read-only with EXAMINE and fetches messages with `BODY.PEEK[]`, so the
//! source mailbox is never changed: not even its `\Seen` flags.

pub mod proto;
pub mod tls;
pub mod utf7;

use crate::error::{Result, SyncError};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use proto::{Arg, Item, Parser, arg, read_response};
use rexmail_vault::Secret;
use rustls_pki_types::ServerName;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
pub use tls::Trust;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};

/// How the connection is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// TLS from the first byte (port 993).
    Tls,
    /// Plain first, then STARTTLS before anything else (port 143).
    StartTls,
    /// No encryption. Only allowed to this machine itself, for tests and
    /// local migrations.
    Plain,
}

impl Security {
    pub fn as_str(self) -> &'static str {
        match self {
            Security::Tls => "tls",
            Security::StartTls => "starttls",
            Security::Plain => "plain",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tls" => Some(Security::Tls),
            "starttls" => Some(Security::StartTls),
            "plain" => Some(Security::Plain),
            _ => None,
        }
    }
}

/// Where to connect and how.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub trust: Trust,
    /// Whether private and local addresses may be reached. Off for jobs
    /// people make for themselves, so the server can't be used to probe
    /// its own network.
    pub allow_private: bool,
    pub timeout: Duration,
    /// Largest message accepted from the server.
    pub max_message: u64,
}

/// A folder on the other server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFolder {
    /// The name as the server sent it (modified UTF-7), to select it again.
    pub raw: Vec<u8>,
    /// The name decoded to UTF-8.
    pub name: String,
    pub delimiter: Option<char>,
    /// Attributes such as `\Noselect` or `\Sent`, as sent.
    pub attributes: Vec<String>,
}

impl RemoteFolder {
    pub fn has(&self, attr: &str) -> bool {
        self.attributes.iter().any(|a| a.eq_ignore_ascii_case(attr))
    }

    pub fn selectable(&self) -> bool {
        !self.has("\\Noselect") && !self.has("\\NonExistent")
    }
}

/// A folder opened with EXAMINE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Examined {
    pub uid_validity: u32,
    pub uid_next: Option<u32>,
    pub exists: u32,
}

/// What a FETCH returned for one message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fetched {
    pub uid: u32,
    pub flags: Option<Vec<String>>,
    pub internal_date: Option<i64>,
    pub size: Option<u64>,
    pub body: Option<Vec<u8>>,
}

/// Status of a completed command.
#[derive(Debug)]
struct Done {
    untagged: Vec<Vec<u8>>,
    ok: bool,
    text: String,
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Conn<S> {
    io: BufReader<S>,
    tag: u32,
    caps: Vec<String>,
    timeout: Duration,
    max_literal: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    fn new(s: S, timeout: Duration, max_literal: u64) -> Self {
        Conn {
            io: BufReader::new(s),
            tag: 0,
            caps: Vec::new(),
            timeout,
            max_literal,
        }
    }

    async fn read(&mut self) -> Result<Vec<u8>> {
        let max = self.max_literal;
        tokio::time::timeout(self.timeout, read_response(&mut self.io, max))
            .await
            .map_err(|_| SyncError::Timeout)?
            .map_err(Into::into)
    }

    async fn write(&mut self, data: &[u8]) -> Result<()> {
        let io = self.io.get_mut();
        tokio::time::timeout(self.timeout, async {
            io.write_all(data).await?;
            io.flush().await
        })
        .await
        .map_err(|_| SyncError::Timeout)?
        .map_err(|e| SyncError::Proto(e.into()))
    }

    /// Reads the greeting. Returns whether the server already
    /// authenticated us (PREAUTH).
    async fn greeting(&mut self) -> Result<bool> {
        let line = self.read().await?;
        let mut p = Parser::new(&line);
        if p.word()? != "*" {
            return Err(SyncError::Refused("no IMAP greeting".into()));
        }
        let kind = p.word()?.to_ascii_uppercase();
        if let Some(code) = p.resp_code() {
            self.take_caps(&code);
        }
        match kind.as_str() {
            "OK" => Ok(false),
            "PREAUTH" => Ok(true),
            _ => Err(SyncError::Refused(format!("{kind} {}", p.rest()))),
        }
    }

    fn take_caps(&mut self, code: &str) {
        if let Some(rest) = code
            .strip_prefix("CAPABILITY ")
            .or_else(|| code.strip_prefix("capability "))
        {
            self.caps = rest
                .split_whitespace()
                .map(|c| c.to_ascii_uppercase())
                .collect();
        }
    }

    fn has_cap(&self, cap: &str) -> bool {
        self.caps.iter().any(|c| c == cap)
    }

    fn next_tag(&mut self) -> String {
        self.tag += 1;
        format!("r{}", self.tag)
    }

    /// Sends a command made of text and strings and waits for its end.
    async fn run(&mut self, parts: &[Part<'_>]) -> Result<Done> {
        let tag = self.next_tag();
        let mut untagged = Vec::new();
        let mut line = format!("{tag} ").into_bytes();
        let nonsync = self.has_cap("LITERAL+");
        for part in parts {
            match part {
                Part::Text(t) => line.extend_from_slice(t.as_bytes()),
                Part::Str(s) => match arg(s) {
                    Arg::Quoted(q) => line.extend_from_slice(q.as_bytes()),
                    Arg::Literal(data) => {
                        if nonsync {
                            line.extend_from_slice(format!("{{{}+}}\r\n", data.len()).as_bytes());
                            line.extend_from_slice(data);
                        } else {
                            line.extend_from_slice(format!("{{{}}}\r\n", data.len()).as_bytes());
                            self.write(&line).await?;
                            line.clear();
                            // Wait for the go-ahead.
                            loop {
                                let resp = self.read().await?;
                                if resp.starts_with(b"+") {
                                    break;
                                }
                                if resp.starts_with(b"* ") {
                                    untagged.push(resp);
                                    continue;
                                }
                                return Ok(done_from(&tag, resp, untagged));
                            }
                            line.extend_from_slice(data);
                        }
                    }
                },
            }
        }
        line.extend_from_slice(b"\r\n");
        self.write(&line).await?;
        self.finish(&tag, untagged).await
    }

    async fn finish(&mut self, tag: &str, mut untagged: Vec<Vec<u8>>) -> Result<Done> {
        loop {
            let resp = self.read().await?;
            if resp.starts_with(b"* ") {
                if starts_with_ci(&resp[2..], b"BYE") {
                    return Err(SyncError::Refused(format!(
                        "closed the connection: {}",
                        String::from_utf8_lossy(&resp[2..])
                    )));
                }
                untagged.push(resp);
                continue;
            }
            if resp.starts_with(b"+") {
                return Err(SyncError::Proto(proto::ProtoError::Syntax(
                    "unexpected continuation".into(),
                )));
            }
            if resp.starts_with(tag.as_bytes()) && resp.get(tag.len()) == Some(&b' ') {
                return Ok(done_from(tag, resp, untagged));
            }
            // A response to some other tag: not ours, skip it.
        }
    }

    async fn simple(&mut self, cmd: &str) -> Result<Done> {
        let d = self.run(&[Part::Text(cmd)]).await?;
        if !d.ok {
            return Err(SyncError::Refused(format!("{cmd}: {}", d.text)));
        }
        Ok(d)
    }

    async fn capability(&mut self) -> Result<()> {
        let d = self.simple("CAPABILITY").await?;
        for u in &d.untagged {
            let mut p = Parser::new(&u[2..]);
            if p.word()?.eq_ignore_ascii_case("CAPABILITY") {
                self.caps = p
                    .rest()
                    .split_whitespace()
                    .map(|c| c.to_ascii_uppercase())
                    .collect();
            }
        }
        Ok(())
    }
}

fn starts_with_ci(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn done_from(tag: &str, resp: Vec<u8>, untagged: Vec<Vec<u8>>) -> Done {
    let mut p = Parser::new(&resp[tag.len().min(resp.len())..]);
    let status = p.word().unwrap_or_default().to_ascii_uppercase();
    let code = p.resp_code();
    let mut text = p.rest();
    if let Some(c) = code {
        text = format!("[{c}] {text}");
    }
    Done {
        untagged,
        ok: status == "OK",
        text: text.trim().to_owned(),
    }
}

enum Part<'a> {
    Text(&'a str),
    Str(&'a [u8]),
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
                || (o[0] == 192 && o[1] == 0 && o[2] == 0))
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

/// Looks the host up and keeps the addresses the endpoint may reach.
pub async fn resolve(ep: &Endpoint) -> Result<Vec<SocketAddr>> {
    let host = ep.host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(SyncError::Invalid("the server name is not valid".into()));
    }
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(ep.timeout, tokio::net::lookup_host((host, ep.port)))
            .await
            .map_err(|_| SyncError::Timeout)?
            .map_err(|e| SyncError::Connect {
                host: ep.host.clone(),
                reason: e.to_string(),
            })?
            .collect();
    if addrs.is_empty() {
        return Err(SyncError::Connect {
            host: ep.host.clone(),
            reason: "no addresses".into(),
        });
    }
    if ep.security == Security::Plain && !addrs.iter().all(|a| a.ip().is_loopback()) {
        return Err(SyncError::Policy(
            "connections without TLS are only allowed to this machine itself".into(),
        ));
    }
    if ep.allow_private {
        return Ok(addrs);
    }
    // Every address must be public: a name that also points inside the
    // network is refused, not just filtered.
    if addrs.iter().any(|a| !is_public(a.ip())) {
        return Err(SyncError::Policy(format!(
            "{} points to a private or local address; only an admin can set up jobs for those",
            ep.host
        )));
    }
    Ok(addrs)
}

/// A logged-in connection to another IMAP server.
pub struct Client {
    conn: Conn<Box<dyn Io>>,
    /// The folder separator the server uses, from LIST.
    pub delimiter: Option<char>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("caps", &self.conn.caps)
            .finish_non_exhaustive()
    }
}

/// Fingerprint seen during a failed TLS handshake, to show the person.
fn tls_error(e: impl std::fmt::Display, seen: Option<String>) -> SyncError {
    SyncError::Tls {
        reason: e.to_string(),
        fingerprint: seen,
    }
}

impl Client {
    /// Connects, protects the connection and logs in.
    pub async fn connect(ep: &Endpoint, user: &str, password: &Secret) -> Result<Client> {
        let addrs = resolve(ep).await?;
        let tcp = connect_any(&addrs, ep).await?;
        let _ = tcp.set_nodelay(true);
        let max_literal = ep.max_message.max(1 << 20) + (1 << 20);
        let sni = || {
            let host = ep.host.trim().trim_start_matches('[').trim_end_matches(']');
            ServerName::try_from(host.to_owned())
                .map_err(|_| SyncError::Invalid("the server name is not valid".into()))
        };
        let (mut conn, preauth): (Conn<Box<dyn Io>>, bool) = match ep.security {
            Security::Tls => {
                let c = tls::Connector::new(ep.trust.clone()).map_err(|e| tls_error(e, None))?;
                let stream = tokio::time::timeout(ep.timeout, c.connector.connect(sni()?, tcp))
                    .await
                    .map_err(|_| SyncError::Timeout)?
                    .map_err(|e| tls_error(e, c.seen_fingerprint()))?;
                let mut conn = Conn::new(Box::new(stream) as Box<dyn Io>, ep.timeout, max_literal);
                let pre = conn.greeting().await?;
                (conn, pre)
            }
            Security::StartTls => {
                let mut plain = Conn::new(tcp, ep.timeout, max_literal);
                if plain.greeting().await? {
                    // Logged in before encryption: nothing would be
                    // protected, so refuse.
                    return Err(SyncError::Policy(
                        "the server logged us in before STARTTLS".into(),
                    ));
                }
                if plain.caps.is_empty() {
                    plain.capability().await?;
                }
                if !plain.has_cap("STARTTLS") {
                    return Err(SyncError::Policy(
                        "the server doesn't offer STARTTLS; use TLS (port 993) instead".into(),
                    ));
                }
                plain.simple("STARTTLS").await?;
                // Anything the server sent after its OK but before the
                // handshake could have been injected by an attacker.
                if !plain.io.buffer().is_empty() {
                    return Err(SyncError::Policy(
                        "the server sent data before the TLS handshake".into(),
                    ));
                }
                let tcp = plain.io.into_inner();
                let c = tls::Connector::new(ep.trust.clone()).map_err(|e| tls_error(e, None))?;
                let stream = tokio::time::timeout(ep.timeout, c.connector.connect(sni()?, tcp))
                    .await
                    .map_err(|_| SyncError::Timeout)?
                    .map_err(|e| tls_error(e, c.seen_fingerprint()))?;
                let mut conn = Conn::new(Box::new(stream) as Box<dyn Io>, ep.timeout, max_literal);
                conn.tag = plain.tag;
                (conn, false)
            }
            Security::Plain => {
                let mut conn = Conn::new(Box::new(tcp) as Box<dyn Io>, ep.timeout, max_literal);
                let pre = conn.greeting().await?;
                (conn, pre)
            }
        };
        // Capabilities from before TLS can't be trusted; ask again.
        conn.caps.clear();
        conn.capability().await?;
        if !preauth {
            login(&mut conn, user, password).await?;
            conn.caps.clear();
            conn.capability().await?;
        }
        Ok(Client {
            conn,
            delimiter: None,
        })
    }

    pub fn capabilities(&self) -> &[String] {
        &self.conn.caps
    }

    /// Every folder on the server.
    pub async fn list(&mut self) -> Result<Vec<RemoteFolder>> {
        let mut d = None;
        if self.conn.has_cap("SPECIAL-USE") {
            let r = self
                .conn
                .run(&[Part::Text("LIST \"\" \"*\" RETURN (SPECIAL-USE)")])
                .await?;
            if r.ok {
                d = Some(r);
            }
        }
        let d = match d {
            Some(d) => d,
            None => self.conn.simple("LIST \"\" \"*\"").await?,
        };
        let mut out = Vec::new();
        for u in &d.untagged {
            let mut p = Parser::new(&u[2..]);
            if !p.word()?.eq_ignore_ascii_case("LIST") {
                continue;
            }
            let items = p.items()?;
            let [Item::List(attrs), delim, name, ..] = &items[..] else {
                continue;
            };
            let delimiter = match delim {
                Item::Str(s) if s.len() == 1 => Some(s[0] as char),
                _ => None,
            };
            let Some(raw) = name.as_bytes() else { continue };
            let raw = raw.to_vec();
            // INBOX is case-insensitive; give it one spelling.
            let name = if raw.eq_ignore_ascii_case(b"INBOX") {
                "INBOX".to_owned()
            } else {
                utf7::decode(&raw).unwrap_or_else(|| String::from_utf8_lossy(&raw).into_owned())
            };
            if self.delimiter.is_none() {
                self.delimiter = delimiter;
            }
            out.push(RemoteFolder {
                raw,
                name,
                delimiter,
                attributes: attrs
                    .iter()
                    .filter_map(|a| a.as_atom().map(str::to_owned))
                    .collect(),
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out.dedup_by(|a, b| a.raw == b.raw);
        Ok(out)
    }

    /// Opens a folder read-only.
    pub async fn examine(&mut self, raw: &[u8]) -> Result<Examined> {
        let d = self
            .conn
            .run(&[Part::Text("EXAMINE "), Part::Str(raw)])
            .await?;
        if !d.ok {
            return Err(SyncError::Refused(format!(
                "cannot open {}: {}",
                String::from_utf8_lossy(raw),
                d.text
            )));
        }
        let mut uid_validity = None;
        let mut uid_next = None;
        let mut exists = 0;
        for u in &d.untagged {
            let mut p = Parser::new(&u[2..]);
            let first = p.word()?;
            if first.eq_ignore_ascii_case("OK") {
                if let Some(code) = p.resp_code() {
                    let mut it = code.split_whitespace();
                    match (it.next().map(str::to_ascii_uppercase).as_deref(), it.next()) {
                        (Some("UIDVALIDITY"), Some(n)) => uid_validity = n.parse().ok(),
                        (Some("UIDNEXT"), Some(n)) => uid_next = n.parse().ok(),
                        _ => {}
                    }
                }
            } else if let Ok(n) = first.parse::<u32>()
                && p.word()?.eq_ignore_ascii_case("EXISTS")
            {
                exists = n;
            }
        }
        let uid_validity = uid_validity.ok_or_else(|| {
            SyncError::Refused(format!(
                "{} has no UIDVALIDITY, so it can't be synced safely",
                String::from_utf8_lossy(raw)
            ))
        })?;
        Ok(Examined {
            uid_validity,
            uid_next,
            exists,
        })
    }

    /// UID, flags, date and size of every message from `from_uid` on.
    pub async fn fetch_meta(&mut self, from_uid: u32) -> Result<Vec<Fetched>> {
        let cmd = format!(
            "UID FETCH {}:* (UID FLAGS INTERNALDATE RFC822.SIZE)",
            from_uid.max(1)
        );
        let d = self.conn.simple(&cmd).await?;
        let mut v: Vec<Fetched> = parse_fetches(&d.untagged)?
            .into_values()
            .filter(|f| f.uid >= from_uid.max(1))
            .collect();
        v.sort_by_key(|f| f.uid);
        Ok(v)
    }

    /// Whole messages, without setting `\Seen`.
    pub async fn fetch_bodies(&mut self, uids: &[u32]) -> Result<Vec<Fetched>> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let cmd = format!(
            "UID FETCH {} (UID FLAGS INTERNALDATE BODY.PEEK[])",
            uid_set(uids)
        );
        let d = self.conn.simple(&cmd).await?;
        let mut v: Vec<Fetched> = parse_fetches(&d.untagged)?
            .into_values()
            .filter(|f| f.body.is_some() && uids.contains(&f.uid))
            .collect();
        v.sort_by_key(|f| f.uid);
        Ok(v)
    }

    pub async fn noop(&mut self) -> Result<()> {
        self.conn.simple("NOOP").await.map(|_| ())
    }

    pub async fn logout(mut self) {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            self.conn.run(&[Part::Text("LOGOUT")]),
        )
        .await;
    }
}

async fn connect_any(addrs: &[SocketAddr], ep: &Endpoint) -> Result<TcpStream> {
    let mut last = String::from("no addresses");
    for a in addrs {
        match tokio::time::timeout(ep.timeout, TcpStream::connect(a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "timed out".into(),
        }
    }
    Err(SyncError::Connect {
        host: ep.host.clone(),
        reason: last,
    })
}

async fn login<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<S>,
    user: &str,
    password: &Secret,
) -> Result<()> {
    let d = if conn.has_cap("LOGINDISABLED") {
        if !conn.has_cap("AUTH=PLAIN") {
            return Err(SyncError::Auth(
                "the server allows neither LOGIN nor AUTHENTICATE PLAIN".into(),
            ));
        }
        let mut raw = Vec::with_capacity(user.len() + password.expose().len() + 2);
        raw.push(0);
        raw.extend_from_slice(user.as_bytes());
        raw.push(0);
        raw.extend_from_slice(password.expose().as_bytes());
        let resp = rexmail_vault::Secret::new(STANDARD.encode(&raw));
        raw.iter_mut().for_each(|b| *b = 0);
        let tag = conn.next_tag();
        if conn.has_cap("SASL-IR") {
            let line = rexmail_vault::Secret::new(format!(
                "{tag} AUTHENTICATE PLAIN {}\r\n",
                resp.expose()
            ));
            conn.write(line.expose().as_bytes()).await?;
        } else {
            conn.write(format!("{tag} AUTHENTICATE PLAIN\r\n").as_bytes())
                .await?;
            let go = conn.read().await?;
            if !go.starts_with(b"+") {
                return Err(SyncError::Auth(String::from_utf8_lossy(&go).into_owned()));
            }
            let line = rexmail_vault::Secret::new(format!("{}\r\n", resp.expose()));
            conn.write(line.expose().as_bytes()).await?;
        }
        conn.finish(&tag, Vec::new()).await?
    } else {
        conn.run(&[
            Part::Text("LOGIN "),
            Part::Str(user.as_bytes()),
            Part::Text(" "),
            Part::Str(password.expose().as_bytes()),
        ])
        .await?
    };
    if !d.ok {
        return Err(SyncError::Auth(d.text));
    }
    Ok(())
}

/// Parses `* n FETCH (...)` responses into one entry per UID.
fn parse_fetches(untagged: &[Vec<u8>]) -> Result<BTreeMap<u32, Fetched>> {
    let mut out: BTreeMap<u32, Fetched> = BTreeMap::new();
    for u in untagged {
        let mut p = Parser::new(&u[2..]);
        if p.word()?.parse::<u32>().is_err() {
            continue;
        }
        if !p.word()?.eq_ignore_ascii_case("FETCH") {
            continue;
        }
        let Item::List(items) = p.item()? else {
            continue;
        };
        let mut f = Fetched::default();
        let mut it = items.into_iter();
        while let (Some(k), Some(v)) = (it.next(), it.next()) {
            let Some(k) = k.as_atom().map(str::to_ascii_uppercase) else {
                continue;
            };
            match k.as_str() {
                "UID" => f.uid = v.as_number().unwrap_or(0) as u32,
                "FLAGS" => {
                    if let Item::List(l) = v {
                        f.flags = Some(
                            l.iter()
                                .filter_map(|x| x.as_atom().map(str::to_owned))
                                .collect(),
                        );
                    }
                }
                "INTERNALDATE" => {
                    f.internal_date = v
                        .as_bytes()
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .and_then(rexmail_store::time::parse_imap_datetime);
                }
                "RFC822.SIZE" => f.size = v.as_number(),
                "BODY[]" => f.body = v.into_bytes(),
                _ => {}
            }
        }
        // A FETCH without a UID is a flag change the server told us about
        // on its own; it can't be matched to a message, so skip it.
        if f.uid == 0 {
            continue;
        }
        let e = out.entry(f.uid).or_insert_with(|| Fetched {
            uid: f.uid,
            ..Default::default()
        });
        if f.flags.is_some() {
            e.flags = f.flags;
        }
        if f.internal_date.is_some() {
            e.internal_date = f.internal_date;
        }
        if f.size.is_some() {
            e.size = f.size;
        }
        if f.body.is_some() {
            e.body = f.body;
        }
    }
    Ok(out)
}

/// `1:3,7,9:10` for a list of UIDs.
pub fn uid_set(uids: &[u32]) -> String {
    let mut v = uids.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut out = String::new();
    let mut i = 0;
    while i < v.len() {
        let start = v[i];
        let mut end = start;
        while i + 1 < v.len() && v[i + 1] == end + 1 {
            i += 1;
            end = v[i];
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_sets() {
        assert_eq!(uid_set(&[3, 1, 2, 7, 9, 10, 10]), "1:3,7,9:10");
        assert_eq!(uid_set(&[5]), "5");
    }

    #[test]
    fn public_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
            "192.0.2.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["93.184.216.34", "2a00:1450:4001::1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn parses_fetch_responses() {
        let resps = vec![
            b"* 1 FETCH (UID 4 FLAGS (\\Seen $Label1) INTERNALDATE \"12-Dec-2026 10:00:00 +0000\" RFC822.SIZE 120)".to_vec(),
            b"* 2 FETCH (FLAGS (\\Seen))".to_vec(),
            b"* 2 FETCH (UID 9 BODY[] {3}\r\nabc)".to_vec(),
            b"* 2 FETCH (UID 9 FLAGS (\\Answered))".to_vec(),
        ];
        let m = parse_fetches(&resps).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(
            m[&4].flags.as_deref(),
            Some(&["\\Seen".to_owned(), "$Label1".to_owned()][..])
        );
        assert_eq!(m[&4].size, Some(120));
        assert!(m[&4].internal_date.is_some());
        assert_eq!(m[&9].body.as_deref(), Some(&b"abc"[..]));
        assert_eq!(m[&9].flags.as_deref(), Some(&["\\Answered".to_owned()][..]));
    }

    #[tokio::test]
    async fn plain_only_to_this_machine() {
        let mut ep = Endpoint {
            host: "localhost".into(),
            port: 143,
            security: Security::Plain,
            trust: Trust::WebPki,
            allow_private: true,
            timeout: Duration::from_secs(5),
            max_message: 1 << 20,
        };
        assert!(resolve(&ep).await.is_ok());
        ep.host = "10.0.0.1".into();
        assert!(matches!(resolve(&ep).await, Err(SyncError::Policy(_))));
        ep.security = Security::Tls;
        ep.allow_private = false;
        assert!(matches!(resolve(&ep).await, Err(SyncError::Policy(_))));
        ep.host = "127.0.0.1".into();
        assert!(matches!(resolve(&ep).await, Err(SyncError::Policy(_))));
        ep.host = "bad host".into();
        assert!(matches!(resolve(&ep).await, Err(SyncError::Invalid(_))));
    }
}

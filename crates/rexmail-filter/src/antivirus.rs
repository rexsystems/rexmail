//! Virus scanning through a ClamAV daemon (`clamd`), over TCP or a Unix
//! socket, with its `INSTREAM` command: the message is sent in chunks and
//! never touches the disk on our side.

use std::{fmt, io, path::PathBuf, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Where clamd listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamdAddr {
    /// `host:port`, such as `127.0.0.1:3310` or `clamav:3310`.
    Tcp(String),
    /// A Unix socket path, such as `/run/clamav/clamd.ctl`.
    Unix(PathBuf),
}

impl ClamdAddr {
    /// A path starting with `/` is a Unix socket; anything else is
    /// `host:port`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.starts_with('/') {
            return Ok(ClamdAddr::Unix(PathBuf::from(s)));
        }
        match s.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => {
                Ok(ClamdAddr::Tcp(s.to_owned()))
            }
            _ => Err(format!(
                "clamd must be host:port or a Unix socket path, got {s:?}"
            )),
        }
    }
}

impl fmt::Display for ClamdAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClamdAddr::Tcp(a) => f.write_str(a),
            ClamdAddr::Unix(p) => write!(f, "{}", p.display()),
        }
    }
}

/// What clamd said about a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scan {
    Clean,
    /// The name of what it found, such as `Eicar-Signature`.
    Infected(String),
}

/// A clamd client.
#[derive(Debug, Clone)]
pub struct Clamd {
    pub addr: ClamdAddr,
    pub timeout: Duration,
}

const CHUNK: usize = 64 * 1024;
/// clamd's answers are one short line.
const MAX_ANSWER: usize = 4096;

impl Clamd {
    pub fn new(addr: ClamdAddr, timeout: Duration) -> Self {
        Self { addr, timeout }
    }

    /// Scans `message`. An error means clamd couldn't be reached or
    /// couldn't scan it (too big, out of memory, a broken answer).
    pub async fn scan(&self, message: &[u8]) -> io::Result<Scan> {
        match tokio::time::timeout(self.timeout, self.scan_inner(message)).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "clamd took too long to answer",
            )),
        }
    }

    async fn scan_inner(&self, message: &[u8]) -> io::Result<Scan> {
        match &self.addr {
            ClamdAddr::Tcp(a) => {
                let s = tokio::net::TcpStream::connect(a).await?;
                instream(s, message).await
            }
            #[cfg(unix)]
            ClamdAddr::Unix(p) => {
                let s = tokio::net::UnixStream::connect(p).await?;
                instream(s, message).await
            }
            #[cfg(not(unix))]
            ClamdAddr::Unix(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unix sockets aren't available here",
            )),
        }
    }
}

async fn instream<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, message: &[u8]) -> io::Result<Scan> {
    s.write_all(b"zINSTREAM\0").await?;
    for chunk in message.chunks(CHUNK) {
        s.write_all(&(chunk.len() as u32).to_be_bytes()).await?;
        s.write_all(chunk).await?;
    }
    s.write_all(&0u32.to_be_bytes()).await?;
    s.flush().await?;
    let mut answer = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        answer.extend_from_slice(&buf[..n]);
        if answer.contains(&0) || answer.len() > MAX_ANSWER {
            break;
        }
    }
    parse_answer(&answer)
}

/// Reads `stream: OK`, `stream: <name> FOUND` or an error line.
pub fn parse_answer(raw: &[u8]) -> io::Result<Scan> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let text = String::from_utf8_lossy(&raw[..end]);
    let text = text.trim();
    let body = text.strip_prefix("stream:").map(str::trim).unwrap_or(text);
    if body == "OK" {
        return Ok(Scan::Clean);
    }
    if let Some(name) = body.strip_suffix(" FOUND") {
        let name: String = name
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(100)
            .collect();
        return Ok(Scan::Infected(name.trim().to_owned()));
    }
    let shown: String = body.chars().take(200).collect();
    Err(io::Error::other(if shown.is_empty() {
        "clamd closed the connection without an answer".to_owned()
    } else {
        format!("clamd: {shown}")
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers() {
        assert_eq!(parse_answer(b"stream: OK\0").unwrap(), Scan::Clean);
        assert_eq!(
            parse_answer(b"stream: Eicar-Signature FOUND\0").unwrap(),
            Scan::Infected("Eicar-Signature".into())
        );
        assert!(parse_answer(b"INSTREAM size limit exceeded. ERROR\0").is_err());
        assert!(parse_answer(b"").is_err());
    }

    #[test]
    fn addresses() {
        assert_eq!(
            ClamdAddr::parse("127.0.0.1:3310").unwrap(),
            ClamdAddr::Tcp("127.0.0.1:3310".into())
        );
        assert_eq!(
            ClamdAddr::parse("/run/clamav/clamd.ctl").unwrap(),
            ClamdAddr::Unix("/run/clamav/clamd.ctl".into())
        );
        assert!(ClamdAddr::parse("clamav").is_err());
        assert!(ClamdAddr::parse(":3310").is_err());
    }

    #[tokio::test]
    async fn talks_instream() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut cmd = [0u8; 10];
            s.read_exact(&mut cmd).await.unwrap();
            assert_eq!(&cmd, b"zINSTREAM\0");
            let mut got = Vec::new();
            loop {
                let mut len = [0u8; 4];
                s.read_exact(&mut len).await.unwrap();
                let n = u32::from_be_bytes(len) as usize;
                if n == 0 {
                    break;
                }
                let mut b = vec![0; n];
                s.read_exact(&mut b).await.unwrap();
                got.extend(b);
            }
            assert_eq!(got.len(), 200_000);
            s.write_all(b"stream: OK\0").await.unwrap();
        });
        let c = Clamd::new(ClamdAddr::Tcp(addr.to_string()), Duration::from_secs(5));
        assert_eq!(c.scan(&vec![b'a'; 200_000]).await.unwrap(), Scan::Clean);
    }
}

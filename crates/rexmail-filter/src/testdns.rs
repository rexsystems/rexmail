//! A tiny DNS server for tests, so checks that need DNS run without the
//! network. It answers A, AAAA, MX, PTR and TXT questions from a table
//! and says NXDOMAIN to everything else.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};
use tokio::net::UdpSocket;

const A: u16 = 1;
const PTR: u16 = 12;
const MX: u16 = 15;
const TXT: u16 = 16;
const AAAA: u16 = 28;

type Table = HashMap<(String, u16), Vec<Vec<u8>>>;

/// The records a [`FakeDns`] serves. Add records any time; answers follow.
#[derive(Clone, Default)]
pub struct Records(Arc<Mutex<Table>>);

fn key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in key(name).split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// The name a PTR lookup of `ip` asks for.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::new();
            for b in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s + "ip6.arpa"
        }
    }
}

impl Records {
    fn add(&self, name: &str, kind: u16, rdata: Vec<u8>) -> &Self {
        self.0
            .lock()
            .expect("dns table")
            .entry((key(name), kind))
            .or_default()
            .push(rdata);
        self
    }

    pub fn txt(&self, name: &str, value: &str) -> &Self {
        let mut rdata = Vec::new();
        for chunk in value.as_bytes().chunks(255) {
            rdata.push(chunk.len() as u8);
            rdata.extend_from_slice(chunk);
        }
        self.add(name, TXT, rdata)
    }

    pub fn ip(&self, name: &str, ip: IpAddr) -> &Self {
        match ip {
            IpAddr::V4(v4) => self.add(name, A, v4.octets().to_vec()),
            IpAddr::V6(v6) => self.add(name, AAAA, v6.octets().to_vec()),
        }
    }

    pub fn mx(&self, name: &str, preference: u16, host: &str) -> &Self {
        let mut rdata = preference.to_be_bytes().to_vec();
        rdata.extend(encode_name(host));
        self.add(name, MX, rdata)
    }

    pub fn ptr(&self, ip: IpAddr, host: &str) -> &Self {
        self.add(&reverse_name(ip), PTR, encode_name(host))
    }

    fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        if query.len() < 12 || query[4..6] != [0, 1] {
            return None;
        }
        // The question: labels up to the root, then type and class.
        let mut i = 12;
        let mut labels = Vec::new();
        loop {
            let len = *query.get(i)? as usize;
            i += 1;
            if len == 0 {
                break;
            }
            labels.push(String::from_utf8_lossy(query.get(i..i + len)?).into_owned());
            i += len;
        }
        let qtype = u16::from_be_bytes([*query.get(i)?, *query.get(i + 1)?]);
        let question = &query[12..i + 4];
        let name = labels.join(".").to_ascii_lowercase();
        let table = self.0.lock().expect("dns table");
        let answers = table.get(&(name.clone(), qtype));
        let exists = table.keys().any(|(n, _)| *n == name);
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&query[0..2]);
        // Response, recursion desired and available; NXDOMAIN when the
        // name has no records at all, NODATA when only this type is missing.
        let rcode = if exists { 0 } else { 3 };
        out.extend_from_slice(&[0x81, 0x80 | rcode]);
        out.extend_from_slice(&[0, 1]);
        let n = answers.map_or(0, Vec::len) as u16;
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(question);
        for rdata in answers.into_iter().flatten() {
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        Some(out)
    }
}

/// A DNS server on a local UDP port, answering from its [`Records`].
pub struct FakeDns {
    pub addr: SocketAddr,
    pub records: Records,
}

impl FakeDns {
    pub async fn start() -> std::io::Result<FakeDns> {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = sock.local_addr()?;
        let records = Records::default();
        let served = records.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                if let Some(reply) = served.answer(&buf[..n]) {
                    let _ = sock.send_to(&reply, from).await;
                }
            }
        });
        Ok(FakeDns { addr, records })
    }

    /// A resolver that asks only this server.
    pub fn authenticator(&self) -> mail_auth::MessageAuthenticator {
        use hickory_resolver::config::{
            ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts,
        };
        let mut conn = ConnectionConfig::udp();
        conn.port = self.addr.port();
        let ns = NameServerConfig::new(self.addr.ip(), true, vec![conn]);
        let config = ResolverConfig::from_parts(None, vec![], vec![ns]);
        let mut opts = ResolverOpts::default();
        opts.cache_size = 0;
        opts.attempts = 1;
        opts.timeout = std::time::Duration::from_secs(2);
        mail_auth::MessageAuthenticator::new(config, opts).expect("resolver")
    }
}

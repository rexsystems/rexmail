//! Logs an admin can search in the panel: what became of each message and
//! who signed in or tried to. Old entries go after a set number of days,
//! and each log also has a most entries it keeps, so a flood of refused
//! mail or wrong passwords can't fill the disk.

use crate::{Protocol, Result, Store, normalize_address, now};
use rusqlite::{params, params_from_iter, types::Value};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE delivery_log (
        id INTEGER PRIMARY KEY,
        at INTEGER NOT NULL,
        direction TEXT NOT NULL,
        status TEXT NOT NULL,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        server TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX delivery_log_at ON delivery_log(at);
    CREATE TABLE login_log (
        id INTEGER PRIMARY KEY,
        at INTEGER NOT NULL,
        ok INTEGER NOT NULL,
        address TEXT NOT NULL,
        protocol TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        ip TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX login_log_at ON login_log(at);
"#;

/// Most entries each log keeps, whatever their age.
pub const MAX_LOG_ENTRIES: i64 = 500_000;
/// How often, in new entries, a log is cut back to that size.
const TRIM_EVERY: i64 = 1000;
/// Longest text kept from another server's reply, in characters.
const MAX_DETAIL: usize = 500;
/// Most entries one search returns.
pub const MAX_LOG_PAGE: u32 = 200;

/// Which way a message went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From another server to an account here.
    In,
    /// To another server.
    Out,
    /// Between accounts here.
    Local,
}

impl Direction {
    pub const ALL: [Direction; 3] = [Self::In, Self::Out, Self::Local];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
            Self::Local => "local",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.as_str() == s)
    }
}

/// What came of a delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStatus {
    /// In the mailbox, or taken by the other server.
    Delivered,
    /// Not now; whoever holds the message tries again later.
    Deferred,
    /// Refused for good.
    Rejected,
    /// Held in the quarantine.
    Held,
}

impl DeliveryStatus {
    pub const ALL: [DeliveryStatus; 4] =
        [Self::Delivered, Self::Deferred, Self::Rejected, Self::Held];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Deferred => "deferred",
            Self::Rejected => "rejected",
            Self::Held => "held",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.as_str() == s)
    }
}

/// One delivery to write down.
#[derive(Debug, Clone)]
pub struct LoggedDelivery<'a> {
    pub direction: Direction,
    pub status: DeliveryStatus,
    /// The envelope sender; empty for bounces and automatic mail.
    pub sender: &'a str,
    pub recipient: &'a str,
    /// The server on the other end: its name, or its IP address.
    pub server: &'a str,
    /// The reply, or why it ended this way.
    pub detail: &'a str,
}

/// Where someone signed in: a mail protocol, or the web panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginVia {
    Panel,
    /// The panel, through the single sign-on provider.
    Sso,
    App(Protocol),
}

impl LoginVia {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Panel => "web",
            Self::Sso => "sso",
            Self::App(p) => p.as_str(),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "web" => return Some(Self::Panel),
            "sso" => return Some(Self::Sso),
            _ => {}
        }
        Protocol::parse(s).map(Self::App)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryEntry {
    pub id: i64,
    pub at: i64,
    pub direction: String,
    pub status: String,
    pub sender: String,
    pub recipient: String,
    pub server: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginEntry {
    pub id: i64,
    pub at: i64,
    pub ok: bool,
    /// Empty when what was typed isn't an email address.
    pub address: String,
    pub protocol: String,
    pub detail: String,
    pub ip: String,
}

/// What both searches have in common.
#[derive(Debug, Clone, Default)]
pub struct LogPage {
    /// Text to find anywhere in an entry.
    pub text: String,
    /// Only entries from this time on.
    pub since: Option<i64>,
    /// Only entries older than the one with this id, for the next page.
    pub before: Option<i64>,
    /// 0 means the most allowed.
    pub limit: u32,
}

#[derive(Debug, Clone, Default)]
pub struct DeliverySearch {
    pub page: LogPage,
    pub direction: Option<Direction>,
    pub status: Option<DeliveryStatus>,
}

#[derive(Debug, Clone, Default)]
pub struct LoginSearch {
    pub page: LogPage,
    pub ok: Option<bool>,
    pub via: Option<LoginVia>,
}

/// How full the outbound queue is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueStats {
    /// Not tried yet.
    pub waiting: i64,
    /// Failed at least once and due to be tried again.
    pub retrying: i64,
    /// When the oldest entry was queued.
    pub oldest: Option<i64>,
}

/// The conditions of a search, put together one by one.
#[derive(Default)]
struct Filter {
    sql: Vec<String>,
    values: Vec<Value>,
}

impl Filter {
    fn add(&mut self, condition: &str, value: impl Into<Value>) {
        self.sql.push(condition.to_owned());
        self.values.push(value.into());
    }

    fn page(page: &LogPage, columns: &[&str]) -> Self {
        let mut f = Filter::default();
        // Every word has to be somewhere in the entry.
        for word in page.text.split_whitespace().take(8) {
            let any = columns
                .iter()
                .map(|c| format!("{c} LIKE ? ESCAPE '\\'"))
                .collect::<Vec<_>>()
                .join(" OR ");
            f.sql.push(format!("({any})"));
            let like = format!("%{}%", escape_like(word));
            for _ in columns {
                f.values.push(like.clone().into());
            }
        }
        if let Some(since) = page.since {
            f.add("at >= ?", since);
        }
        if let Some(before) = page.before {
            f.add("id < ?", before);
        }
        f
    }

    /// The end of the query: conditions, order and limit.
    fn finish(mut self, limit: u32) -> (String, Vec<Value>) {
        let limit = match limit {
            0 => MAX_LOG_PAGE,
            n => n.min(MAX_LOG_PAGE),
        };
        self.values.push(i64::from(limit).into());
        let conditions = if self.sql.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", self.sql.join(" AND "))
        };
        (
            format!("{conditions} ORDER BY id DESC LIMIT ?"),
            self.values,
        )
    }
}

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// One line of text, cut to a sensible length.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_DETAIL)
        .collect()
}

impl Store {
    /// Counts a delivery and writes it to the log. Trouble with the log
    /// never gets in the way of the mail, so it is only reported.
    pub fn log_delivery(&self, d: &LoggedDelivery<'_>) {
        rexmail_metrics::DELIVERIES.inc([d.direction.as_str(), d.status.as_str()]);
        let conn = self.conn();
        let res = conn.execute(
            "INSERT INTO delivery_log(at, direction, status, sender, recipient, server, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                now(),
                d.direction.as_str(),
                d.status.as_str(),
                clean(d.sender),
                clean(d.recipient),
                clean(d.server),
                clean(d.detail)
            ],
        );
        let res = res.and_then(|_| trim(&conn, "delivery_log", MAX_LOG_ENTRIES, TRIM_EVERY));
        if let Err(e) = res {
            tracing::warn!("cannot write the delivery log: {e}");
        }
    }

    /// Counts a sign-in and writes it to the log. `user` is what was typed;
    /// it is kept only when it is an email address, because people
    /// sometimes type their password there.
    pub fn log_login(&self, via: LoginVia, user: &str, ok: bool, detail: &str, ip: &str) {
        let result = if ok { "ok" } else { "failed" };
        rexmail_metrics::LOGINS.inc([via.as_str(), result]);
        let address = normalize_address(user).unwrap_or_default();
        let conn = self.conn();
        let res = conn.execute(
            "INSERT INTO login_log(at, ok, address, protocol, detail, ip)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![now(), ok, address, via.as_str(), clean(detail), ip],
        );
        let res = res.and_then(|_| trim(&conn, "login_log", MAX_LOG_ENTRIES, TRIM_EVERY));
        if let Err(e) = res {
            tracing::warn!("cannot write the sign-in log: {e}");
        }
    }

    /// Deliveries that match, newest first.
    pub fn deliveries(&self, s: &DeliverySearch) -> Result<Vec<DeliveryEntry>> {
        let mut f = Filter::page(&s.page, &["sender", "recipient", "server", "detail"]);
        if let Some(d) = s.direction {
            f.add("direction = ?", d.as_str().to_owned());
        }
        if let Some(st) = s.status {
            f.add("status = ?", st.as_str().to_owned());
        }
        let (end, values) = f.finish(s.page.limit);
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT id, at, direction, status, sender, recipient, server, detail
             FROM delivery_log {end}"
        ))?;
        let rows = st.query_map(params_from_iter(values), |r| {
            Ok(DeliveryEntry {
                id: r.get(0)?,
                at: r.get(1)?,
                direction: r.get(2)?,
                status: r.get(3)?,
                sender: r.get(4)?,
                recipient: r.get(5)?,
                server: r.get(6)?,
                detail: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Sign-ins that match, newest first.
    pub fn logins(&self, s: &LoginSearch) -> Result<Vec<LoginEntry>> {
        let mut f = Filter::page(&s.page, &["address", "detail", "ip"]);
        if let Some(ok) = s.ok {
            f.add("ok = ?", i64::from(ok));
        }
        if let Some(via) = s.via {
            f.add("protocol = ?", via.as_str().to_owned());
        }
        let (end, values) = f.finish(s.page.limit);
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT id, at, ok, address, protocol, detail, ip FROM login_log {end}"
        ))?;
        let rows = st.query_map(params_from_iter(values), |r| {
            Ok(LoginEntry {
                id: r.get(0)?,
                at: r.get(1)?,
                ok: r.get(2)?,
                address: r.get(3)?,
                protocol: r.get(4)?,
                detail: r.get(5)?,
                ip: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Removes log entries older than the given days; 0 keeps them.
    /// Returns how many went.
    pub fn expire_logs(
        &self,
        delivery_days: u32,
        login_days: u32,
        audit_days: u32,
    ) -> Result<usize> {
        let conn = self.conn();
        let mut gone = 0;
        for (table, days) in [
            ("delivery_log", delivery_days),
            ("login_log", login_days),
            ("audit_log", audit_days),
        ] {
            if days > 0 {
                gone += conn.execute(
                    &format!("DELETE FROM {table} WHERE at < ?1"),
                    [now() - i64::from(days) * 86_400],
                )?;
            }
        }
        Ok(gone)
    }

    pub fn queue_stats(&self) -> Result<QueueStats> {
        Ok(self.conn().query_row(
            "SELECT COALESCE(SUM(attempts = 0), 0), COALESCE(SUM(attempts > 0), 0), MIN(created_at)
             FROM queue",
            [],
            |r| {
                Ok(QueueStats {
                    waiting: r.get(0)?,
                    retrying: r.get(1)?,
                    oldest: r.get(2)?,
                })
            },
        )?)
    }

    /// Whether the database answers and the message folder is there.
    pub fn check(&self) -> Result<()> {
        self.conn()
            .query_row("SELECT COUNT(*) FROM domains", [], |_| Ok(()))?;
        self.blobs.check()?;
        Ok(())
    }
}

/// Every `every` new entries, drops the oldest ones beyond `keep`. Entries
/// are only ever removed from the old end, so ids count them well enough.
fn trim(conn: &rusqlite::Connection, table: &str, keep: i64, every: i64) -> rusqlite::Result<()> {
    let id = conn.last_insert_rowid();
    if id % every == 0 {
        conn.execute(&format!("DELETE FROM {table} WHERE id <= ?1"), [id - keep])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        (dir, s)
    }

    fn sent<'a>(recipient: &'a str, status: DeliveryStatus, detail: &'a str) -> LoggedDelivery<'a> {
        LoggedDelivery {
            direction: Direction::Out,
            status,
            sender: "alice@example.com",
            recipient,
            server: "mx.example.net",
            detail,
        }
    }

    fn find(s: &Store, text: &str) -> Vec<String> {
        s.deliveries(&DeliverySearch {
            page: LogPage {
                text: text.into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|e| e.recipient)
        .collect()
    }

    #[test]
    fn searches_deliveries() {
        let (_d, s) = store();
        s.log_delivery(&sent("b@example.net", DeliveryStatus::Delivered, "250 ok"));
        s.log_delivery(&sent("c_d@example.net", DeliveryStatus::Deferred, "451 x"));
        s.log_delivery(&sent("cxd@example.net", DeliveryStatus::Rejected, "550 y"));
        assert_eq!(
            find(&s, ""),
            ["cxd@example.net", "c_d@example.net", "b@example.net"]
        );
        assert_eq!(find(&s, "C_D"), ["c_d@example.net"], "_ is not a wildcard");
        assert!(find(&s, "%").is_empty());
        assert_eq!(find(&s, "alice 550"), ["cxd@example.net"]);
        assert!(find(&s, "bob 550").is_empty());

        let one = |status, direction| {
            s.deliveries(&DeliverySearch {
                status,
                direction,
                ..Default::default()
            })
            .unwrap()
            .len()
        };
        assert_eq!(one(Some(DeliveryStatus::Deferred), None), 1);
        assert_eq!(one(None, Some(Direction::Out)), 3);
        assert_eq!(one(Some(DeliveryStatus::Held), Some(Direction::In)), 0);
    }

    #[test]
    fn pages_go_back_in_time() {
        let (_d, s) = store();
        for i in 0..5 {
            let to = format!("u{i}@example.net");
            s.log_delivery(&sent(&to, DeliveryStatus::Delivered, ""));
        }
        let mut page = LogPage {
            limit: 2,
            ..Default::default()
        };
        let mut seen = Vec::new();
        loop {
            let got = s
                .deliveries(&DeliverySearch {
                    page: page.clone(),
                    ..Default::default()
                })
                .unwrap();
            let Some(last) = got.last() else { break };
            page.before = Some(last.id);
            seen.extend(got.into_iter().map(|e| e.recipient));
        }
        assert_eq!(seen.len(), 5);
        assert_eq!(seen[0], "u4@example.net");
        assert_eq!(seen[4], "u0@example.net");
    }

    #[test]
    fn details_are_one_short_line() {
        let (_d, s) = store();
        let long = format!("550 no\r\nway {}", "x".repeat(2000));
        s.log_delivery(&sent("b@example.net", DeliveryStatus::Rejected, &long));
        let e = &s.deliveries(&DeliverySearch::default()).unwrap()[0];
        assert!(e.detail.starts_with("550 no  way x"));
        assert_eq!(e.detail.chars().count(), MAX_DETAIL);
    }

    #[test]
    fn sign_ins_never_keep_a_mistyped_password() {
        let (_d, s) = store();
        let imap = LoginVia::App(Protocol::Imap);
        s.log_login(imap, "Bob@Example.com", true, "password", "192.0.2.1");
        s.log_login(imap, "hunter2 hunter2", false, "wrong", "192.0.2.2");
        s.log_login(LoginVia::Panel, "", false, "wrong", "2001:db8::1");
        let all = s.logins(&LoginSearch::default()).unwrap();
        let who: Vec<&str> = all.iter().map(|e| e.address.as_str()).collect();
        assert_eq!(who, ["", "", "bob@example.com"]);
        let failed = LoginSearch {
            ok: Some(false),
            via: Some(LoginVia::Panel),
            ..Default::default()
        };
        assert_eq!(s.logins(&failed).unwrap()[0].ip, "2001:db8::1");
        let by_ip = LoginSearch {
            page: LogPage {
                text: "192.0.2.1".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(s.logins(&by_ip).unwrap()[0].ok);
    }

    #[test]
    fn old_entries_expire() {
        let (_d, s) = store();
        let age = |table: &str, days: i64| {
            let sql = format!("UPDATE {table} SET at = at - ?1");
            s.conn().execute(&sql, [days * 86_400]).unwrap();
        };
        s.log_delivery(&sent("old@example.net", DeliveryStatus::Delivered, ""));
        s.log_login(LoginVia::Panel, "a@example.com", true, "", "");
        s.audit("a@example.com", "login", "", "").unwrap();
        for t in ["delivery_log", "login_log", "audit_log"] {
            age(t, 31);
        }
        s.log_delivery(&sent("new@example.net", DeliveryStatus::Delivered, ""));
        assert_eq!(s.expire_logs(0, 0, 0).unwrap(), 0, "0 keeps everything");
        assert_eq!(s.expire_logs(30, 90, 0).unwrap(), 1);
        assert_eq!(find(&s, ""), ["new@example.net"]);
        assert_eq!(s.logins(&LoginSearch::default()).unwrap().len(), 1);
        assert_eq!(s.expire_logs(30, 30, 30).unwrap(), 2);
        assert!(s.audit_log(10).unwrap().is_empty());
    }

    #[test]
    fn the_log_stops_growing() {
        let (_d, s) = store();
        for _ in 0..25 {
            s.log_delivery(&sent("b@example.net", DeliveryStatus::Delivered, ""));
            trim(&s.conn(), "delivery_log", 10, 5).unwrap();
        }
        assert_eq!(find(&s, "").len(), 10);
    }

    #[test]
    fn queue_numbers_and_health() {
        let (_d, s) = store();
        assert_eq!(s.queue_stats().unwrap(), QueueStats::default());
        let blob = s.put_blob(b"x").unwrap();
        s.enqueue("a@example.com", "b@example.net", &blob).unwrap();
        let id = s.enqueue("a@example.com", "c@example.net", &blob).unwrap();
        s.reschedule(id, now() + 60, "timeout").unwrap();
        let q = s.queue_stats().unwrap();
        assert_eq!((q.waiting, q.retrying), (1, 1));
        assert!(q.oldest.is_some());
        s.check().unwrap();
    }
}

//! What the server counts while it runs: connections, deliveries, sign-ins
//! and spam verdicts, written out in the Prometheus text format.
//!
//! The counters are statics, so any protocol crate can add to them without
//! passing a handle around. They start from zero with the process, which is
//! what Prometheus expects. Label values are always fixed words from the
//! code, never addresses or anything else a client sends, so the number of
//! series stays small and the page gives nobody away.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Mutex, MutexGuard},
};

/// The content type of a page of metrics.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Counter,
    Gauge,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Counter => "counter",
            Kind::Gauge => "gauge",
        }
    }
}

/// One metric with a number for each combination of `N` labels.
pub struct Family<const N: usize> {
    name: &'static str,
    help: &'static str,
    kind: Kind,
    labels: [&'static str; N],
    values: Mutex<BTreeMap<[&'static str; N], i64>>,
}

impl<const N: usize> Family<N> {
    const fn new(
        name: &'static str,
        help: &'static str,
        kind: Kind,
        labels: [&'static str; N],
    ) -> Self {
        Self {
            name,
            help,
            kind,
            labels,
            values: Mutex::new(BTreeMap::new()),
        }
    }

    fn values(&self) -> MutexGuard<'_, BTreeMap<[&'static str; N], i64>> {
        self.values.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn change(&self, labels: [&'static str; N], by: i64) {
        *self.values().entry(labels).or_insert(0) += by;
    }

    /// Counts one.
    pub fn inc(&self, labels: [&'static str; N]) {
        self.change(labels, 1);
    }

    /// Counts `n` at once.
    pub fn add(&self, labels: [&'static str; N], n: usize) {
        self.change(labels, i64::try_from(n).unwrap_or(i64::MAX));
    }

    pub fn get(&self, labels: [&'static str; N]) -> i64 {
        self.values().get(&labels).copied().unwrap_or(0)
    }
}

/// Mail by where it went and what came of it.
pub static DELIVERIES: Family<2> = Family::new(
    "rexmail_deliveries_total",
    "Delivery attempts by direction and result.",
    Kind::Counter,
    ["direction", "status"],
);

/// Sign-in attempts. `blocked` ones came from an address that failed too
/// often and weren't checked.
pub static LOGINS: Family<2> = Family::new(
    "rexmail_logins_total",
    "Sign-in attempts by protocol and result (ok, failed or blocked).",
    Kind::Counter,
    ["protocol", "result"],
);

/// What the filter did with scored or refused mail, for each recipient.
pub static SPAM: Family<1> = Family::new(
    "rexmail_spam_total",
    "Filtered incoming mail by what was done with it, for each recipient.",
    Kind::Counter,
    ["action"],
);

static CONNECTIONS_TOTAL: Family<1> = Family::new(
    "rexmail_connections_total",
    "Connections accepted.",
    Kind::Counter,
    ["listener"],
);

static CONNECTIONS_OPEN: Family<1> = Family::new(
    "rexmail_connections_open",
    "Connections open now.",
    Kind::Gauge,
    ["listener"],
);

static CONNECTIONS_REFUSED: Family<1> = Family::new(
    "rexmail_connections_refused_total",
    "Connections turned away because the listener was full.",
    Kind::Counter,
    ["listener"],
);

/// An open connection; dropping it counts it as closed.
pub struct OpenConnection(&'static str);

impl Drop for OpenConnection {
    fn drop(&mut self) {
        CONNECTIONS_OPEN.change([self.0], -1);
    }
}

/// Counts a connection on `listener` for as long as the result is kept.
pub fn connection(listener: &'static str) -> OpenConnection {
    CONNECTIONS_TOTAL.inc([listener]);
    CONNECTIONS_OPEN.inc([listener]);
    OpenConnection(listener)
}

/// Counts a connection turned away because `listener` was full.
pub fn connection_refused(listener: &'static str) {
    CONNECTIONS_REFUSED.inc([listener]);
}

/// Makes a listener's counters show up as 0 before its first connection,
/// so a graph or an alert on them has something to start from.
pub fn announce_listener(listener: &'static str) {
    for f in [&CONNECTIONS_TOTAL, &CONNECTIONS_OPEN, &CONNECTIONS_REFUSED] {
        f.add([listener], 0);
    }
}

/// A page of metrics being written.
#[derive(Default)]
pub struct Page(String);

impl Page {
    pub fn new() -> Self {
        Self::default()
    }

    fn head(&mut self, name: &str, help: &str, kind: Kind) {
        let _ = writeln!(self.0, "# HELP {name} {help}");
        let _ = writeln!(self.0, "# TYPE {name} {}", kind.as_str());
    }

    fn line(&mut self, name: &str, labels: &[(&str, &str)], value: i64) {
        self.0.push_str(name);
        for (i, (k, v)) in labels.iter().enumerate() {
            self.0.push(if i == 0 { '{' } else { ',' });
            let _ = write!(self.0, "{k}=\"{}\"", escape(v));
        }
        if !labels.is_empty() {
            self.0.push('}');
        }
        let _ = writeln!(self.0, " {value}");
    }

    /// A number read just now, with one line for each set of labels.
    pub fn gauge(&mut self, name: &str, help: &str, lines: &[(&[(&str, &str)], i64)]) {
        self.head(name, help, Kind::Gauge);
        for (labels, value) in lines {
            self.line(name, labels, *value);
        }
    }

    fn family<const N: usize>(&mut self, f: &Family<N>) {
        self.head(f.name, f.help, f.kind);
        for (values, n) in f.values().iter() {
            let labels: Vec<(&str, &str)> = f
                .labels
                .iter()
                .copied()
                .zip(values.iter().copied())
                .collect();
            self.line(f.name, &labels, *n);
        }
    }

    /// Adds every counter of this process and returns the page.
    pub fn finish(mut self) -> String {
        self.family(&CONNECTIONS_TOTAL);
        self.family(&CONNECTIONS_OPEN);
        self.family(&CONNECTIONS_REFUSED);
        self.family(&DELIVERIES);
        self.family(&LOGINS);
        self.family(&SPAM);
        self.0
    }
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_open_and_close() {
        let a = connection("test-open");
        let b = connection("test-open");
        assert_eq!(CONNECTIONS_OPEN.get(["test-open"]), 2);
        drop(a);
        drop(b);
        assert_eq!(CONNECTIONS_OPEN.get(["test-open"]), 0);
        assert_eq!(CONNECTIONS_TOTAL.get(["test-open"]), 2);
    }

    #[test]
    fn writes_the_text_format() {
        static F: Family<2> = Family::new("t_total", "Help.", Kind::Counter, ["a", "b"]);
        F.inc(["x", "y"]);
        F.add(["x", "y"], 2);
        F.add(["x", "z"], 0);
        let mut p = Page::new();
        p.family(&F);
        p.gauge("g", "A gauge.", &[(&[], -1), (&[("v", "a\"b\\c\nd")], 5)]);
        assert_eq!(
            p.0,
            "# HELP t_total Help.\n# TYPE t_total counter\n\
             t_total{a=\"x\",b=\"y\"} 3\nt_total{a=\"x\",b=\"z\"} 0\n\
             # HELP g A gauge.\n# TYPE g gauge\ng -1\ng{v=\"a\\\"b\\\\c\\nd\"} 5\n"
        );
    }

    #[test]
    fn announced_listeners_start_at_zero() {
        announce_listener("test-idle");
        connection_refused("test-full");
        let page = Page::new().finish();
        assert!(page.contains("rexmail_connections_open{listener=\"test-idle\"} 0\n"));
        assert!(page.contains("rexmail_connections_refused_total{listener=\"test-full\"} 1\n"));
    }
}

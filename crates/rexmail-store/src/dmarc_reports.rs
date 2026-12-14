//! DMARC aggregate reports (RFC 7489 section 7.2) that other providers
//! send about a domain's mail: where each domain collects them, and the
//! reports and their rows once parsed. Reading the messages lives in
//! rexmail-delivery.

use crate::{Result, Store, StoreError, normalize_address, now};
use rusqlite::{OptionalExtension, params, params_from_iter, types::Value as SqlValue};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE dmarc_settings (
        domain TEXT PRIMARY KEY REFERENCES domains(name) ON DELETE CASCADE,
        report_address TEXT NOT NULL
    );
    CREATE INDEX dmarc_settings_address ON dmarc_settings(report_address);
    CREATE TABLE dmarc_reports (
        id INTEGER PRIMARY KEY,
        domain TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE,
        policy_domain TEXT NOT NULL,
        org_name TEXT NOT NULL,
        email TEXT NOT NULL DEFAULT '',
        report_id TEXT NOT NULL,
        date_begin INTEGER NOT NULL,
        date_end INTEGER NOT NULL,
        adkim TEXT NOT NULL DEFAULT '',
        aspf TEXT NOT NULL DEFAULT '',
        p TEXT NOT NULL DEFAULT '',
        sp TEXT NOT NULL DEFAULT '',
        pct INTEGER,
        messages INTEGER NOT NULL,
        received_at INTEGER NOT NULL,
        UNIQUE(domain, org_name, report_id)
    );
    CREATE INDEX dmarc_reports_range ON dmarc_reports(domain, date_end);
    CREATE TABLE dmarc_report_rows (
        id INTEGER PRIMARY KEY,
        report_id INTEGER NOT NULL REFERENCES dmarc_reports(id) ON DELETE CASCADE,
        source_ip TEXT NOT NULL,
        count INTEGER NOT NULL,
        disposition TEXT NOT NULL,
        dkim TEXT NOT NULL,
        spf TEXT NOT NULL,
        header_from TEXT NOT NULL DEFAULT '',
        envelope_from TEXT NOT NULL DEFAULT '',
        reasons TEXT NOT NULL DEFAULT '',
        auth TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX dmarc_report_rows_report ON dmarc_report_rows(report_id);
"#;

/// Most reports kept for one domain in a day; past that more are dropped,
/// so a flood of made-up reports can't fill the disk.
pub const MAX_DMARC_REPORTS_PER_DAY: i64 = 500;
/// Most rows one report may have.
pub const MAX_DMARC_ROWS: usize = 10_000;
/// Most sources in a summary.
pub const MAX_DMARC_SOURCES: usize = 100;

/// One aggregate report, as parsed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DmarcReport {
    pub org_name: String,
    pub email: String,
    pub report_id: String,
    pub date_begin: i64,
    pub date_end: i64,
    /// The domain the policy is published for, as the report says.
    pub policy_domain: String,
    pub adkim: String,
    pub aspf: String,
    pub p: String,
    pub sp: String,
    pub pct: Option<u32>,
    pub rows: Vec<DmarcRow>,
}

impl DmarcReport {
    /// Messages the report covers.
    pub fn messages(&self) -> u64 {
        self.rows.iter().map(|r| r.count).sum()
    }
}

/// One row of a report: mail from one source with one outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DmarcRow {
    pub source_ip: String,
    pub count: u64,
    /// `none`, `quarantine` or `reject`: what the receiver did.
    pub disposition: String,
    /// The DMARC-aligned DKIM result, `pass` or `fail`.
    pub dkim: String,
    /// The DMARC-aligned SPF result, `pass` or `fail`.
    pub spf: String,
    pub header_from: String,
    pub envelope_from: String,
    /// Why the receiver didn't apply the policy, like `forwarded`.
    pub reasons: Vec<String>,
    /// The raw DKIM and SPF results, aligned or not.
    pub auth: Vec<DmarcAuth>,
}

impl DmarcRow {
    /// DMARC passes when either aligned result passes.
    pub fn passes(&self) -> bool {
        self.dkim == "pass" || self.spf == "pass"
    }
}

/// One raw DKIM or SPF result of a row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DmarcAuth {
    /// `dkim` or `spf`.
    pub method: String,
    pub domain: String,
    /// The DKIM selector, or the SPF scope (`mfrom`, `helo`).
    pub detail: String,
    pub result: String,
}

/// A stored report without its rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcReportInfo {
    pub id: i64,
    pub domain: String,
    pub policy_domain: String,
    pub org_name: String,
    pub email: String,
    pub report_id: String,
    pub date_begin: i64,
    pub date_end: i64,
    pub adkim: String,
    pub aspf: String,
    pub p: String,
    pub sp: String,
    pub pct: Option<u32>,
    pub messages: u64,
    /// Messages in it that failed DMARC.
    pub failed: u64,
    pub received_at: i64,
}

/// Mail from one source address over a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcSource {
    pub source_ip: String,
    pub messages: u64,
    pub dkim_fail: u64,
    pub spf_fail: u64,
    pub dmarc_fail: u64,
    /// Header From domains seen from it, a few at most.
    pub header_from: Vec<String>,
    /// Organisations that reported it.
    pub reporters: Vec<String>,
}

/// Totals over a time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DmarcSummary {
    pub reports: u64,
    pub messages: u64,
    pub dkim_pass: u64,
    pub spf_pass: u64,
    pub dmarc_pass: u64,
    pub quarantined: u64,
    pub rejected: u64,
    pub sources: Vec<DmarcSource>,
}

/// Which reports a question is about.
#[derive(Debug, Clone, Default)]
pub struct DmarcFilter {
    /// Only these domains; `None` for all.
    pub domains: Option<Vec<String>>,
    /// Reports whose time ends after this.
    pub since: Option<i64>,
    /// Reports whose time begins before this.
    pub until: Option<i64>,
}

impl DmarcFilter {
    /// The WHERE clause for `dmarc_reports r` and its values.
    fn clause(&self) -> (String, Vec<SqlValue>) {
        let mut parts = vec!["1 = 1".to_owned()];
        let mut values = Vec::new();
        if let Some(d) = &self.domains {
            if d.is_empty() {
                parts.push("0 = 1".into());
            } else {
                parts.push(format!("r.domain IN ({})", vec!["?"; d.len()].join(", ")));
                values.extend(d.iter().map(|d| SqlValue::Text(d.to_lowercase())));
            }
        }
        if let Some(t) = self.since {
            parts.push("r.date_end > ?".into());
            values.push(SqlValue::Integer(t));
        }
        if let Some(t) = self.until {
            parts.push("r.date_begin < ?".into());
            values.push(SqlValue::Integer(t));
        }
        (parts.join(" AND "), values)
    }
}

/// Keeps tabs and line ends out of the packed columns.
fn flat(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}

fn pack_auth(auth: &[DmarcAuth]) -> String {
    auth.iter()
        .map(|a| {
            format!(
                "{}\t{}\t{}\t{}",
                flat(&a.method),
                flat(&a.domain),
                flat(&a.detail),
                flat(&a.result)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn unpack_auth(s: &str) -> Vec<DmarcAuth> {
    s.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            Some(DmarcAuth {
                method: f.next()?.to_owned(),
                domain: f.next()?.to_owned(),
                detail: f.next()?.to_owned(),
                result: f.next()?.to_owned(),
            })
        })
        .collect()
}

fn info_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<DmarcReportInfo> {
    Ok(DmarcReportInfo {
        id: r.get(0)?,
        domain: r.get(1)?,
        policy_domain: r.get(2)?,
        org_name: r.get(3)?,
        email: r.get(4)?,
        report_id: r.get(5)?,
        date_begin: r.get(6)?,
        date_end: r.get(7)?,
        adkim: r.get(8)?,
        aspf: r.get(9)?,
        p: r.get(10)?,
        sp: r.get(11)?,
        pct: r.get(12)?,
        messages: r.get::<_, i64>(13)?.max(0) as u64,
        failed: r.get::<_, i64>(14)?.max(0) as u64,
        received_at: r.get(15)?,
    })
}

const INFO_COLUMNS: &str = "r.id, r.domain, r.policy_domain, r.org_name, r.email, r.report_id,
    r.date_begin, r.date_end, r.adkim, r.aspf, r.p, r.sp, r.pct, r.messages,
    (SELECT COALESCE(SUM(w.count), 0) FROM dmarc_report_rows w
     WHERE w.report_id = r.id AND w.dkim != 'pass' AND w.spf != 'pass'),
    r.received_at";

impl Store {
    /// The address that collects a domain's DMARC reports, if set.
    pub fn dmarc_report_address(&self, domain: &str) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT report_address FROM dmarc_settings WHERE domain = ?1",
                [domain.to_lowercase()],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Sets or clears the address that collects a domain's reports. It
    /// must be one this server takes mail for.
    pub fn set_dmarc_report_address(&self, domain: &str, address: Option<&str>) -> Result<()> {
        let domain = domain.trim().to_lowercase();
        if !self.is_local_domain(&domain)? {
            return Err(StoreError::NotFound(domain));
        }
        let Some(address) = address.map(str::trim).filter(|a| !a.is_empty()) else {
            self.conn()
                .execute("DELETE FROM dmarc_settings WHERE domain = ?1", [&domain])?;
            return Ok(());
        };
        let address = normalize_address(address)?;
        if self.resolve_recipient(&address)?.is_none() {
            return Err(StoreError::Invalid(format!(
                "{address} doesn't reach a mailbox on this server"
            )));
        }
        self.conn().execute(
            "INSERT INTO dmarc_settings(domain, report_address) VALUES (?1, ?2)
             ON CONFLICT(domain) DO UPDATE SET report_address = excluded.report_address",
            params![domain, address],
        )?;
        Ok(())
    }

    /// The domains whose reports go to `address`.
    pub fn dmarc_domains_for(&self, address: &str) -> Result<Vec<String>> {
        let Ok(address) = normalize_address(address) else {
            return Ok(Vec::new());
        };
        let conn = self.conn();
        let mut st = conn.prepare_cached(
            "SELECT domain FROM dmarc_settings WHERE report_address = ?1 ORDER BY domain",
        )?;
        let rows = st.query_map([address], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Keeps a report under `domain`. Returns `false`, keeping nothing,
    /// for a report already kept (the same reporter and id) or when the
    /// domain had too many today.
    pub fn add_dmarc_report(&self, domain: &str, r: &DmarcReport) -> Result<bool> {
        if r.rows.len() > MAX_DMARC_ROWS {
            return Err(StoreError::Invalid("the report has too many rows".into()));
        }
        let domain = domain.to_lowercase();
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let today: i64 = tx.query_row(
            "SELECT COUNT(*) FROM dmarc_reports WHERE domain = ?1 AND received_at > ?2",
            params![domain, now() - 86_400],
            |r| r.get(0),
        )?;
        if today >= MAX_DMARC_REPORTS_PER_DAY {
            return Ok(false);
        }
        let added = tx.execute(
            "INSERT OR IGNORE INTO dmarc_reports(domain, policy_domain, org_name, email,
                 report_id, date_begin, date_end, adkim, aspf, p, sp, pct, messages, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                domain,
                r.policy_domain.to_lowercase(),
                r.org_name,
                r.email,
                r.report_id,
                r.date_begin,
                r.date_end,
                r.adkim,
                r.aspf,
                r.p,
                r.sp,
                r.pct,
                r.messages().min(i64::MAX as u64) as i64,
                now()
            ],
        )?;
        if added == 0 {
            return Ok(false);
        }
        let id = tx.last_insert_rowid();
        {
            let mut st = tx.prepare(
                "INSERT INTO dmarc_report_rows(report_id, source_ip, count, disposition, dkim,
                     spf, header_from, envelope_from, reasons, auth)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for row in &r.rows {
                st.execute(params![
                    id,
                    row.source_ip,
                    row.count.min(i64::MAX as u64) as i64,
                    row.disposition,
                    row.dkim,
                    row.spf,
                    row.header_from.to_lowercase(),
                    row.envelope_from.to_lowercase(),
                    row.reasons
                        .iter()
                        .map(|r| flat(r))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    pack_auth(&row.auth),
                ])?;
            }
        }
        tx.commit()?;
        Ok(true)
    }

    /// Reports matching the filter, the newest first.
    pub fn dmarc_reports(&self, f: &DmarcFilter, limit: usize) -> Result<Vec<DmarcReportInfo>> {
        let (clause, mut values) = f.clause();
        values.push(SqlValue::Integer(limit as i64));
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {INFO_COLUMNS} FROM dmarc_reports r WHERE {clause}
             ORDER BY r.date_end DESC, r.id DESC LIMIT ?"
        ))?;
        let rows = st.query_map(params_from_iter(values), info_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// One report with its rows.
    pub fn dmarc_report(&self, id: i64) -> Result<Option<(DmarcReportInfo, Vec<DmarcRow>)>> {
        let conn = self.conn();
        let Some(info) = conn
            .query_row(
                &format!("SELECT {INFO_COLUMNS} FROM dmarc_reports r WHERE r.id = ?1"),
                [id],
                info_row,
            )
            .optional()?
        else {
            return Ok(None);
        };
        let mut st = conn.prepare(
            "SELECT source_ip, count, disposition, dkim, spf, header_from, envelope_from,
                    reasons, auth
             FROM dmarc_report_rows WHERE report_id = ?1 ORDER BY count DESC, id",
        )?;
        let rows = st.query_map([id], |r| {
            Ok(DmarcRow {
                source_ip: r.get(0)?,
                count: r.get::<_, i64>(1)?.max(0) as u64,
                disposition: r.get(2)?,
                dkim: r.get(3)?,
                spf: r.get(4)?,
                header_from: r.get(5)?,
                envelope_from: r.get(6)?,
                reasons: r.get::<_, String>(7)?.lines().map(str::to_owned).collect(),
                auth: unpack_auth(&r.get::<_, String>(8)?),
            })
        })?;
        let rows = rows.collect::<std::result::Result<_, _>>()?;
        Ok(Some((info, rows)))
    }

    /// Totals and the busiest sources over the filter's reports.
    pub fn dmarc_summary(&self, f: &DmarcFilter) -> Result<DmarcSummary> {
        let (clause, values) = f.clause();
        let conn = self.conn();
        let reports: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM dmarc_reports r WHERE {clause}"),
            params_from_iter(values.clone()),
            |r| r.get(0),
        )?;
        let n = |v: i64| v.max(0) as u64;
        let mut s = conn.query_row(
            &format!(
                "SELECT COALESCE(SUM(w.count), 0),
                    COALESCE(SUM(CASE WHEN w.dkim = 'pass' THEN w.count END), 0),
                    COALESCE(SUM(CASE WHEN w.spf = 'pass' THEN w.count END), 0),
                    COALESCE(SUM(CASE WHEN w.dkim = 'pass' OR w.spf = 'pass' THEN w.count END), 0),
                    COALESCE(SUM(CASE WHEN w.disposition = 'quarantine' THEN w.count END), 0),
                    COALESCE(SUM(CASE WHEN w.disposition = 'reject' THEN w.count END), 0)
                 FROM dmarc_report_rows w JOIN dmarc_reports r ON r.id = w.report_id
                 WHERE {clause}"
            ),
            params_from_iter(values.clone()),
            |r| {
                Ok(DmarcSummary {
                    reports: n(reports),
                    messages: n(r.get(0)?),
                    dkim_pass: n(r.get(1)?),
                    spf_pass: n(r.get(2)?),
                    dmarc_pass: n(r.get(3)?),
                    quarantined: n(r.get(4)?),
                    rejected: n(r.get(5)?),
                    sources: Vec::new(),
                })
            },
        )?;
        let mut values = values;
        values.push(SqlValue::Integer(MAX_DMARC_SOURCES as i64));
        let mut st = conn.prepare(&format!(
            "SELECT w.source_ip, SUM(w.count),
                COALESCE(SUM(CASE WHEN w.dkim != 'pass' THEN w.count END), 0),
                COALESCE(SUM(CASE WHEN w.spf != 'pass' THEN w.count END), 0),
                COALESCE(SUM(CASE WHEN w.dkim != 'pass' AND w.spf != 'pass' THEN w.count END), 0),
                GROUP_CONCAT(DISTINCT w.header_from),
                GROUP_CONCAT(DISTINCT r.org_name)
             FROM dmarc_report_rows w JOIN dmarc_reports r ON r.id = w.report_id
             WHERE {clause}
             GROUP BY w.source_ip ORDER BY SUM(w.count) DESC, w.source_ip LIMIT ?"
        ))?;
        // A few names are enough to tell a source apart.
        let few = |s: Option<String>| -> Vec<String> {
            s.unwrap_or_default()
                .split(',')
                .filter(|x| !x.is_empty())
                .take(5)
                .map(str::to_owned)
                .collect()
        };
        let rows = st.query_map(params_from_iter(values), |r| {
            Ok(DmarcSource {
                source_ip: r.get(0)?,
                messages: n(r.get(1)?),
                dkim_fail: n(r.get(2)?),
                spf_fail: n(r.get(3)?),
                dmarc_fail: n(r.get(4)?),
                header_from: few(r.get(5)?),
                reporters: few(r.get(6)?),
            })
        })?;
        s.sources = rows.collect::<std::result::Result<_, _>>()?;
        Ok(s)
    }

    /// Removes reports whose time ended more than `days` ago; 0 keeps
    /// them. Returns how many went.
    pub fn expire_dmarc_reports(&self, days: u32) -> Result<usize> {
        if days == 0 {
            return Ok(0);
        }
        Ok(self.conn().execute(
            "DELETE FROM dmarc_reports WHERE date_end < ?1",
            [now() - i64::from(days) * 86_400],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let st = Store::open(d.path()).unwrap();
        st.add_domain("example.com").unwrap();
        st.add_domain("example.net").unwrap();
        st.create_account("postmaster@example.com", "x").unwrap();
        (d, st)
    }

    fn row(ip: &str, count: u64, dkim: &str, spf: &str) -> DmarcRow {
        DmarcRow {
            source_ip: ip.into(),
            count,
            disposition: "none".into(),
            dkim: dkim.into(),
            spf: spf.into(),
            header_from: "Example.com".into(),
            envelope_from: "example.com".into(),
            reasons: vec![],
            auth: vec![
                DmarcAuth {
                    method: "dkim".into(),
                    domain: "example.com".into(),
                    detail: "s1".into(),
                    result: dkim.into(),
                },
                DmarcAuth {
                    method: "spf".into(),
                    domain: "example.com".into(),
                    detail: "mfrom".into(),
                    result: spf.into(),
                },
            ],
        }
    }

    fn report(org: &str, id: &str, end: i64, rows: Vec<DmarcRow>) -> DmarcReport {
        DmarcReport {
            org_name: org.into(),
            email: format!("noreply@{org}"),
            report_id: id.into(),
            date_begin: end - 86_400,
            date_end: end,
            policy_domain: "example.com".into(),
            adkim: "r".into(),
            aspf: "r".into(),
            p: "quarantine".into(),
            sp: "quarantine".into(),
            pct: Some(100),
            rows,
        }
    }

    #[test]
    fn report_addresses() {
        let (_d, st) = store();
        assert_eq!(st.dmarc_report_address("example.com").unwrap(), None);
        // It has to reach a mailbox here.
        assert!(
            st.set_dmarc_report_address("example.com", Some("nobody@example.com"))
                .is_err()
        );
        assert!(
            st.set_dmarc_report_address("example.com", Some("x@elsewhere.org"))
                .is_err()
        );
        assert!(
            st.set_dmarc_report_address("other.org", Some("postmaster@example.com"))
                .is_err()
        );
        st.set_dmarc_report_address("example.com", Some(" Postmaster@Example.com "))
            .unwrap();
        st.set_dmarc_report_address("example.net", Some("postmaster@example.com"))
            .unwrap();
        assert_eq!(
            st.dmarc_report_address("example.com").unwrap().as_deref(),
            Some("postmaster@example.com")
        );
        assert_eq!(
            st.dmarc_domains_for("POSTMASTER@example.com").unwrap(),
            vec!["example.com", "example.net"]
        );
        assert!(st.dmarc_domains_for("ana@example.com").unwrap().is_empty());
        st.set_dmarc_report_address("example.net", None).unwrap();
        assert_eq!(
            st.dmarc_domains_for("postmaster@example.com").unwrap(),
            vec!["example.com"]
        );
    }

    #[test]
    fn reports_are_kept_once_and_summed() {
        let (_d, st) = store();
        let t = now();
        let google = report(
            "google.com",
            "g1",
            t - 3600,
            vec![
                row("192.0.2.1", 10, "pass", "pass"),
                row("198.51.100.7", 3, "fail", "fail"),
            ],
        );
        assert!(st.add_dmarc_report("example.com", &google).unwrap());
        // The same report again is ignored.
        assert!(!st.add_dmarc_report("example.com", &google).unwrap());
        let mut outlook = report(
            "Outlook.com",
            "o1",
            t - 7200,
            vec![row("192.0.2.1", 5, "pass", "fail")],
        );
        outlook.rows[0].disposition = "quarantine".into();
        outlook.rows[0].reasons = vec!["forwarded: a list".into()];
        assert!(st.add_dmarc_report("example.com", &outlook).unwrap());
        // Another domain's report.
        let mut net = report(
            "google.com",
            "g1",
            t,
            vec![row("203.0.113.9", 7, "fail", "pass")],
        );
        net.policy_domain = "example.net".into();
        assert!(st.add_dmarc_report("example.net", &net).unwrap());

        let only_com = DmarcFilter {
            domains: Some(vec!["example.com".into()]),
            ..Default::default()
        };
        let list = st.dmarc_reports(&only_com, 50).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].org_name, "google.com");
        assert_eq!((list[0].messages, list[0].failed), (13, 3));
        assert_eq!(list[0].pct, Some(100));

        let s = st.dmarc_summary(&only_com).unwrap();
        assert_eq!((s.reports, s.messages), (2, 18));
        assert_eq!((s.dkim_pass, s.spf_pass, s.dmarc_pass), (15, 10, 15));
        assert_eq!((s.quarantined, s.rejected), (5, 0));
        assert_eq!(s.sources.len(), 2);
        let top = &s.sources[0];
        assert_eq!((top.source_ip.as_str(), top.messages), ("192.0.2.1", 15));
        assert_eq!((top.dkim_fail, top.spf_fail, top.dmarc_fail), (0, 5, 0));
        assert_eq!(top.header_from, vec!["example.com"]);
        assert_eq!(top.reporters.len(), 2);
        assert_eq!(s.sources[1].dmarc_fail, 3);

        // All domains, and none.
        let all = st.dmarc_summary(&DmarcFilter::default()).unwrap();
        assert_eq!((all.reports, all.messages), (3, 25));
        let none = DmarcFilter {
            domains: Some(vec![]),
            ..Default::default()
        };
        assert_eq!(st.dmarc_summary(&none).unwrap(), DmarcSummary::default());
        assert!(st.dmarc_reports(&none, 50).unwrap().is_empty());

        // A time that only the newer report reaches into.
        let recent = DmarcFilter {
            since: Some(t - 5000),
            ..only_com.clone()
        };
        assert_eq!(st.dmarc_summary(&recent).unwrap().messages, 13);

        let (info, rows) = st.dmarc_report(list[1].id).unwrap().unwrap();
        assert_eq!(info.org_name, "Outlook.com");
        assert_eq!(rows[0].reasons, vec!["forwarded: a list"]);
        assert_eq!(rows[0].auth, outlook.rows[0].auth);
        assert_eq!(rows[0].header_from, "example.com");
        assert!(st.dmarc_report(9999).unwrap().is_none());
    }

    #[test]
    fn floods_and_old_reports_go() {
        let (_d, st) = store();
        let t = now();
        for i in 0..MAX_DMARC_REPORTS_PER_DAY {
            assert!(
                st.add_dmarc_report("example.com", &report("x.org", &i.to_string(), t, vec![]))
                    .unwrap()
            );
        }
        assert!(
            !st.add_dmarc_report("example.com", &report("x.org", "more", t, vec![]))
                .unwrap()
        );
        let too_many = report(
            "x.org",
            "big",
            t,
            vec![row("192.0.2.1", 1, "pass", "pass"); MAX_DMARC_ROWS + 1],
        );
        assert!(st.add_dmarc_report("example.net", &too_many).is_err());

        st.add_dmarc_report(
            "example.net",
            &report(
                "x.org",
                "old",
                t - 40 * 86_400,
                vec![row("192.0.2.1", 1, "pass", "pass")],
            ),
        )
        .unwrap();
        assert_eq!(st.expire_dmarc_reports(0).unwrap(), 0);
        assert_eq!(st.expire_dmarc_reports(30).unwrap(), 1);
        let net = DmarcFilter {
            domains: Some(vec!["example.net".into()]),
            ..Default::default()
        };
        assert!(st.dmarc_reports(&net, 10).unwrap().is_empty());
        let rows: i64 = st
            .conn()
            .query_row("SELECT COUNT(*) FROM dmarc_report_rows", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0, "rows go with their report");
    }

    #[test]
    fn removing_a_domain_removes_its_reports() {
        let (_d, st) = store();
        st.set_dmarc_report_address("example.net", Some("postmaster@example.com"))
            .unwrap();
        st.add_dmarc_report("example.net", &report("x.org", "1", now(), vec![]))
            .unwrap();
        st.delete_domain("example.net").unwrap();
        assert!(
            st.dmarc_reports(&DmarcFilter::default(), 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            st.dmarc_domains_for("postmaster@example.com")
                .unwrap()
                .is_empty()
        );
    }
}

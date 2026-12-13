//! Counts for TLS reports (RFC 8460): how TLS went with other domains'
//! mail servers, per day, until the day's reports are sent.

use crate::{Result, Store};
use rusqlite::params;

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE tlsrpt_counts (
        day INTEGER NOT NULL,
        domain TEXT NOT NULL,
        policy TEXT NOT NULL,
        detail TEXT NOT NULL,
        mx TEXT NOT NULL,
        result TEXT NOT NULL,
        count INTEGER NOT NULL,
        PRIMARY KEY (day, domain, policy, detail, mx, result)
    );
"#;

/// One counted kind of session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsRptCount {
    pub day: i64,
    /// The recipient domain, whose policy applied.
    pub domain: String,
    /// `sts`, `tlsa` or `no-policy-found`.
    pub policy: String,
    /// The policy itself, as a JSON array of strings.
    pub detail: String,
    /// The receiving server's name.
    pub mx: String,
    /// Empty for a session that went well, else the RFC 8460 result type.
    pub result: String,
    pub count: u64,
}

/// Distinct domains counted in one day, so one busy day can't grow
/// without end.
const MAX_ROWS_PER_DAY: i64 = 200_000;

impl Store {
    /// Counts one session.
    pub fn tlsrpt_count(
        &self,
        day: i64,
        domain: &str,
        policy: &str,
        detail: &str,
        mx: &str,
        result: &str,
    ) -> Result<()> {
        let conn = self.conn();
        let updated = conn.execute(
            "UPDATE tlsrpt_counts SET count = count + 1
             WHERE day = ?1 AND domain = ?2 AND policy = ?3 AND detail = ?4 AND mx = ?5
               AND result = ?6",
            params![day, domain, policy, detail, mx, result],
        )?;
        if updated == 0 {
            let rows: i64 = conn.query_row(
                "SELECT COUNT(*) FROM tlsrpt_counts WHERE day = ?1",
                [day],
                |r| r.get(0),
            )?;
            if rows < MAX_ROWS_PER_DAY {
                conn.execute(
                    "INSERT INTO tlsrpt_counts(day, domain, policy, detail, mx, result, count)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
                    params![day, domain, policy, detail, mx, result],
                )?;
            }
        }
        Ok(())
    }

    /// Days before `day` that still have counts, oldest first.
    pub fn tlsrpt_days_before(&self, day: i64) -> Result<Vec<i64>> {
        let conn = self.conn();
        let mut st =
            conn.prepare("SELECT DISTINCT day FROM tlsrpt_counts WHERE day < ?1 ORDER BY day")?;
        let rows = st.query_map([day], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Everything counted on `day`, grouped by domain.
    pub fn tlsrpt_counts(&self, day: i64) -> Result<Vec<TlsRptCount>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT day, domain, policy, detail, mx, result, count FROM tlsrpt_counts
             WHERE day = ?1 ORDER BY domain, policy, detail, result, mx",
        )?;
        let rows = st.query_map([day], |r| {
            Ok(TlsRptCount {
                day: r.get(0)?,
                domain: r.get(1)?,
                policy: r.get(2)?,
                detail: r.get(3)?,
                mx: r.get(4)?,
                result: r.get(5)?,
                count: r.get::<_, i64>(6)?.max(0) as u64,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Drops a day's counts once its reports went out.
    pub fn tlsrpt_forget(&self, day: i64) -> Result<usize> {
        Ok(self
            .conn()
            .execute("DELETE FROM tlsrpt_counts WHERE day = ?1", [day])?)
    }
}

#[cfg(test)]
mod tests {
    use crate::Store;

    #[test]
    fn sessions_add_up_per_day() {
        let d = tempfile::tempdir().unwrap();
        let st = Store::open(d.path()).unwrap();
        for _ in 0..3 {
            st.tlsrpt_count(10, "example.net", "sts", "[]", "mx.example.net", "")
                .unwrap();
        }
        st.tlsrpt_count(
            10,
            "example.net",
            "sts",
            "[]",
            "mx.example.net",
            "certificate-expired",
        )
        .unwrap();
        st.tlsrpt_count(11, "example.org", "no-policy-found", "[]", "mx", "")
            .unwrap();
        assert_eq!(st.tlsrpt_days_before(11).unwrap(), vec![10]);
        assert_eq!(st.tlsrpt_days_before(12).unwrap(), vec![10, 11]);
        let c = st.tlsrpt_counts(10).unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!((c[0].result.as_str(), c[0].count), ("", 3));
        assert_eq!(c[1].result, "certificate-expired");
        assert_eq!(st.tlsrpt_forget(10).unwrap(), 2);
        assert_eq!(st.tlsrpt_days_before(12).unwrap(), vec![11]);
    }
}

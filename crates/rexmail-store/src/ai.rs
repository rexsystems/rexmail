//! Help from Claude in the webmail: who turned it on for themselves, and
//! how many requests each person made today, for the daily limit. The
//! calls to Anthropic's API live in rexmail-web.

use crate::{Result, Store, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE ai_prefs (
        account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        enabled INTEGER NOT NULL DEFAULT 0,
        changed_at INTEGER NOT NULL
    );
    -- day: days since the Unix epoch, in UTC.
    CREATE TABLE ai_usage (
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        day INTEGER NOT NULL,
        requests INTEGER NOT NULL,
        PRIMARY KEY (account_id, day)
    );
"#;

/// Today, as days since the Unix epoch in UTC.
pub fn ai_day(t: i64) -> i64 {
    t.div_euclid(86_400)
}

impl Store {
    /// Whether the person turned AI help on for themselves.
    pub fn ai_enabled(&self, account_id: i64) -> Result<bool> {
        Ok(self
            .conn()
            .query_row(
                "SELECT enabled FROM ai_prefs WHERE account_id = ?1",
                [account_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    pub fn set_ai_enabled(&self, account_id: i64, on: bool) -> Result<()> {
        self.conn().execute(
            "INSERT INTO ai_prefs(account_id, enabled, changed_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(account_id) DO UPDATE SET enabled = excluded.enabled,
                changed_at = excluded.changed_at",
            params![account_id, on, now()],
        )?;
        Ok(())
    }

    /// How many people turned AI help on.
    pub fn ai_people(&self) -> Result<u64> {
        Ok(self
            .conn()
            .query_row("SELECT COUNT(*) FROM ai_prefs WHERE enabled = 1", [], |r| {
                r.get::<_, i64>(0)
            })? as u64)
    }

    /// Requests the person made on `day`.
    pub fn ai_requests(&self, account_id: i64, day: i64) -> Result<u32> {
        Ok(self
            .conn()
            .query_row(
                "SELECT requests FROM ai_usage WHERE account_id = ?1 AND day = ?2",
                params![account_id, day],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    /// Counts one request on `day` if the person has fewer than `limit`
    /// then, and returns the new count; `None` when the limit is reached.
    /// Older days are dropped on the way.
    pub fn take_ai_request(&self, account_id: i64, day: i64, limit: u32) -> Result<Option<u32>> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM ai_usage WHERE account_id = ?1 AND day < ?2",
            params![account_id, day - 1],
        )?;
        let n: Option<u32> = tx
            .query_row(
                "INSERT INTO ai_usage(account_id, day, requests) VALUES (?1, ?2, 1)
                 ON CONFLICT(account_id, day) DO UPDATE SET requests = requests + 1
                 WHERE requests < ?3
                 RETURNING requests",
                params![account_id, day, limit],
                |r| r.get(0),
            )
            .optional()?;
        tx.commit()?;
        Ok(n.filter(|n| *n <= limit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn people_opt_in_and_are_counted_per_day() {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("ana@example.com", "x").unwrap().id;
        let b = st.create_account("bob@example.com", "x").unwrap().id;
        assert!(!st.ai_enabled(a).unwrap());
        st.set_ai_enabled(a, true).unwrap();
        assert!(st.ai_enabled(a).unwrap());
        assert!(!st.ai_enabled(b).unwrap());
        assert_eq!(st.ai_people().unwrap(), 1);
        st.set_ai_enabled(a, false).unwrap();
        assert!(!st.ai_enabled(a).unwrap());

        let day = ai_day(now());
        assert_eq!(st.take_ai_request(a, day, 2).unwrap(), Some(1));
        assert_eq!(st.take_ai_request(a, day, 2).unwrap(), Some(2));
        assert_eq!(st.take_ai_request(a, day, 2).unwrap(), None);
        assert_eq!(st.ai_requests(a, day).unwrap(), 2);
        // Others and other days count apart.
        assert_eq!(st.take_ai_request(b, day, 2).unwrap(), Some(1));
        assert_eq!(st.take_ai_request(a, day + 1, 2).unwrap(), Some(1));
        // A lower limit than what was used still says no.
        assert_eq!(st.take_ai_request(a, day + 1, 1).unwrap(), None);
        assert_eq!(st.ai_requests(a, day - 5).unwrap(), 0);
        assert_eq!(ai_day(86_399), 0);
        assert_eq!(ai_day(86_400), 1);
    }
}

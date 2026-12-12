//! Storage quotas and sending limits: how much mail an account and a
//! whole domain may keep, how many accounts a domain may have, and how
//! many messages an account and a domain may send to other servers in an
//! hour and a day. SMTP, IMAP, the webmail and JMAP ask here before they
//! store or send; this keeps the numbers and the counts.

use crate::{Result, Store, StoreError, domain_of, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE domain_limits (
        domain TEXT PRIMARY KEY REFERENCES domains(name) ON DELETE CASCADE,
        quota_bytes INTEGER NOT NULL DEFAULT 0,
        default_quota_bytes INTEGER NOT NULL DEFAULT 0,
        max_accounts INTEGER NOT NULL DEFAULT 0,
        send_per_hour INTEGER NOT NULL DEFAULT 0,
        send_per_day INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE account_limits (
        account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        send_per_hour INTEGER,
        send_per_day INTEGER
    );
    CREATE TABLE send_events (
        account_id INTEGER NOT NULL,
        domain TEXT NOT NULL,
        at INTEGER NOT NULL,
        recipients INTEGER NOT NULL
    );
    CREATE INDEX send_events_account ON send_events(account_id, at);
    CREATE INDEX send_events_domain ON send_events(domain, at);
    CREATE TABLE quota_notices (
        account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        level INTEGER NOT NULL,
        at INTEGER NOT NULL
    );
"#;

/// Settings keys for the limits every account gets unless it has its own.
pub const SETTING_SEND_PER_HOUR: &str = "send_per_hour";
pub const SETTING_SEND_PER_DAY: &str = "send_per_day";

const HOUR: i64 = 3600;
const DAY: i64 = 86_400;

/// Limits for one domain. Zero means no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DomainLimits {
    /// All the mail every account of the domain keeps, together.
    pub quota_bytes: u64,
    /// The quota new accounts of the domain get.
    pub default_quota_bytes: u64,
    pub max_accounts: u64,
    /// Recipients on other servers per hour, for the whole domain.
    pub send_per_hour: u64,
    pub send_per_day: u64,
}

/// An account's own sending limits. `None` takes the server's default;
/// `Some(0)` means no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccountLimits {
    pub send_per_hour: Option<u64>,
    pub send_per_day: Option<u64>,
}

/// Whose quota a message would break.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaFull {
    /// The account's own quota.
    Account,
    /// The domain's shared quota.
    Domain(String),
}

/// Which sending limit was reached and when sending works again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendLimitHit {
    /// "account" or "domain".
    pub scope: &'static str,
    /// "hour" or "day".
    pub window: &'static str,
    pub limit: u64,
    /// Seconds until enough of the window has passed.
    pub retry_after: i64,
}

impl std::fmt::Display for SendLimitHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let who = if self.scope == "domain" {
            "your domain's"
        } else {
            "your"
        };
        write!(
            f,
            "you reached {who} limit of {} recipients on other servers per {}; try again in {} minutes",
            self.limit,
            self.window,
            (self.retry_after + 59) / 60
        )
    }
}

/// An account's storage and sending, as the panel shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    pub used_bytes: u64,
    /// The account's quota; 0 means none.
    pub quota_bytes: u64,
    pub domain_used_bytes: u64,
    pub domain_quota_bytes: u64,
    pub sent_hour: u64,
    pub sent_day: u64,
    /// The sending limits that apply, after defaults; 0 means none.
    pub send_per_hour: u64,
    pub send_per_day: u64,
}

fn to_i64(v: u64, what: &str) -> Result<i64> {
    i64::try_from(v).map_err(|_| StoreError::Invalid(format!("{what} is too big")))
}

fn opt_u64(v: Option<i64>) -> Option<u64> {
    v.map(|v| v.max(0) as u64)
}

impl Store {
    pub fn domain_limits(&self, domain: &str) -> Result<DomainLimits> {
        Ok(self
            .conn()
            .query_row(
                "SELECT quota_bytes, default_quota_bytes, max_accounts, send_per_hour, send_per_day
                 FROM domain_limits WHERE domain = ?1",
                [domain],
                |r| {
                    Ok(DomainLimits {
                        quota_bytes: r.get::<_, i64>(0)?.max(0) as u64,
                        default_quota_bytes: r.get::<_, i64>(1)?.max(0) as u64,
                        max_accounts: r.get::<_, i64>(2)?.max(0) as u64,
                        send_per_hour: r.get::<_, i64>(3)?.max(0) as u64,
                        send_per_day: r.get::<_, i64>(4)?.max(0) as u64,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    pub fn set_domain_limits(&self, domain: &str, l: &DomainLimits) -> Result<()> {
        if !self.is_local_domain(domain)? {
            return Err(StoreError::NotFound(domain.to_owned()));
        }
        self.conn().execute(
            "INSERT INTO domain_limits(domain, quota_bytes, default_quota_bytes, max_accounts,
                                       send_per_hour, send_per_day)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(domain) DO UPDATE SET
                quota_bytes = excluded.quota_bytes,
                default_quota_bytes = excluded.default_quota_bytes,
                max_accounts = excluded.max_accounts,
                send_per_hour = excluded.send_per_hour,
                send_per_day = excluded.send_per_day",
            params![
                domain,
                to_i64(l.quota_bytes, "the quota")?,
                to_i64(l.default_quota_bytes, "the default quota")?,
                to_i64(l.max_accounts, "the account limit")?,
                to_i64(l.send_per_hour, "the hourly limit")?,
                to_i64(l.send_per_day, "the daily limit")?,
            ],
        )?;
        Ok(())
    }

    /// How many accounts a domain has.
    pub fn domain_account_count(&self, domain: &str) -> Result<u64> {
        let n: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM accounts WHERE substr(address, instr(address, '@') + 1) = ?1",
            [domain],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }

    /// Whether the domain may get one more account.
    pub fn domain_has_room_for_account(&self, domain: &str) -> Result<bool> {
        let l = self.domain_limits(domain)?;
        Ok(l.max_accounts == 0 || self.domain_account_count(domain)? < l.max_accounts)
    }

    pub fn account_limits(&self, account_id: i64) -> Result<AccountLimits> {
        Ok(self
            .conn()
            .query_row(
                "SELECT send_per_hour, send_per_day FROM account_limits WHERE account_id = ?1",
                [account_id],
                |r| {
                    Ok(AccountLimits {
                        send_per_hour: opt_u64(r.get(0)?),
                        send_per_day: opt_u64(r.get(1)?),
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    pub fn set_account_limits(&self, account_id: i64, l: &AccountLimits) -> Result<()> {
        let hour = l
            .send_per_hour
            .map(|v| to_i64(v, "the hourly limit"))
            .transpose()?;
        let day = l
            .send_per_day
            .map(|v| to_i64(v, "the daily limit"))
            .transpose()?;
        let conn = self.conn();
        if hour.is_none() && day.is_none() {
            conn.execute(
                "DELETE FROM account_limits WHERE account_id = ?1",
                [account_id],
            )?;
        } else {
            conn.execute(
                "INSERT INTO account_limits(account_id, send_per_hour, send_per_day)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(account_id) DO UPDATE SET
                    send_per_hour = excluded.send_per_hour,
                    send_per_day = excluded.send_per_day",
                params![account_id, hour, day],
            )?;
        }
        Ok(())
    }

    /// The server's default sending limits per account (0 means none).
    pub fn default_send_limits(&self) -> Result<(u64, u64)> {
        let read =
            |k| -> Result<u64> { Ok(self.setting(k)?.and_then(|v| v.parse().ok()).unwrap_or(0)) };
        Ok((read(SETTING_SEND_PER_HOUR)?, read(SETTING_SEND_PER_DAY)?))
    }

    pub fn set_default_send_limits(&self, per_hour: u64, per_day: u64) -> Result<()> {
        let put = |k, v: u64| self.set_setting(k, (v > 0).then(|| v.to_string()).as_deref());
        put(SETTING_SEND_PER_HOUR, per_hour)?;
        put(SETTING_SEND_PER_DAY, per_day)
    }

    pub fn account_address(&self, account_id: i64) -> Result<String> {
        self.conn()
            .query_row(
                "SELECT address FROM accounts WHERE id = ?1",
                [account_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("account {account_id}")))
    }

    fn account_used(&self, account_id: i64) -> Result<(u64, u64)> {
        let (quota, used): (i64, i64) = self.conn().query_row(
            "SELECT a.quota_bytes,
                    COALESCE((SELECT SUM(m.size) FROM messages m
                              JOIN mailboxes b ON b.id = m.mailbox_id
                              WHERE b.account_id = a.id), 0)
             FROM accounts a WHERE a.id = ?1",
            [account_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((used.max(0) as u64, quota.max(0) as u64))
    }

    /// All the mail the accounts of a domain keep, together.
    pub fn domain_used(&self, domain: &str) -> Result<u64> {
        let used: i64 = self.conn().query_row(
            "SELECT COALESCE(SUM(m.size), 0) FROM messages m
             JOIN mailboxes b ON b.id = m.mailbox_id
             JOIN accounts a ON a.id = b.account_id
             WHERE substr(a.address, instr(a.address, '@') + 1) = ?1",
            [domain],
            |r| r.get(0),
        )?;
        Ok(used.max(0) as u64)
    }

    /// Whether `extra` more bytes fit in the account's quota and its
    /// domain's. With `extra` 0 this says whether the account is already
    /// full.
    pub fn quota_check(&self, account_id: i64, extra: u64) -> Result<Option<QuotaFull>> {
        let (used, quota) = self.account_used(account_id)?;
        let full = |used: u64, quota: u64| {
            quota > 0 && (used.saturating_add(extra) > quota || (extra == 0 && used >= quota))
        };
        if full(used, quota) {
            return Ok(Some(QuotaFull::Account));
        }
        let domain = domain_of(&self.account_address(account_id)?).to_owned();
        let dq = self.domain_limits(&domain)?.quota_bytes;
        if dq > 0 && full(self.domain_used(&domain)?, dq) {
            return Ok(Some(QuotaFull::Domain(domain)));
        }
        Ok(None)
    }

    /// The account's storage and sending as the panel shows them.
    pub fn usage(&self, account_id: i64) -> Result<Usage> {
        let (used, quota) = self.account_used(account_id)?;
        let domain = domain_of(&self.account_address(account_id)?).to_owned();
        let dl = self.domain_limits(&domain)?;
        let (hour, day) = self.send_limits_for(account_id)?;
        let t = now();
        Ok(Usage {
            used_bytes: used,
            quota_bytes: quota,
            domain_used_bytes: self.domain_used(&domain)?,
            domain_quota_bytes: dl.quota_bytes,
            sent_hour: self.sent_by_account(account_id, t - HOUR)?,
            sent_day: self.sent_by_account(account_id, t - DAY)?,
            send_per_hour: hour,
            send_per_day: day,
        })
    }

    /// The sending limits that apply to an account, after defaults.
    pub fn send_limits_for(&self, account_id: i64) -> Result<(u64, u64)> {
        let own = self.account_limits(account_id)?;
        let (dh, dd) = self.default_send_limits()?;
        Ok((
            own.send_per_hour.unwrap_or(dh),
            own.send_per_day.unwrap_or(dd),
        ))
    }

    fn sent_by_account(&self, account_id: i64, since: i64) -> Result<u64> {
        let n: i64 = self.conn().query_row(
            "SELECT COALESCE(SUM(recipients), 0) FROM send_events
             WHERE account_id = ?1 AND at > ?2",
            params![account_id, since],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }

    fn sent_by_domain(&self, domain: &str, since: i64) -> Result<u64> {
        let n: i64 = self.conn().query_row(
            "SELECT COALESCE(SUM(recipients), 0) FROM send_events
             WHERE domain = ?1 AND at > ?2",
            params![domain, since],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }

    /// When enough old sends drop out of the window for `need` more.
    fn retry_after(
        &self,
        column: &str,
        key: &dyn rusqlite::ToSql,
        window: i64,
        limit: u64,
        need: u64,
    ) -> Result<i64> {
        let t = now();
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT at, recipients FROM send_events WHERE {column} = ?1 AND at > ?2 ORDER BY at"
        ))?;
        let rows: Vec<(i64, i64)> = st
            .query_map(params![key, t - window], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        let mut total: u64 = rows.iter().map(|r| r.1.max(0) as u64).sum();
        for (at, n) in rows {
            if total + need <= limit {
                break;
            }
            total = total.saturating_sub(n.max(0) as u64);
            if total + need <= limit {
                return Ok((at + window - t).max(1));
            }
        }
        Ok(window)
    }

    /// Whether the account may send to `recipients` more addresses on
    /// other servers without passing its own or its domain's limits.
    pub fn send_limit_check(
        &self,
        account_id: i64,
        recipients: u64,
    ) -> Result<Option<SendLimitHit>> {
        if recipients == 0 {
            return Ok(None);
        }
        let t = now();
        let (hour, day) = self.send_limits_for(account_id)?;
        let domain = domain_of(&self.account_address(account_id)?).to_owned();
        let dl = self.domain_limits(&domain)?;
        let checks: [(&'static str, &'static str, i64, u64); 4] = [
            ("account", "hour", HOUR, hour),
            ("account", "day", DAY, day),
            ("domain", "hour", HOUR, dl.send_per_hour),
            ("domain", "day", DAY, dl.send_per_day),
        ];
        for (scope, window, secs, limit) in checks {
            if limit == 0 {
                continue;
            }
            let sent = if scope == "account" {
                self.sent_by_account(account_id, t - secs)?
            } else {
                self.sent_by_domain(&domain, t - secs)?
            };
            if sent.saturating_add(recipients) > limit {
                let retry_after = if recipients > limit {
                    secs
                } else if scope == "account" {
                    self.retry_after("account_id", &account_id, secs, limit, recipients)?
                } else {
                    self.retry_after("domain", &domain, secs, limit, recipients)?
                };
                return Ok(Some(SendLimitHit {
                    scope,
                    window,
                    limit,
                    retry_after,
                }));
            }
        }
        Ok(None)
    }

    /// Counts a message sent to `recipients` addresses on other servers.
    pub fn record_send(&self, account_id: i64, recipients: u64) -> Result<()> {
        if recipients == 0 {
            return Ok(());
        }
        let domain = domain_of(&self.account_address(account_id)?).to_owned();
        self.conn().execute(
            "INSERT INTO send_events(account_id, domain, at, recipients) VALUES (?1, ?2, ?3, ?4)",
            params![account_id, domain, now(), to_i64(recipients, "recipients")?],
        )?;
        Ok(())
    }

    /// Forgets sends older than a day; maintenance calls this.
    pub fn send_events_expire(&self) -> Result<usize> {
        Ok(self
            .conn()
            .execute("DELETE FROM send_events WHERE at <= ?1", [now() - DAY])?)
    }

    /// The highest quota warning level (in percent) the account was told
    /// about, if it was told within a day.
    pub fn quota_notice(&self, account_id: i64) -> Result<Option<(u8, i64)>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT level, at FROM quota_notices WHERE account_id = ?1",
                [account_id],
                |r| Ok((r.get::<_, i64>(0)?.clamp(0, 255) as u8, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn set_quota_notice(&self, account_id: i64, level: u8) -> Result<()> {
        self.conn().execute(
            "INSERT INTO quota_notices(account_id, level, at) VALUES (?1, ?2, ?3)
             ON CONFLICT(account_id) DO UPDATE SET level = excluded.level, at = excluded.at",
            params![account_id, level, now()],
        )?;
        Ok(())
    }

    /// The warning level (90 or 100) an account's usage has reached and
    /// not yet been told about, if any. Levels reset once usage drops
    /// below 90%, and a level is told again after a week.
    pub fn quota_warning_due(&self, account_id: i64) -> Result<Option<u8>> {
        let (used, quota) = self.account_used(account_id)?;
        if quota == 0 {
            return Ok(None);
        }
        let pct = used.saturating_mul(100) / quota;
        let level = match pct {
            100.. => 100,
            90.. => 90,
            _ => {
                self.conn().execute(
                    "DELETE FROM quota_notices WHERE account_id = ?1",
                    [account_id],
                )?;
                return Ok(None);
            }
        };
        match self.quota_notice(account_id)? {
            Some((told, at)) if told >= level && now() - at < 7 * DAY => Ok(None),
            _ => Ok(Some(level)),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::*;

    fn store() -> (tempfile::TempDir, Store, i64, i64) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let a = st.create_account("alice@example.com", "x").unwrap().id;
        let b = st.create_account("bob@example.com", "x").unwrap().id;
        (dir, st, a, b)
    }

    #[test]
    fn quotas_for_accounts_and_domains() {
        let (_d, st, a, b) = store();
        let inbox = st.mailbox(a, "INBOX").unwrap().unwrap();
        let blob = st.put_blob(b"0123456789").unwrap();
        st.append(inbox.id, &blob, 600, 0, &[]).unwrap();
        assert_eq!(st.quota_check(a, 10_000).unwrap(), None);
        st.set_quota(a, 1000).unwrap();
        assert_eq!(st.quota_check(a, 300).unwrap(), None);
        assert_eq!(st.quota_check(a, 500).unwrap(), Some(QuotaFull::Account));
        assert_eq!(st.quota_warning_due(a).unwrap(), None);
        st.append(inbox.id, &blob, 350, 0, &[]).unwrap();
        assert_eq!(st.quota_warning_due(a).unwrap(), Some(90));
        st.set_quota_notice(a, 90).unwrap();
        assert_eq!(st.quota_warning_due(a).unwrap(), None);
        st.append(inbox.id, &blob, 100, 0, &[]).unwrap();
        assert_eq!(st.quota_check(a, 0).unwrap(), Some(QuotaFull::Account));
        assert_eq!(st.quota_warning_due(a).unwrap(), Some(100));

        // The domain's shared quota covers bob, who has none of his own.
        st.set_domain_limits(
            "example.com",
            &DomainLimits {
                quota_bytes: 1100,
                max_accounts: 2,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            st.quota_check(b, 100).unwrap(),
            Some(QuotaFull::Domain("example.com".into()))
        );
        assert!(!st.domain_has_room_for_account("example.com").unwrap());
        assert!(
            st.set_domain_limits("nope.example", &DomainLimits::default())
                .is_err()
        );
        let u = st.usage(a).unwrap();
        assert_eq!(
            (u.used_bytes, u.quota_bytes, u.domain_used_bytes),
            (1050, 1000, 1050)
        );
    }

    #[test]
    fn sending_limits() {
        let (_d, st, a, b) = store();
        assert_eq!(st.send_limit_check(a, 1000).unwrap(), None);
        st.set_default_send_limits(10, 0).unwrap();
        st.record_send(a, 8).unwrap();
        assert_eq!(st.send_limit_check(a, 2).unwrap(), None);
        let hit = st.send_limit_check(a, 3).unwrap().unwrap();
        assert_eq!((hit.scope, hit.window, hit.limit), ("account", "hour", 10));
        assert!(hit.retry_after > 3000 && hit.retry_after <= 3600);
        assert!(hit.to_string().contains("per hour"));

        // An account's own limit wins over the default; 0 means none.
        st.set_account_limits(
            a,
            &AccountLimits {
                send_per_hour: Some(0),
                send_per_day: None,
            },
        )
        .unwrap();
        assert_eq!(st.send_limit_check(a, 50).unwrap(), None);

        // The domain's limit counts everyone in it.
        st.set_domain_limits(
            "example.com",
            &DomainLimits {
                send_per_day: 12,
                ..Default::default()
            },
        )
        .unwrap();
        st.record_send(b, 3).unwrap();
        let hit = st.send_limit_check(b, 2).unwrap().unwrap();
        assert_eq!((hit.scope, hit.window), ("domain", "day"));
        assert_eq!(st.usage(a).unwrap().sent_day, 8);
        st.set_account_limits(a, &AccountLimits::default()).unwrap();
        assert_eq!(st.account_limits(a).unwrap(), AccountLimits::default());
    }
}

//! Who else looks after part of the server: domain admins, who manage
//! the accounts and aliases of the domains they're given and nothing
//! else, and resource accounts (rooms, equipment) that answer meeting
//! invitations by themselves and keep the list of what they're booked
//! for.

use crate::{Result, Store, StoreError, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE domain_admins (
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        domain TEXT NOT NULL REFERENCES domains(name) ON DELETE CASCADE,
        PRIMARY KEY (account_id, domain)
    );
    CREATE INDEX domain_admins_domain ON domain_admins(domain);
    CREATE TABLE resources (
        account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        booking TEXT NOT NULL,
        capacity INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE resource_bookings (
        account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        uid TEXT NOT NULL,
        starts INTEGER NOT NULL,
        ends INTEGER NOT NULL,
        organizer TEXT NOT NULL,
        summary TEXT NOT NULL,
        sequence INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (account_id, uid)
    );
    CREATE INDEX resource_bookings_time ON resource_bookings(account_id, starts);
"#;

/// What a resource account stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    Room,
    Equipment,
    Other,
}

impl ResourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ResourceKind::Room => "room",
            ResourceKind::Equipment => "equipment",
            ResourceKind::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "room" => Some(ResourceKind::Room),
            "equipment" => Some(ResourceKind::Equipment),
            "other" => Some(ResourceKind::Other),
            _ => None,
        }
    }
}

/// How a resource answers an invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Booking {
    /// Says yes to every invitation, even one that overlaps.
    AcceptAll,
    /// Says yes when it's free then and no when it's taken.
    AcceptIfFree,
    /// Doesn't answer; the invitation waits in its inbox for whoever
    /// looks after it.
    Manual,
}

impl Booking {
    pub fn as_str(self) -> &'static str {
        match self {
            Booking::AcceptAll => "accept",
            Booking::AcceptIfFree => "accept_if_free",
            Booking::Manual => "manual",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "accept" => Some(Booking::AcceptAll),
            "accept_if_free" => Some(Booking::AcceptIfFree),
            "manual" => Some(Booking::Manual),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resource {
    pub kind: ResourceKind,
    pub booking: Booking,
    /// People a room seats; 0 when it doesn't apply.
    pub capacity: u32,
}

/// One meeting a resource said yes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceBooking {
    pub uid: String,
    pub starts: i64,
    pub ends: i64,
    pub organizer: String,
    pub summary: String,
    pub sequence: i64,
}

/// What `book` decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BookingOutcome {
    Accepted,
    /// Taken then by another meeting.
    Busy,
    /// An older copy of an invitation already answered.
    Stale,
}

impl Store {
    // ------------------------------------------------------ domain admins

    /// The domains an account manages, sorted. Empty for everyone who
    /// isn't a domain admin.
    pub fn managed_domains(&self, account_id: i64) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt =
            conn.prepare("SELECT domain FROM domain_admins WHERE account_id = ?1 ORDER BY domain")?;
        let rows = stmt.query_map([account_id], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Replaces the domains an account manages. Every one has to be a
    /// domain of this server.
    pub fn set_managed_domains(&self, account_id: i64, domains: &[String]) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        for d in domains {
            let known: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM domains WHERE name = ?1)",
                [d],
                |r| r.get(0),
            )?;
            if !known {
                return Err(StoreError::NotFound(d.clone()));
            }
        }
        tx.execute(
            "DELETE FROM domain_admins WHERE account_id = ?1",
            [account_id],
        )?;
        for d in domains {
            tx.execute(
                "INSERT OR IGNORE INTO domain_admins (account_id, domain) VALUES (?1, ?2)",
                params![account_id, d],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Every domain admin with the domains each manages.
    pub fn domain_admins(&self) -> Result<Vec<(i64, Vec<String>)>> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare("SELECT account_id, domain FROM domain_admins ORDER BY account_id, domain")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut out: Vec<(i64, Vec<String>)> = Vec::new();
        for row in rows {
            let (id, d) = row?;
            match out.last_mut() {
                Some((last, list)) if *last == id => list.push(d),
                _ => out.push((id, vec![d])),
            }
        }
        Ok(out)
    }

    // ---------------------------------------------------------- resources

    pub fn resource(&self, account_id: i64) -> Result<Option<Resource>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT kind, booking, capacity FROM resources WHERE account_id = ?1",
                [account_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?
            .map(|(k, b, c)| Resource {
                kind: ResourceKind::parse(&k).unwrap_or(ResourceKind::Other),
                booking: Booking::parse(&b).unwrap_or(Booking::Manual),
                capacity: c.clamp(0, u32::MAX as i64) as u32,
            }))
    }

    /// Makes an account a resource, or changes how it books.
    pub fn set_resource(&self, account_id: i64, r: &Resource) -> Result<()> {
        self.conn().execute(
            "INSERT INTO resources (account_id, kind, booking, capacity) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id) DO UPDATE SET
                kind = excluded.kind, booking = excluded.booking, capacity = excluded.capacity",
            params![
                account_id,
                r.kind.as_str(),
                r.booking.as_str(),
                r.capacity as i64
            ],
        )?;
        Ok(())
    }

    /// Turns a resource back into a plain account and forgets its
    /// bookings.
    pub fn clear_resource(&self, account_id: i64) -> Result<()> {
        let conn = self.conn();
        conn.execute("DELETE FROM resources WHERE account_id = ?1", [account_id])?;
        conn.execute(
            "DELETE FROM resource_bookings WHERE account_id = ?1",
            [account_id],
        )?;
        Ok(())
    }

    /// Every resource account by id.
    pub fn resources(&self) -> Result<Vec<(i64, Resource)>> {
        let ids: Vec<i64> = {
            let conn = self.conn();
            let mut stmt = conn.prepare("SELECT account_id FROM resources ORDER BY account_id")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(r) = self.resource(id)? {
                out.push((id, r));
            }
        }
        Ok(out)
    }

    /// Records the answer to an invitation. With `if_free`, a meeting
    /// that overlaps another booking is refused. A copy with a lower
    /// sequence than the one already booked is stale and changes
    /// nothing; a newer one moves the booking.
    pub fn book_resource(
        &self,
        account_id: i64,
        b: &ResourceBooking,
        if_free: bool,
    ) -> Result<BookingOutcome> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT sequence FROM resource_bookings WHERE account_id = ?1 AND uid = ?2",
                params![account_id, b.uid],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_some_and(|s| s > b.sequence) {
            return Ok(BookingOutcome::Stale);
        }
        if if_free {
            let taken: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM resource_bookings
                   WHERE account_id = ?1 AND uid != ?2 AND starts < ?4 AND ends > ?3)",
                params![account_id, b.uid, b.starts, b.ends],
                |r| r.get(0),
            )?;
            if taken {
                return Ok(BookingOutcome::Busy);
            }
        }
        tx.execute(
            "INSERT INTO resource_bookings
                (account_id, uid, starts, ends, organizer, summary, sequence)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(account_id, uid) DO UPDATE SET
                starts = excluded.starts, ends = excluded.ends,
                organizer = excluded.organizer, summary = excluded.summary,
                sequence = excluded.sequence",
            params![
                account_id,
                b.uid,
                b.starts,
                b.ends,
                b.organizer,
                b.summary,
                b.sequence
            ],
        )?;
        tx.commit()?;
        Ok(BookingOutcome::Accepted)
    }

    /// Drops a booking the organizer cancelled. Only the organizer who
    /// booked it can cancel it.
    pub fn cancel_resource_booking(
        &self,
        account_id: i64,
        uid: &str,
        organizer: &str,
    ) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM resource_bookings
             WHERE account_id = ?1 AND uid = ?2 AND lower(organizer) = lower(?3)",
            params![account_id, uid, organizer],
        )? > 0)
    }

    /// Bookings that end after `from`, earliest first.
    pub fn resource_bookings(&self, account_id: i64, from: i64) -> Result<Vec<ResourceBooking>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT uid, starts, ends, organizer, summary, sequence FROM resource_bookings
             WHERE account_id = ?1 AND ends > ?2 ORDER BY starts LIMIT 500",
        )?;
        let rows = stmt.query_map(params![account_id, from], |r| {
            Ok(ResourceBooking {
                uid: r.get(0)?,
                starts: r.get(1)?,
                ends: r.get(2)?,
                organizer: r.get(3)?,
                summary: r.get(4)?,
                sequence: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Forgets bookings that ended more than 30 days ago.
    pub fn resource_bookings_expire(&self) -> Result<usize> {
        Ok(self.conn().execute(
            "DELETE FROM resource_bookings WHERE ends < ?1",
            [now() - 30 * 86_400],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store, i64, i64) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        st.add_domain("example.org").unwrap();
        let a = st.create_account("ana@example.com", "x").unwrap().id;
        let room = st.create_account("room1@example.com", "x").unwrap().id;
        (dir, st, a, room)
    }

    #[test]
    fn domain_admins() {
        let (_d, st, a, _) = store();
        assert!(st.managed_domains(a).unwrap().is_empty());
        st.set_managed_domains(a, &["example.org".into(), "example.com".into()])
            .unwrap();
        assert_eq!(
            st.managed_domains(a).unwrap(),
            ["example.com", "example.org"]
        );
        assert!(matches!(
            st.set_managed_domains(a, &["example.net".into()]),
            Err(StoreError::NotFound(_))
        ));
        // A refused change keeps what was there.
        assert_eq!(st.managed_domains(a).unwrap().len(), 2);
        assert_eq!(
            st.domain_admins().unwrap(),
            [(a, vec!["example.com".into(), "example.org".into()])]
        );
        st.delete_domain("example.org").unwrap();
        assert_eq!(st.managed_domains(a).unwrap(), ["example.com"]);
        st.set_managed_domains(a, &[]).unwrap();
        assert!(st.domain_admins().unwrap().is_empty());
    }

    #[test]
    fn bookings() {
        let (_d, st, _, room) = store();
        st.set_resource(
            room,
            &Resource {
                kind: ResourceKind::Room,
                booking: Booking::AcceptIfFree,
                capacity: 8,
            },
        )
        .unwrap();
        assert_eq!(st.resources().unwrap().len(), 1);
        let t = now() + 86_400;
        let meet = |uid: &str, s: i64, e: i64, seq: i64| ResourceBooking {
            uid: uid.into(),
            starts: s,
            ends: e,
            organizer: "ana@example.com".into(),
            summary: "Planning".into(),
            sequence: seq,
        };
        assert_eq!(
            st.book_resource(room, &meet("a", t, t + 3600, 0), true)
                .unwrap(),
            BookingOutcome::Accepted
        );
        // Overlaps a: refused when it has to be free, fine otherwise.
        assert_eq!(
            st.book_resource(room, &meet("b", t + 1800, t + 5400, 0), true)
                .unwrap(),
            BookingOutcome::Busy
        );
        // Back to back is fine.
        assert_eq!(
            st.book_resource(room, &meet("c", t + 3600, t + 7200, 0), true)
                .unwrap(),
            BookingOutcome::Accepted
        );
        // Moving a onto itself doesn't clash with itself.
        assert_eq!(
            st.book_resource(room, &meet("a", t + 600, t + 3600, 1), true)
                .unwrap(),
            BookingOutcome::Accepted
        );
        assert_eq!(
            st.book_resource(room, &meet("a", t, t + 3600, 0), true)
                .unwrap(),
            BookingOutcome::Stale
        );
        assert_eq!(st.resource_bookings(room, now()).unwrap().len(), 2);
        assert!(
            !st.cancel_resource_booking(room, "a", "mallory@example.net")
                .unwrap()
        );
        assert!(
            st.cancel_resource_booking(room, "a", "ANA@example.com")
                .unwrap()
        );
        assert_eq!(st.resource_bookings(room, now()).unwrap().len(), 1);
    }
}

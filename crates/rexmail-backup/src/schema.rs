//! What backups need to know about the store's database, read from the
//! database itself: tables, columns, primary and foreign keys, and which
//! tables point at message files.
//!
//! Nothing here names the store's tables one by one (except for a short
//! list of caches and sessions never worth restoring), so tables added
//! later, by rexmail or by other features, are backed up and restored the
//! same way as long as they reference `accounts` with a foreign key.

use crate::error::{BackupError, Result};
use rusqlite::{Connection, OpenFlags};
use std::{collections::BTreeMap, path::Path};

/// Tables that are never copied into a per-account or per-domain backup:
/// sign-in sessions (restoring them would sign people back in), caches
/// that rebuild themselves, and server-wide state.
pub const NOT_EXPORTED: &[&str] = &[
    "web_sessions",
    "uploads",
    "changes",
    "changes_floor",
    "summaries",
    "greylist",
    "bayes_tokens",
    "audit_log",
    "delivery_log",
    "login_log",
    "settings",
    "relay_hosts",
];

/// Tables whose `blob` column is only an id, not a message file that must
/// exist.
const BLOB_IDS_ONLY: &[&str] = &["bayes_trained", "summaries"];

#[derive(Debug, Clone)]
pub struct Column {
    pub name: String,
    pub decl: String,
    pub not_null: bool,
    /// Position in the primary key, 0 if not part of it.
    pub pk: i64,
}

#[derive(Debug, Clone)]
pub struct ForeignKey {
    pub from: String,
    pub table: String,
    pub to: String,
}

#[derive(Debug, Clone)]
pub struct Table {
    pub name: String,
    pub columns: Vec<Column>,
    pub fks: Vec<ForeignKey>,
}

impl Table {
    pub fn has(&self, col: &str) -> bool {
        self.columns.iter().any(|c| c.name == col)
    }

    /// The rowid alias (`id INTEGER PRIMARY KEY`) that gets a new value on
    /// import, unless that column is also a foreign key.
    pub fn auto_id(&self) -> Option<&str> {
        let pks: Vec<&Column> = self.columns.iter().filter(|c| c.pk > 0).collect();
        match pks[..] {
            [c] if c.decl.eq_ignore_ascii_case("INTEGER")
                && !self.fks.iter().any(|f| f.from == c.name) =>
            {
                Some(&c.name)
            }
            _ => None,
        }
    }

    pub fn fk(&self, col: &str) -> Option<&ForeignKey> {
        self.fks.iter().find(|f| f.from == col)
    }
}

/// Every table of a database, by name.
pub fn tables(conn: &Connection) -> Result<BTreeMap<String, Table>> {
    let names: Vec<String> = {
        let mut st = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        st.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut out = BTreeMap::new();
    for name in names {
        let q = quote(&name);
        let columns = {
            let mut st = conn.prepare(&format!("PRAGMA table_info({q})"))?;
            st.query_map([], |r| {
                Ok(Column {
                    name: r.get(1)?,
                    decl: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    not_null: r.get::<_, i64>(3)? != 0,
                    pk: r.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let fks = {
            let mut st = conn.prepare(&format!("PRAGMA foreign_key_list({q})"))?;
            st.query_map([], |r| {
                Ok(ForeignKey {
                    table: r.get(2)?,
                    from: r.get(3)?,
                    to: r
                        .get::<_, Option<String>>(4)?
                        .unwrap_or_else(|| "id".into()),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        out.insert(name.clone(), Table { name, columns, fks });
    }
    Ok(out)
}

/// An SQL identifier in double quotes.
pub fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The store's schema version (`PRAGMA user_version`).
pub fn version(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

/// True for a blob id: 64 lowercase hex digits.
pub fn is_blob_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Tables with a `blob` column that must point at an existing file.
pub fn blob_tables(t: &BTreeMap<String, Table>) -> Vec<String> {
    t.values()
        .filter(|t| t.has("blob") && !BLOB_IDS_ONLY.contains(&t.name.as_str()))
        .map(|t| t.name.clone())
        .collect()
}

/// Every message file a database points at.
pub fn referenced_blobs(conn: &Connection) -> Result<std::collections::BTreeSet<String>> {
    let t = tables(conn)?;
    let mut out = std::collections::BTreeSet::new();
    for name in blob_tables(&t) {
        let mut st = conn.prepare(&format!("SELECT DISTINCT blob FROM {}", quote(&name)))?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        for b in rows {
            let b = b?;
            if is_blob_id(&b) {
                out.insert(b);
            }
        }
    }
    Ok(out)
}

/// A consistent copy of a live database, made with `VACUUM INTO` (other
/// connections may keep writing meanwhile).
pub fn snapshot(src: &Path, dest: &Path) -> Result<()> {
    if dest.exists() {
        std::fs::remove_file(dest)?;
    }
    let conn = Connection::open_with_flags(
        src,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    let dest_s = dest
        .to_str()
        .ok_or_else(|| BackupError::Invalid("the data directory path is not UTF-8".into()))?;
    conn.execute("VACUUM INTO ?1", [dest_s])?;
    Ok(())
}

/// Runs SQLite's own check of a database file.
pub fn integrity_check(path: &Path) -> Result<()> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let r: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if r != "ok" {
        return Err(BackupError::Integrity(format!(
            "{} failed SQLite's check: {r}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("database")
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_store_schema() {
        let dir = tempfile::tempdir().unwrap();
        let store = rexmail_store::Store::open(dir.path()).unwrap();
        store.add_domain("example.com").unwrap();
        let a = store.create_account("alice@example.com", "h").unwrap();
        let blob = store.put_blob(b"Subject: x\r\n\r\nx").unwrap();
        store.deliver_to_inbox(a.id, &blob, 10).unwrap();
        let conn = Connection::open(dir.path().join("rexmail.db")).unwrap();
        let t = tables(&conn).unwrap();
        assert_eq!(t["mailboxes"].auto_id(), Some("id"));
        assert_eq!(t["spam_settings"].auto_id(), None, "its key is the account");
        assert_eq!(t["messages"].fk("mailbox_id").unwrap().table, "mailboxes");
        let bt = blob_tables(&t);
        assert!(bt.contains(&"messages".to_string()));
        assert!(!bt.contains(&"bayes_trained".to_string()));
        assert_eq!(
            referenced_blobs(&conn)
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            vec![blob]
        );
        assert!(version(&conn).unwrap() >= 6);
        let snap = dir.path().join("snap.db");
        snapshot(&dir.path().join("rexmail.db"), &snap).unwrap();
        integrity_check(&snap).unwrap();
        assert_eq!(quote("a\"b"), "\"a\"\"b\"");
    }
}

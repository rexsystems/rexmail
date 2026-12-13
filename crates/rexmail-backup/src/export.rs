//! Per-mailbox and per-domain backups: the rows that belong to some
//! accounts (and domains), found by following foreign keys from
//! `accounts`, plus the message files they point at.
//!
//! On restore the rows get new ids where the target database hands them
//! out, with every reference rewritten to match, so an account can be put
//! back on the same server or moved to another one.
//!
//! Three ways to treat an account that already exists:
//! - `new`: refuse (the default; nothing is changed);
//! - `replace`: delete it first, then restore it as it was;
//! - `merge`: keep it and its settings, and add the backed-up mail it
//!   doesn't have yet, folder by folder (recognized by content).

use crate::{
    error::{BackupError, Result},
    schema::{self, NOT_EXPORTED, Table, quote},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rexmail_store::Store;
use rusqlite::{Connection, types::ValueRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Rows of one table.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Rows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountData {
    pub address: String,
    pub tables: BTreeMap<String, Rows>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainData {
    pub name: String,
    pub tables: BTreeMap<String, Rows>,
}

/// What a per-mailbox or per-domain backup holds, besides message files.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Export {
    /// The store's schema version it was made from.
    pub schema_version: i64,
    pub domains: Vec<DomainData>,
    pub accounts: Vec<AccountData>,
    /// Calendars and contacts of the accounts. Backups made before these
    /// were carried have none, and a restore then leaves them alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dav: Vec<rexmail_dav::backup::DavData>,
}

/// What to back up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    Accounts(Vec<String>),
    Domain(String),
}

fn to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => Value::from(f),
        ValueRef::Text(t) => Value::from(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => serde_json::json!({ "$b": STANDARD.encode(b) }),
    }
}

fn from_json(v: &Value) -> Result<rusqlite::types::Value> {
    use rusqlite::types::Value as V;
    Ok(match v {
        Value::Null => V::Null,
        Value::Bool(b) => V::Integer(*b as i64),
        Value::Number(n) => match n.as_i64() {
            Some(i) => V::Integer(i),
            None => V::Real(n.as_f64().unwrap_or(0.0)),
        },
        Value::String(s) => V::Text(s.clone()),
        Value::Object(o) => match o.get("$b").and_then(Value::as_str) {
            Some(b) => V::Blob(
                STANDARD
                    .decode(b)
                    .map_err(|_| BackupError::Integrity("bad binary value".into()))?,
            ),
            None => return Err(BackupError::Integrity("bad value".into())),
        },
        Value::Array(_) => return Err(BackupError::Integrity("bad value".into())),
    })
}

/// A `WHERE` clause choosing a table's rows that belong to the account(s)
/// chosen by `root` (a condition on `accounts`), through foreign keys.
fn belongs(
    tables: &BTreeMap<String, Table>,
    table: &str,
    root: &str,
    depth: u32,
) -> Option<String> {
    if table == "accounts" {
        return Some(root.to_owned());
    }
    if depth > 6 {
        return None;
    }
    let t = tables.get(table)?;
    let parts: Vec<String> = t
        .fks
        .iter()
        .filter(|fk| fk.table != table)
        .filter_map(|fk| {
            let parent = belongs(tables, &fk.table, root, depth + 1)?;
            Some(format!(
                "{} IN (SELECT {} FROM {} WHERE {parent})",
                quote(&fk.from),
                quote(&fk.to),
                quote(&fk.table)
            ))
        })
        .collect();
    (!parts.is_empty()).then(|| format!("({})", parts.join(" OR ")))
}

fn read_rows(
    conn: &Connection,
    t: &Table,
    cond: &str,
    params: &[&dyn rusqlite::ToSql],
) -> Result<Rows> {
    let cols: Vec<String> = t.columns.iter().map(|c| c.name.clone()).collect();
    let sql = format!(
        "SELECT {} FROM {} WHERE {cond}",
        cols.iter().map(|c| quote(c)).collect::<Vec<_>>().join(", "),
        quote(&t.name)
    );
    let mut st = conn.prepare(&sql)?;
    let n = cols.len();
    let rows = st
        .query_map(params, |r| {
            (0..n)
                .map(|i| r.get_ref(i).map(to_json))
                .collect::<rusqlite::Result<Vec<_>>>()
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Rows {
        columns: cols,
        rows,
    })
}

/// Reads one account's rows.
fn account_data(
    conn: &Connection,
    tables: &BTreeMap<String, Table>,
    address: &str,
) -> Result<AccountData> {
    let mut out = BTreeMap::new();
    for t in tables.values() {
        if NOT_EXPORTED.contains(&t.name.as_str()) {
            continue;
        }
        let Some(cond) = belongs(tables, &t.name, "address = ?1", 0) else {
            continue;
        };
        let rows = read_rows(conn, t, &cond, &[&address])?;
        if !rows.rows.is_empty() || t.name == "accounts" {
            out.insert(t.name.clone(), rows);
        }
    }
    Ok(AccountData {
        address: address.to_owned(),
        tables: out,
    })
}

/// Message files the rows point at.
pub fn blobs_of(e: &Export) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for tables in e
        .accounts
        .iter()
        .map(|a| &a.tables)
        .chain(e.domains.iter().map(|d| &d.tables))
    {
        for (name, rows) in tables {
            if name == "bayes_trained" {
                continue;
            }
            let Some(i) = rows.columns.iter().position(|c| c == "blob") else {
                continue;
            };
            for r in &rows.rows {
                if let Some(b) = r
                    .get(i)
                    .and_then(Value::as_str)
                    .filter(|b| schema::is_blob_id(b))
                {
                    out.insert(b.to_owned());
                }
            }
        }
    }
    out
}

/// Reads what `scope` covers from a store database (live or a snapshot),
/// in one consistent read.
pub fn export(conn: &mut Connection, scope: &Scope) -> Result<Export> {
    let tx = conn.transaction()?;
    let tables = schema::tables(&tx)?;
    if !tables.contains_key("accounts") {
        return Err(BackupError::Format("this is not a rexmail database".into()));
    }
    let version = schema::version(&tx)?;
    let (addresses, domains) = match scope {
        Scope::Accounts(list) => {
            let mut v = Vec::new();
            for a in list {
                let a = rexmail_store::normalize_address(a)?;
                let found: Option<String> = tx
                    .query_row(
                        "SELECT address FROM accounts WHERE address = ?1",
                        [&a],
                        |r| r.get(0),
                    )
                    .ok();
                v.push(found.ok_or_else(|| BackupError::NotFound(format!("account {a}")))?);
            }
            (v, Vec::new())
        }
        Scope::Domain(d) => {
            let d = d.trim().trim_end_matches('.').to_lowercase();
            let exists: bool = tx
                .query_row("SELECT 1 FROM domains WHERE name = ?1", [&d], |_| Ok(()))
                .is_ok();
            if !exists {
                return Err(BackupError::NotFound(format!("domain {d}")));
            }
            let mut st = tx.prepare(
                "SELECT address FROM accounts WHERE substr(address, instr(address, '@') + 1) = ?1 ORDER BY address",
            )?;
            let v = st
                .query_map([&d], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            drop(st);
            // The domain row and everything keyed by the domain's name
            // (its DKIM keys).
            let mut dt = BTreeMap::new();
            for t in tables.values() {
                if NOT_EXPORTED.contains(&t.name.as_str()) {
                    continue;
                }
                let rows = if t.name == "domains" {
                    read_rows(&tx, t, "name = ?1", &[&d])?
                } else if t.has("domain") && !t.has("account_id") {
                    read_rows(&tx, t, "domain = ?1", &[&d])?
                } else {
                    continue;
                };
                dt.insert(t.name.clone(), rows);
            }
            (
                v,
                vec![DomainData {
                    name: d,
                    tables: dt,
                }],
            )
        }
    };
    let accounts = addresses
        .iter()
        .map(|a| account_data(&tx, &tables, a))
        .collect::<Result<Vec<_>>>()?;
    tx.commit()?;
    Ok(Export {
        schema_version: version,
        domains,
        accounts,
        dav: Vec::new(),
    })
}

/// Adds the calendars and contacts of `e`'s accounts from the `dav.db`
/// in `data_dir`.
pub fn add_dav(e: &mut Export, data_dir: &std::path::Path) -> Result<()> {
    let addresses: Vec<String> = e.accounts.iter().map(|a| a.address.clone()).collect();
    e.dav = rexmail_dav::backup::export(data_dir, &addresses)?;
    Ok(())
}

/// Puts back the calendars and contacts of the accounts `import` restored
/// or merged.
pub fn import_dav(
    store: &Store,
    data_dir: &std::path::Path,
    e: &Export,
    report: &mut ImportReport,
) -> Result<()> {
    use rexmail_dav::backup::Restore;
    let lookup = |a: &str| -> Option<(i64, String)> {
        let a = rexmail_store::normalize_address(a).ok()?;
        store
            .account_by_address(&a)
            .ok()
            .flatten()
            .map(|x| (x.id, x.address))
    };
    for d in &e.dav {
        let how = if report
            .accounts_merged
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&d.address))
        {
            Restore::Merge
        } else if report
            .accounts_restored
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&d.address))
        {
            Restore::Replace
        } else {
            continue;
        };
        let Some((id, address)) = lookup(&d.address) else {
            continue;
        };
        let owner = rexmail_dav::db::Owner { id, address };
        let done = rexmail_dav::backup::import(data_dir, &owner, d, how, &lookup)?;
        report.dav_items += done.objects as u64;
    }
    Ok(())
}

/// What to do with an account that already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    New,
    Replace,
    Merge,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "new" => Some(Mode::New),
            "replace" => Some(Mode::Replace),
            "merge" => Some(Mode::Merge),
            _ => None,
        }
    }
}

/// What a restore did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ImportReport {
    pub accounts_restored: Vec<String>,
    pub accounts_merged: Vec<String>,
    pub domains_added: Vec<String>,
    pub messages: u64,
    pub messages_merged: u64,
    pub rows_skipped: u64,
    /// Calendar entries, tasks and contacts put back.
    pub dav_items: u64,
    pub warnings: Vec<String>,
}

/// Tables in an order where every table comes after those it points at.
fn ordered<'a>(tables: &'a BTreeMap<String, Table>, present: &BTreeSet<&str>) -> Vec<&'a Table> {
    fn visit<'a>(
        name: &str,
        tables: &'a BTreeMap<String, Table>,
        present: &BTreeSet<&str>,
        seen: &mut HashSet<String>,
        out: &mut Vec<&'a Table>,
    ) {
        if !seen.insert(name.to_owned()) {
            return;
        }
        let Some(t) = tables.get(name) else { return };
        for fk in &t.fks {
            if present.contains(fk.table.as_str()) {
                visit(&fk.table, tables, present, seen, out);
            }
        }
        out.push(t);
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for name in present {
        visit(name, tables, present, &mut seen, &mut out);
    }
    out
}

/// Inserts rows, giving new ids and rewriting references.
fn insert_rows(
    tx: &rusqlite::Transaction<'_>,
    tables: &BTreeMap<String, Table>,
    data: &BTreeMap<String, Rows>,
    ids: &mut HashMap<(String, i64), i64>,
    report: &mut ImportReport,
) -> Result<u64> {
    let present: BTreeSet<&str> = data.keys().map(String::as_str).collect();
    let mut inserted_messages = 0;
    for t in ordered(tables, &present) {
        let rows = &data[&t.name];
        let auto = t.auto_id();
        // Only columns both sides know; a column the target lacks means
        // the backup is newer than this server.
        for c in &rows.columns {
            if !t.has(c) {
                return Err(BackupError::Conflict(format!(
                    "the backup has data this server doesn't know ({}.{c}); update rexmail first",
                    t.name
                )));
            }
        }
        let cols: Vec<(usize, &String)> = rows
            .columns
            .iter()
            .enumerate()
            .filter(|(_, c)| Some(c.as_str()) != auto)
            .collect();
        let sql = format!(
            "INSERT OR IGNORE INTO {} ({}) VALUES ({})",
            quote(&t.name),
            cols.iter()
                .map(|(_, c)| quote(c))
                .collect::<Vec<_>>()
                .join(", "),
            (1..=cols.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let auto_idx = auto.and_then(|a| rows.columns.iter().position(|c| c == a));
        let mut st = tx.prepare(&sql)?;
        'row: for row in &rows.rows {
            let mut values = Vec::with_capacity(cols.len());
            for (i, c) in &cols {
                let mut v = from_json(row.get(*i).unwrap_or(&Value::Null))?;
                if let Some(fk) = t.fk(c)
                    && let rusqlite::types::Value::Integer(old) = v
                {
                    match ids.get(&(fk.table.clone(), old)) {
                        Some(new) => v = rusqlite::types::Value::Integer(*new),
                        None if present.contains(fk.table.as_str()) => {
                            // Its parent row wasn't restored.
                            report.rows_skipped += 1;
                            continue 'row;
                        }
                        None => {
                            // It points outside what was backed up (like a
                            // relay host): drop the link if allowed.
                            let col = t.columns.iter().find(|x| &x.name == *c);
                            if col.is_some_and(|x| x.not_null) {
                                report.rows_skipped += 1;
                                continue 'row;
                            }
                            v = rusqlite::types::Value::Null;
                        }
                    }
                }
                values.push(v);
            }
            let n = st.execute(rusqlite::params_from_iter(values.iter()))?;
            if n == 0 {
                report.rows_skipped += 1;
                continue;
            }
            if t.name == "messages" {
                inserted_messages += 1;
            }
            if let Some(ai) = auto_idx
                && let Some(old) = row.get(ai).and_then(Value::as_i64)
            {
                ids.insert((t.name.clone(), old), tx.last_insert_rowid());
            }
        }
    }
    Ok(inserted_messages)
}

fn col<'a>(rows: &'a Rows, row: &'a [Value], name: &str) -> Option<&'a Value> {
    rows.columns
        .iter()
        .position(|c| c == name)
        .and_then(|i| row.get(i))
}

/// Restores what `e` holds into a live store. Message files must already
/// be in the store (see [`crate::restore`]); `conn` is a second connection
/// to the store's database.
pub fn import(
    store: &Store,
    conn: &mut Connection,
    e: &Export,
    mode: Mode,
    only: Option<&[String]>,
) -> Result<ImportReport> {
    let mut report = ImportReport::default();
    let target_version = schema::version(conn)?;
    if e.schema_version > target_version {
        return Err(BackupError::Conflict(
            "the backup comes from a newer rexmail; update this server first".into(),
        ));
    }
    let chosen: Vec<&AccountData> = e
        .accounts
        .iter()
        .filter(|a| only.is_none_or(|o| o.iter().any(|x| x.eq_ignore_ascii_case(&a.address))))
        .collect();
    if let Some(o) = only {
        for want in o {
            if !chosen.iter().any(|a| a.address.eq_ignore_ascii_case(want)) {
                return Err(BackupError::NotFound(format!("{want} in this backup")));
            }
        }
    }
    // Decide per account before changing anything.
    let mut fresh = Vec::new();
    let mut merge = Vec::new();
    let mut replace_old_blobs = BTreeSet::new();
    for a in &chosen {
        let exists = store.account_by_address(&a.address)?.is_some();
        match (exists, mode) {
            (false, _) => fresh.push(*a),
            (true, Mode::New) => {
                return Err(BackupError::Conflict(format!(
                    "{} already exists; choose replace or merge",
                    a.address
                )));
            }
            (true, Mode::Replace) => fresh.push(*a),
            (true, Mode::Merge) => merge.push(*a),
        }
    }
    // Domains: the backed-up ones, and those of the accounts.
    let mut needed_domains: BTreeSet<String> = chosen
        .iter()
        .map(|a| rexmail_store::domain_of(&a.address).to_owned())
        .collect();
    needed_domains.extend(e.domains.iter().map(|d| d.name.clone()));

    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    let tables = schema::tables(conn)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    for d in &needed_domains {
        let exists = tx
            .query_row("SELECT 1 FROM domains WHERE name = ?1", [d], |_| Ok(()))
            .is_ok();
        if exists {
            continue;
        }
        let from_backup = e.domains.iter().find(|x| &x.name == d);
        match from_backup {
            Some(dd) => {
                let mut ids = HashMap::new();
                insert_rows(&tx, &tables, &dd.tables, &mut ids, &mut report)?;
            }
            None => {
                tx.execute(
                    "INSERT INTO domains(name, created_at) VALUES (?1, ?2)",
                    rusqlite::params![d, rexmail_store::now()],
                )?;
                report.warnings.push(format!(
                    "added the domain {d}; run `rexmail domain dns {d}` to make its DKIM keys and check its DNS"
                ));
            }
        }
        report.domains_added.push(d.clone());
    }
    // A domain that exists keeps its settings, but gets backed-up DKIM
    // keys it lacks.
    for dd in &e.domains {
        if report.domains_added.contains(&dd.name) {
            continue;
        }
        let keys: BTreeMap<String, Rows> = dd
            .tables
            .iter()
            .filter(|(k, _)| k.as_str() != "domains")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut ids = HashMap::new();
        insert_rows(&tx, &tables, &keys, &mut ids, &mut report)?;
    }
    for a in &fresh {
        if mode == Mode::Replace {
            // Remember its message files, to free those nothing uses after.
            let mut st = tx.prepare(
                "SELECT DISTINCT m.blob FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
                 JOIN accounts a ON a.id = b.account_id WHERE a.address = ?1",
            )?;
            for b in st.query_map([&a.address], |r| r.get::<_, String>(0))? {
                replace_old_blobs.insert(b?);
            }
            drop(st);
            tx.execute("DELETE FROM accounts WHERE address = ?1", [&a.address])?;
        }
        let mut ids = HashMap::new();
        let before = report.rows_skipped;
        report.messages += insert_rows(&tx, &tables, &a.tables, &mut ids, &mut report)?;
        if !ids.keys().any(|(t, _)| t == "accounts") {
            return Err(BackupError::Conflict(format!(
                "{} could not be restored (its address is taken by an alias?)",
                a.address
            )));
        }
        if report.rows_skipped > before {
            report.warnings.push(format!(
                "{}: {} items were already taken on this server (like an alias) and were left out",
                a.address,
                report.rows_skipped - before
            ));
        }
        report.accounts_restored.push(a.address.clone());
    }
    tx.commit()?;

    // Merging goes through the store, one message at a time.
    for a in &merge {
        let acc = store
            .account_by_address(&a.address)?
            .ok_or_else(|| BackupError::NotFound(a.address.clone()))?;
        let (Some(mboxes), msgs) = (a.tables.get("mailboxes"), a.tables.get("messages")) else {
            report.accounts_merged.push(a.address.clone());
            continue;
        };
        let mut local_of: HashMap<i64, (i64, HashSet<String>)> = HashMap::new();
        for row in &mboxes.rows {
            let (Some(id), Some(name)) = (
                col(mboxes, row, "id").and_then(Value::as_i64),
                col(mboxes, row, "name").and_then(Value::as_str),
            ) else {
                continue;
            };
            let mb = match store.mailbox(acc.id, name)? {
                Some(m) => m,
                None => store.create_mailbox(acc.id, name)?,
            };
            let have: HashSet<String> =
                store.messages(mb.id)?.into_iter().map(|m| m.blob).collect();
            local_of.insert(id, (mb.id, have));
        }
        if let Some(msgs) = msgs {
            for row in &msgs.rows {
                let Some((mb, have)) = col(msgs, row, "mailbox_id")
                    .and_then(Value::as_i64)
                    .and_then(|id| local_of.get_mut(&id))
                else {
                    continue;
                };
                let Some(blob) = col(msgs, row, "blob").and_then(Value::as_str) else {
                    continue;
                };
                if !have.insert(blob.to_owned()) {
                    continue;
                }
                let size = col(msgs, row, "size").and_then(Value::as_i64).unwrap_or(0) as u32;
                let date = col(msgs, row, "internal_date")
                    .and_then(Value::as_i64)
                    .unwrap_or_else(rexmail_store::now);
                let flags: Vec<String> = col(msgs, row, "flags")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
                store.append(*mb, blob, size, date, &flags)?;
                report.messages_merged += 1;
            }
        }
        report.accounts_merged.push(a.address.clone());
    }

    // Free message files the replaced accounts used and nothing uses now.
    if !replace_old_blobs.is_empty() {
        let now_used = schema::referenced_blobs(conn)?;
        for b in replace_old_blobs.difference(&now_used) {
            store.blobs().delete(b)?;
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, Store, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let conn = Connection::open(dir.path().join("rexmail.db")).unwrap();
        (dir, store, conn)
    }

    #[test]
    fn account_round_trip_into_another_server() {
        let (_d1, s1, mut c1) = setup();
        s1.add_domain("example.com").unwrap();
        let a = s1.create_account("alice@example.com", "hash-a").unwrap();
        let b = s1.create_account("bob@example.com", "hash-b").unwrap();
        s1.add_alias("hello@example.com", "alice@example.com")
            .unwrap();
        s1.set_display_name(a.id, "Alice").unwrap();
        let blob = s1.put_blob(b"Subject: hi\r\n\r\nbody").unwrap();
        s1.deliver_to_inbox(a.id, &blob, 19).unwrap();
        s1.deliver_to_inbox(b.id, &blob, 19).unwrap();
        let work = s1.create_mailbox(a.id, "Work").unwrap();
        s1.append(work.id, &blob, 19, 1234, &["\\Seen".into()])
            .unwrap();
        s1.create_session(&[1; 32], a.id, rexmail_store::now() + 60, "", "")
            .unwrap();

        let e = export(&mut c1, &Scope::Accounts(vec!["Alice@example.com".into()])).unwrap();
        assert_eq!(e.accounts.len(), 1);
        assert!(!e.accounts[0].tables.contains_key("web_sessions"));
        assert_eq!(blobs_of(&e).len(), 1);
        // Through JSON, as in an archive.
        let e: Export = serde_json::from_slice(&serde_json::to_vec(&e).unwrap()).unwrap();

        let (_d2, s2, mut c2) = setup();
        // An unrelated account first, so ids differ.
        s2.add_domain("example.org").unwrap();
        s2.create_account("zed@example.org", "z").unwrap();
        s2.put_blob(b"Subject: hi\r\n\r\nbody").unwrap();
        let r = import(&s2, &mut c2, &e, Mode::New, None).unwrap();
        assert_eq!(r.accounts_restored, vec!["alice@example.com"]);
        assert_eq!(r.domains_added, vec!["example.com"]);
        assert_eq!(r.messages, 2);
        let acc = s2.account_by_address("alice@example.com").unwrap().unwrap();
        assert_eq!(acc.password_hash, "hash-a");
        assert_ne!(acc.id, a.id);
        assert_eq!(
            s2.resolve_recipient("hello@example.com").unwrap(),
            Some(acc.id)
        );
        let w = s2.mailbox(acc.id, "Work").unwrap().unwrap();
        assert_eq!(
            w.uid_validity, work.uid_validity,
            "IMAP clients keep their cache"
        );
        let m = s2.messages(w.id).unwrap();
        assert_eq!(
            (m[0].uid, m[0].internal_date, m[0].flags.clone()),
            (1, 1234, vec!["\\Seen".to_string()])
        );
        assert_eq!(
            s2.account_info(acc.id).unwrap().unwrap().display_name,
            "Alice"
        );

        // Again: refused, unless replace or merge.
        assert!(matches!(
            import(&s2, &mut c2, &e, Mode::New, None),
            Err(BackupError::Conflict(_))
        ));
        let inbox = s2.mailbox(acc.id, "INBOX").unwrap().unwrap();
        let other = s2
            .put_blob(b"Subject: new\r\n\r\nafter the backup")
            .unwrap();
        s2.deliver_to_inbox(acc.id, &other, 30).unwrap();
        let r = import(&s2, &mut c2, &e, Mode::Merge, None).unwrap();
        assert_eq!(
            (r.accounts_merged.len(), r.messages_merged),
            (1, 0),
            "nothing missing"
        );
        assert_eq!(s2.messages(inbox.id).unwrap().len(), 2);
        let r = import(&s2, &mut c2, &e, Mode::Replace, None).unwrap();
        assert_eq!(r.accounts_restored, vec!["alice@example.com"]);
        let acc = s2.account_by_address("alice@example.com").unwrap().unwrap();
        let inbox = s2.mailbox(acc.id, "INBOX").unwrap().unwrap();
        assert_eq!(s2.messages(inbox.id).unwrap().len(), 1, "back as it was");
        // The file only the replaced account used is gone.
        assert!(s2.read_blob(&other).is_err());
        assert!(s2.read_blob(&blob).is_ok());
    }

    #[test]
    fn merge_adds_missing_mail_and_folders() {
        let (_d1, s1, mut c1) = setup();
        s1.add_domain("example.com").unwrap();
        let a = s1.create_account("alice@example.com", "h").unwrap();
        let x = s1.put_blob(b"Subject: x\r\n\r\nx").unwrap();
        let y = s1.put_blob(b"Subject: y\r\n\r\ny").unwrap();
        s1.deliver_to_inbox(a.id, &x, 14).unwrap();
        let p = s1.create_mailbox(a.id, "Projects").unwrap();
        s1.append(p.id, &y, 14, 99, &["\\Flagged".into()]).unwrap();
        let e = export(&mut c1, &Scope::Accounts(vec!["alice@example.com".into()])).unwrap();
        // Lose one message and one folder.
        let inbox = s1.mailbox(a.id, "INBOX").unwrap().unwrap();
        s1.set_flags(inbox.id, 1, &["\\Deleted".into()]).unwrap();
        s1.expunge(inbox.id, None).unwrap();
        s1.delete_mailbox(a.id, "Projects").unwrap();
        s1.put_blob(b"Subject: x\r\n\r\nx").unwrap();
        s1.put_blob(b"Subject: y\r\n\r\ny").unwrap();
        let r = import(&s1, &mut c1, &e, Mode::Merge, None).unwrap();
        assert_eq!(r.messages_merged, 2);
        assert_eq!(s1.messages(inbox.id).unwrap().len(), 1);
        let p = s1.mailbox(a.id, "Projects").unwrap().unwrap();
        assert_eq!(s1.messages(p.id).unwrap()[0].flags, vec!["\\Flagged"]);
        let r = import(&s1, &mut c1, &e, Mode::Merge, None).unwrap();
        assert_eq!(r.messages_merged, 0, "no duplicates");
    }

    #[test]
    fn domain_backup_with_dkim_keys() {
        let (_d1, s1, mut c1) = setup();
        s1.add_domain("example.com").unwrap();
        s1.add_domain("example.org").unwrap();
        s1.create_account("a@example.com", "h").unwrap();
        s1.create_account("b@example.com", "h").unwrap();
        s1.create_account("c@example.org", "h").unwrap();
        s1.add_dkim_key(&rexmail_store::DkimKeyRecord {
            domain: "example.com".into(),
            selector: "rx1".into(),
            algorithm: "ed25519".into(),
            private_key: vec![1, 2, 3],
            public_key: vec![4, 5],
            created_at: 7,
        })
        .unwrap();
        let e = export(&mut c1, &Scope::Domain("Example.com".into())).unwrap();
        assert_eq!(
            e.accounts
                .iter()
                .map(|a| a.address.as_str())
                .collect::<Vec<_>>(),
            vec!["a@example.com", "b@example.com"]
        );
        let (_d2, s2, mut c2) = setup();
        let r = import(&s2, &mut c2, &e, Mode::New, Some(&["b@example.com".into()])).unwrap();
        assert_eq!(r.accounts_restored, vec!["b@example.com"]);
        assert!(s2.account_by_address("a@example.com").unwrap().is_none());
        let keys = s2.dkim_keys("example.com").unwrap();
        assert_eq!(
            (keys[0].selector.as_str(), keys[0].private_key.clone()),
            ("rx1", vec![1, 2, 3])
        );
        assert!(
            import(
                &s2,
                &mut c2,
                &e,
                Mode::New,
                Some(&["nobody@example.com".into()])
            )
            .is_err()
        );
        assert!(export(&mut c1, &Scope::Domain("example.net".into())).is_err());
    }

    #[test]
    fn refuses_newer_backups_and_unknown_columns() {
        let (_d1, s1, mut c1) = setup();
        s1.add_domain("example.com").unwrap();
        s1.create_account("a@example.com", "h").unwrap();
        let mut e = export(&mut c1, &Scope::Accounts(vec!["a@example.com".into()])).unwrap();
        let (_d2, s2, mut c2) = setup();
        e.schema_version += 1;
        assert!(matches!(
            import(&s2, &mut c2, &e, Mode::New, None),
            Err(BackupError::Conflict(_))
        ));
        e.schema_version -= 1;
        e.accounts[0]
            .tables
            .get_mut("accounts")
            .unwrap()
            .columns
            .push("from_the_future".into());
        assert!(matches!(
            import(&s2, &mut c2, &e, Mode::New, None),
            Err(BackupError::Conflict(_))
        ));
        // Nothing was half-written.
        assert!(s2.account_by_address("a@example.com").unwrap().is_none());
    }
}

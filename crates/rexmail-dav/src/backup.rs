//! Calendars and contacts in per-mailbox backups: what one account owns
//! in `dav.db`, as plain data, and putting it back for an account that
//! may have another id on the server it's restored to.
//!
//! Change history isn't kept. A restored collection gets a revision past
//! any it had before and forgets older sync tokens, so clients fetch it
//! whole once instead of trusting what they cached.

use std::path::Path;

use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::db::{Db, Owner, Result, etag_of, now, touch};

/// Everything one account owns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DavData {
    pub address: String,
    #[serde(default)]
    pub collections: Vec<DavCollection>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DavCollection {
    pub kind: String,
    pub slug: String,
    #[serde(default)]
    pub displayname: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub color: String,
    #[serde(default)]
    pub order: i64,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub components: String,
    #[serde(default)]
    pub transparent: bool,
    #[serde(default)]
    pub created_at: i64,
    /// Dead properties: namespace, name and XML.
    #[serde(default)]
    pub props: Vec<(String, String, String)>,
    /// Who it's shared with, by address.
    #[serde(default)]
    pub shares: Vec<DavShare>,
    #[serde(default)]
    pub objects: Vec<DavObject>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DavShare {
    pub account: String,
    pub writable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DavObject {
    pub name: String,
    pub uid: String,
    #[serde(default)]
    pub component: String,
    #[serde(default)]
    pub first_start: Option<i64>,
    #[serde(default)]
    pub last_end: Option<i64>,
    pub data: String,
    #[serde(default)]
    pub schedule_tag: String,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub modified_at: i64,
}

/// How restored data meets what the account already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restore {
    /// The account's collections become exactly the backed-up ones.
    Replace,
    /// Missing collections are added, and items whose UID isn't there yet.
    Merge,
}

/// What a restore added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restored {
    pub collections: usize,
    pub objects: usize,
}

/// Reads what each address owns from the `dav.db` in `data_dir`. Every
/// address gets an entry, empty when it owns nothing or there is no
/// `dav.db` at all, so a restore can tell "had nothing" from an older
/// backup that didn't carry calendars.
pub fn export(data_dir: &Path, addresses: &[String]) -> Result<Vec<DavData>> {
    if !data_dir.join("dav.db").exists() {
        return Ok(addresses
            .iter()
            .map(|a| DavData {
                address: a.clone(),
                collections: Vec::new(),
            })
            .collect());
    }
    let db = Db::open(data_dir)?;
    let conn = db.conn();
    let mut out = Vec::with_capacity(addresses.len());
    for address in addresses {
        let mut st = conn.prepare(
            "SELECT id, kind, slug, displayname, description, color, sort_order, timezone,
             components, transparent, created_at
             FROM collections WHERE owner = ?1 COLLATE NOCASE ORDER BY kind, slug",
        )?;
        let cols: Vec<(i64, DavCollection)> = st
            .query_map([address], |r| {
                Ok((
                    r.get(0)?,
                    DavCollection {
                        kind: r.get(1)?,
                        slug: r.get(2)?,
                        displayname: r.get(3)?,
                        description: r.get(4)?,
                        color: r.get(5)?,
                        order: r.get(6)?,
                        timezone: r.get(7)?,
                        components: r.get(8)?,
                        transparent: r.get(9)?,
                        created_at: r.get(10)?,
                        props: Vec::new(),
                        shares: Vec::new(),
                        objects: Vec::new(),
                    },
                ))
            })?
            .collect::<std::result::Result<_, _>>()?;
        let mut collections = Vec::with_capacity(cols.len());
        for (id, mut c) in cols {
            let mut st = conn.prepare(
                "SELECT ns, name, xml FROM props WHERE collection_id = ?1 ORDER BY ns, name",
            )?;
            c.props = st
                .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<std::result::Result<_, _>>()?;
            let mut st = conn.prepare(
                "SELECT account, writable FROM shares WHERE collection_id = ?1 ORDER BY account",
            )?;
            c.shares = st
                .query_map([id], |r| {
                    Ok(DavShare {
                        account: r.get(0)?,
                        writable: r.get(1)?,
                    })
                })?
                .collect::<std::result::Result<_, _>>()?;
            let mut st = conn.prepare(
                "SELECT name, uid, component, first_start, last_end, data, schedule_tag,
                 created_at, modified_at FROM objects WHERE collection_id = ?1 ORDER BY name",
            )?;
            c.objects = st
                .query_map([id], |r| {
                    Ok(DavObject {
                        name: r.get(0)?,
                        uid: r.get(1)?,
                        component: r.get(2)?,
                        first_start: r.get(3)?,
                        last_end: r.get(4)?,
                        data: r.get(5)?,
                        schedule_tag: r.get(6)?,
                        created_at: r.get(7)?,
                        modified_at: r.get(8)?,
                    })
                })?
                .collect::<std::result::Result<_, _>>()?;
            collections.push(c);
        }
        out.push(DavData {
            address: address.clone(),
            collections,
        });
    }
    Ok(out)
}

/// Puts `data` back for `owner`, the account as it is now on this server.
/// `account_id` finds the id of another account by address, for shares;
/// shares with accounts that don't exist here are left out.
pub fn import(
    data_dir: &Path,
    owner: &Owner,
    data: &DavData,
    how: Restore,
    account_id: &dyn Fn(&str) -> Option<(i64, String)>,
) -> Result<Restored> {
    let db = Db::open(data_dir)?;
    let mut conn = db.conn();
    let tx = conn.transaction()?;
    let mut done = Restored::default();
    // Shares others gave this account follow it to its id here.
    tx.execute(
        "UPDATE shares SET account_id = ?1, account = ?2 WHERE account = ?2 COLLATE NOCASE",
        params![owner.id, owner.address],
    )?;
    tx.execute(
        "UPDATE collections SET owner = ?2 WHERE owner_id = ?1 AND owner = ?2 COLLATE NOCASE",
        params![owner.id, owner.address],
    )?;
    // Older collections of the address (or of a former account with this
    // id) don't belong to the restored account.
    tx.execute(
        "DELETE FROM collections WHERE (owner = ?2 COLLATE NOCASE OR owner_id = ?1)
         AND NOT (owner_id = ?1 AND owner = ?2 COLLATE NOCASE)",
        params![owner.id, owner.address],
    )?;
    for c in &data.collections {
        let existing: Option<(i64, i64)> = tx
            .query_row(
                "SELECT id, revision FROM collections WHERE owner_id = ?1 AND kind = ?2 AND slug = ?3",
                params![owner.id, c.kind, c.slug],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match (how, existing) {
            (Restore::Merge, Some((id, _))) => {
                for o in &c.objects {
                    let taken: bool = tx
                        .query_row(
                            "SELECT 1 FROM objects WHERE collection_id = ?1 AND (uid = ?2 OR name = ?3)",
                            params![id, o.uid, o.name],
                            |_| Ok(()),
                        )
                        .optional()?
                        .is_some();
                    if !taken {
                        insert_object(&tx, id, o)?;
                        done.objects += 1;
                    }
                }
                add_shares(&tx, id, owner, c, account_id)?;
            }
            (_, before) => {
                if let Some((id, _)) = before {
                    tx.execute("DELETE FROM collections WHERE id = ?1", [id])?;
                }
                let start = before.map_or(0, |(_, rev)| rev + 1);
                let id = insert_collection(&tx, owner, c, start)?;
                for o in &c.objects {
                    insert_object(&tx, id, o)?;
                    done.objects += 1;
                }
                if before.is_some() {
                    // Tokens from before the restore name another state.
                    tx.execute(
                        "UPDATE collections SET min_revision = revision WHERE id = ?1",
                        [id],
                    )?;
                }
                add_shares(&tx, id, owner, c, account_id)?;
                done.collections += 1;
            }
        }
    }
    if how == Restore::Replace {
        let keep: Vec<(String, String)> = data
            .collections
            .iter()
            .map(|c| (c.kind.clone(), c.slug.clone()))
            .collect();
        let mut st = tx.prepare("SELECT id, kind, slug FROM collections WHERE owner_id = ?1")?;
        let gone: Vec<i64> = st
            .query_map([owner.id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .filter_map(|r| r.ok())
            .filter(|(_, k, s)| !keep.iter().any(|(kk, ss)| kk == k && ss == s))
            .map(|(id, _, _)| id)
            .collect();
        drop(st);
        for id in gone {
            tx.execute("DELETE FROM collections WHERE id = ?1", [id])?;
        }
    }
    tx.commit()?;
    Ok(done)
}

fn insert_collection(
    tx: &Transaction<'_>,
    owner: &Owner,
    c: &DavCollection,
    rev: i64,
) -> Result<i64> {
    let created = if c.created_at > 0 {
        c.created_at
    } else {
        now()
    };
    let id: i64 = tx.query_row(
        "INSERT INTO collections(owner_id, owner, kind, slug, displayname, description, color,
         sort_order, timezone, components, transparent, revision, min_revision, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, ?13) RETURNING id",
        params![
            owner.id,
            owner.address,
            c.kind,
            c.slug,
            c.displayname,
            c.description,
            c.color,
            c.order,
            c.timezone,
            c.components,
            c.transparent,
            rev,
            created
        ],
        |r| r.get(0),
    )?;
    for (ns, name, xml) in &c.props {
        tx.execute(
            "INSERT OR REPLACE INTO props(collection_id, ns, name, xml) VALUES (?1, ?2, ?3, ?4)",
            params![id, ns, name, xml],
        )?;
    }
    Ok(id)
}

fn insert_object(tx: &Transaction<'_>, collection_id: i64, o: &DavObject) -> Result<()> {
    let t = now();
    let created = if o.created_at > 0 { o.created_at } else { t };
    let modified = if o.modified_at > 0 { o.modified_at } else { t };
    tx.execute(
        "INSERT INTO objects(collection_id, name, uid, etag, component, first_start, last_end,
         data, size, schedule_tag, created_at, modified_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            collection_id,
            o.name,
            o.uid,
            etag_of(&o.data),
            o.component,
            o.first_start,
            o.last_end,
            o.data,
            o.data.len() as i64,
            o.schedule_tag,
            created,
            modified
        ],
    )?;
    touch(tx, collection_id, &o.name, false)?;
    Ok(())
}

fn add_shares(
    tx: &Transaction<'_>,
    collection_id: i64,
    owner: &Owner,
    c: &DavCollection,
    account_id: &dyn Fn(&str) -> Option<(i64, String)>,
) -> Result<()> {
    for s in &c.shares {
        if s.account.eq_ignore_ascii_case(&owner.address) {
            continue;
        }
        let Some((id, address)) = account_id(&s.account) else {
            continue;
        };
        tx.execute(
            "INSERT OR IGNORE INTO shares(collection_id, account_id, account, writable, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![collection_id, id, address, s.writable, now()],
        )?;
    }
    Ok(())
}

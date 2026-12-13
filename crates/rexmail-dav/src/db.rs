//! Storage for calendars and address books: their own SQLite database,
//! `dav.db`, next to the mail database, so the two schemas never have to
//! agree on migration numbers.
//!
//! Each collection keeps a revision that goes up with every change; the
//! change log holds the revision at which each name last changed, which
//! answers `sync-collection` and gives the CTag. Owners are kept by account
//! id *and* address, so a new account that gets a deleted account's id
//! never sees its data.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("storage error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0} already exists")]
    Exists(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Limit(String),
}

pub type Result<T> = std::result::Result<T, DbError>;

const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE collections (
    id INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL,
    owner TEXT NOT NULL,
    kind TEXT NOT NULL,
    slug TEXT NOT NULL,
    displayname TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    color TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    timezone TEXT NOT NULL DEFAULT '',
    components TEXT NOT NULL DEFAULT '',
    transparent INTEGER NOT NULL DEFAULT 0,
    revision INTEGER NOT NULL DEFAULT 0,
    min_revision INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    UNIQUE(owner_id, kind, slug)
);
CREATE TABLE objects (
    id INTEGER PRIMARY KEY,
    collection_id INTEGER NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    uid TEXT NOT NULL,
    etag TEXT NOT NULL,
    component TEXT NOT NULL DEFAULT '',
    first_start INTEGER,
    last_end INTEGER,
    data TEXT NOT NULL,
    size INTEGER NOT NULL,
    schedule_tag TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    modified_at INTEGER NOT NULL,
    UNIQUE(collection_id, name)
);
CREATE INDEX objects_uid ON objects(collection_id, uid);
CREATE INDEX objects_time ON objects(collection_id, first_start, last_end);
CREATE TABLE changes (
    collection_id INTEGER NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    revision INTEGER NOT NULL,
    deleted INTEGER NOT NULL,
    PRIMARY KEY(collection_id, name)
);
CREATE INDEX changes_revision ON changes(collection_id, revision);
CREATE TABLE props (
    collection_id INTEGER NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    ns TEXT NOT NULL,
    name TEXT NOT NULL,
    xml TEXT NOT NULL,
    PRIMARY KEY(collection_id, ns, name)
);
CREATE TABLE shares (
    collection_id INTEGER NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    account_id INTEGER NOT NULL,
    account TEXT NOT NULL,
    writable INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(collection_id, account_id)
);
CREATE INDEX shares_account ON shares(account_id);
"#];

/// Most collections one account may own.
pub const MAX_COLLECTIONS: i64 = 100;
/// Most resources one collection may hold.
pub const MAX_OBJECTS: i64 = 50_000;
/// Most bytes of calendar and contact data one account may store.
pub const MAX_ACCOUNT_BYTES: i64 = 1024 * 1024 * 1024;
/// Most dead properties on one collection, and the largest one.
pub const MAX_PROPS: i64 = 64;
pub const MAX_PROP_SIZE: usize = 16 * 1024;
/// Most people one collection may be shared with.
pub const MAX_SHARES: i64 = 100;
/// Deleted names are remembered this many revisions back for sync.
const KEEP_TOMBSTONES: i64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Calendar,
    AddressBook,
    /// A scheduling inbox (RFC 6638).
    Inbox,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Calendar => "cal",
            Kind::AddressBook => "card",
            Kind::Inbox => "inbox",
        }
    }

    fn parse(s: &str) -> Kind {
        match s {
            "card" => Kind::AddressBook,
            "inbox" => Kind::Inbox,
            _ => Kind::Calendar,
        }
    }
}

/// The account that owns something, by id and address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Owner {
    pub id: i64,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collection {
    pub id: i64,
    pub owner: Owner,
    pub kind: Kind,
    pub slug: String,
    pub displayname: String,
    pub description: String,
    pub color: String,
    pub order: i64,
    /// A VCALENDAR with one VTIMEZONE, or empty.
    pub timezone: String,
    /// The component kinds a calendar takes, like `VEVENT,VTODO`.
    pub components: Vec<String>,
    pub transparent: bool,
    pub revision: i64,
    /// Sync tokens older than this are no longer valid.
    pub min_revision: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub id: i64,
    pub collection_id: i64,
    pub name: String,
    pub uid: String,
    pub etag: String,
    pub component: String,
    pub data: String,
    pub size: i64,
    pub schedule_tag: String,
    pub modified_at: i64,
}

/// What a new or changed resource carries besides its data.
#[derive(Debug, Clone, Default)]
pub struct NewObject {
    pub name: String,
    pub uid: String,
    pub component: String,
    pub data: String,
    pub first_start: Option<i64>,
    pub last_end: Option<i64>,
    pub schedule_tag: String,
}

/// Changes since a sync token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes {
    pub changed: Vec<String>,
    pub deleted: Vec<String>,
    pub revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub collection_id: i64,
    pub with: Owner,
    pub writable: bool,
    pub created_at: i64,
}

/// Fields of a collection that PROPPATCH and the panel can change.
#[derive(Debug, Clone, Default)]
pub struct CollectionPatch {
    pub displayname: Option<String>,
    pub description: Option<String>,
    pub color: Option<String>,
    pub order: Option<i64>,
    pub timezone: Option<String>,
    pub components: Option<Vec<String>>,
    pub transparent: Option<bool>,
}

pub fn now() -> i64 {
    rexmail_store::now()
}

/// The entity tag of some data: a quoted hash, strong.
pub fn etag_of(data: &str) -> String {
    use sha2::Digest as _;
    let h = sha2::Sha256::digest(data.as_bytes());
    format!("\"{}\"", hex::encode(&h[..12]))
}

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

const COLLECTION_COLS: &str = "id, owner_id, owner, kind, slug, displayname, description, color, \
    sort_order, timezone, components, transparent, revision, min_revision, created_at";

fn row_collection(r: &rusqlite::Row<'_>) -> rusqlite::Result<Collection> {
    let components: String = r.get(10)?;
    Ok(Collection {
        id: r.get(0)?,
        owner: Owner {
            id: r.get(1)?,
            address: r.get(2)?,
        },
        kind: Kind::parse(&r.get::<_, String>(3)?),
        slug: r.get(4)?,
        displayname: r.get(5)?,
        description: r.get(6)?,
        color: r.get(7)?,
        order: r.get(8)?,
        timezone: r.get(9)?,
        components: components
            .split(',')
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect(),
        transparent: r.get(11)?,
        revision: r.get(12)?,
        min_revision: r.get(13)?,
        created_at: r.get(14)?,
    })
}

const OBJECT_COLS: &str =
    "id, collection_id, name, uid, etag, component, data, size, schedule_tag, modified_at";

fn row_object(r: &rusqlite::Row<'_>) -> rusqlite::Result<Object> {
    Ok(Object {
        id: r.get(0)?,
        collection_id: r.get(1)?,
        name: r.get(2)?,
        uid: r.get(3)?,
        etag: r.get(4)?,
        component: r.get(5)?,
        data: r.get(6)?,
        size: r.get(7)?,
        schedule_tag: r.get(8)?,
        modified_at: r.get(9)?,
    })
}

/// Bumps a collection's revision and records that `name` changed.
pub(crate) fn touch(
    tx: &Transaction<'_>,
    collection_id: i64,
    name: &str,
    deleted: bool,
) -> Result<i64> {
    let rev: i64 = tx.query_row(
        "UPDATE collections SET revision = revision + 1 WHERE id = ?1 RETURNING revision",
        [collection_id],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO changes(collection_id, name, revision, deleted) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(collection_id, name) DO UPDATE SET revision = ?3, deleted = ?4",
        params![collection_id, name, rev, deleted],
    )?;
    if deleted && rev % 500 == 0 {
        // Forget old deletions now and then; older sync tokens then need
        // a full sync.
        let cutoff = rev - KEEP_TOMBSTONES;
        if cutoff > 0 {
            let n = tx.execute(
                "DELETE FROM changes WHERE collection_id = ?1 AND deleted = 1 AND revision <= ?2",
                params![collection_id, cutoff],
            )?;
            if n > 0 {
                tx.execute(
                    "UPDATE collections SET min_revision = MAX(min_revision, ?2) WHERE id = ?1",
                    params![collection_id, cutoff],
                )?;
            }
        }
    }
    Ok(rev)
}

impl Db {
    pub fn open(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let conn = Connection::open(data_dir.join("dav.db"))?;
        Self::setup(conn)
    }

    /// A database in memory, for tests.
    pub fn memory() -> Result<Self> {
        Self::setup(Connection::open_in_memory()?)
    }

    fn setup(mut conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;",
        )?;
        let done: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(done.max(0) as usize) {
            let tx = conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", i as i64 + 1)?;
            tx.commit()?;
        }
        Ok(Db {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub(crate) fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    // ------------------------------------------------------- collections

    pub fn collections(&self, owner: &Owner, kind: Kind) -> Result<Vec<Collection>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {COLLECTION_COLS} FROM collections
             WHERE owner_id = ?1 AND owner = ?2 AND kind = ?3 ORDER BY sort_order, id"
        ))?;
        let rows = st.query_map(
            params![owner.id, owner.address, kind.as_str()],
            row_collection,
        )?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn collection(&self, owner: &Owner, kind: Kind, slug: &str) -> Result<Option<Collection>> {
        Ok(self
            .conn()
            .query_row(
                &format!(
                    "SELECT {COLLECTION_COLS} FROM collections
                     WHERE owner_id = ?1 AND owner = ?2 AND kind = ?3 AND slug = ?4"
                ),
                params![owner.id, owner.address, kind.as_str(), slug],
                row_collection,
            )
            .optional()?)
    }

    pub fn collection_by_id(&self, id: i64) -> Result<Option<Collection>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {COLLECTION_COLS} FROM collections WHERE id = ?1"),
                [id],
                row_collection,
            )
            .optional()?)
    }

    pub fn create_collection(
        &self,
        owner: &Owner,
        kind: Kind,
        slug: &str,
        patch: &CollectionPatch,
    ) -> Result<Collection> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM collections WHERE owner_id = ?1",
            [owner.id],
            |r| r.get(0),
        )?;
        if count >= MAX_COLLECTIONS {
            return Err(DbError::Limit(format!(
                "an account may have at most {MAX_COLLECTIONS} calendars and address books"
            )));
        }
        let inserted = tx.execute(
            "INSERT INTO collections(owner_id, owner, kind, slug, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![owner.id, owner.address, kind.as_str(), slug, now()],
        );
        match inserted {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                return Err(DbError::Exists(slug.to_owned()));
            }
            Err(e) => return Err(e.into()),
        }
        let id = tx.last_insert_rowid();
        apply_patch(&tx, id, patch)?;
        tx.commit()?;
        drop(conn);
        self.collection_by_id(id)?
            .ok_or_else(|| DbError::NotFound(slug.to_owned()))
    }

    pub fn update_collection(&self, id: i64, patch: &CollectionPatch) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        apply_patch(&tx, id, patch)?;
        // Property changes count as a change for CTag watchers.
        tx.execute(
            "UPDATE collections SET revision = revision + 1 WHERE id = ?1",
            [id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_collection(&self, id: i64) -> Result<()> {
        let n = self
            .conn()
            .execute("DELETE FROM collections WHERE id = ?1", [id])?;
        if n == 0 {
            return Err(DbError::NotFound(format!("collection {id}")));
        }
        Ok(())
    }

    // ------------------------------------------------------- dead props

    pub fn props(&self, collection_id: i64) -> Result<Vec<(String, String, String)>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT ns, name, xml FROM props WHERE collection_id = ?1 ORDER BY ns, name",
        )?;
        let rows = st.query_map([collection_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Sets (`Some`) or removes (`None`) dead properties, all at once.
    pub fn set_props(
        &self,
        collection_id: i64,
        changes: &[(String, String, Option<String>)],
    ) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        for (ns, name, xml) in changes {
            match xml {
                Some(x) => {
                    if x.len() > MAX_PROP_SIZE {
                        return Err(DbError::Limit("a property value is too large".into()));
                    }
                    tx.execute(
                        "INSERT INTO props(collection_id, ns, name, xml) VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(collection_id, ns, name) DO UPDATE SET xml = ?4",
                        params![collection_id, ns, name, x],
                    )?;
                }
                None => {
                    tx.execute(
                        "DELETE FROM props WHERE collection_id = ?1 AND ns = ?2 AND name = ?3",
                        params![collection_id, ns, name],
                    )?;
                }
            }
        }
        let n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM props WHERE collection_id = ?1",
            [collection_id],
            |r| r.get(0),
        )?;
        if n > MAX_PROPS {
            return Err(DbError::Limit(
                "too many properties on this collection".into(),
            ));
        }
        tx.execute(
            "UPDATE collections SET revision = revision + 1 WHERE id = ?1",
            [collection_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    // ------------------------------------------------------- objects

    pub fn objects(&self, collection_id: i64) -> Result<Vec<Object>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {OBJECT_COLS} FROM objects WHERE collection_id = ?1 ORDER BY name"
        ))?;
        let rows = st.query_map([collection_id], row_object)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Goes through the objects whose data may hold every one of `words`
    /// (in lower case), newest first, until `each` returns false. It gets
    /// the object and when it first starts. Words the database can't
    /// compare reliably are left for `each` to check.
    pub(crate) fn find_objects(
        &self,
        collection_id: i64,
        words: &[String],
        mut each: impl FnMut(&Object, Option<i64>) -> bool,
    ) -> Result<()> {
        // LIKE ignores case for ASCII only, and commas and the like are
        // written with a backslash in the data.
        let args: Vec<String> = words
            .iter()
            .filter(|w| {
                w.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@.-+".contains(&b))
            })
            .map(|w| format!("%{w}%"))
            .collect();
        // Long lines are folded: a line break and a space in mid-word.
        let text = "replace(replace(data, char(13, 10, 32), ''), char(13, 10, 9), '')";
        let cond: String = (0..args.len())
            .map(|i| format!(" AND {text} LIKE ?{}", i + 2))
            .collect();
        let mut params: Vec<&dyn rusqlite::ToSql> = vec![&collection_id];
        for a in &args {
            params.push(a);
        }
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {OBJECT_COLS}, first_start FROM objects WHERE collection_id = ?1{cond}
             ORDER BY first_start DESC, id DESC"
        ))?;
        let mut rows = st.query(params.as_slice())?;
        while let Some(r) = rows.next()? {
            if !each(&row_object(r)?, r.get(10)?) {
                break;
            }
        }
        Ok(())
    }

    /// Objects that may overlap [start, end), by the stored bounds.
    pub fn objects_in_range(
        &self,
        collection_id: i64,
        start: i64,
        end: i64,
    ) -> Result<Vec<Object>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {OBJECT_COLS} FROM objects WHERE collection_id = ?1
             AND (first_start IS NULL OR first_start < ?3)
             AND (last_end IS NULL OR last_end >= ?2)
             ORDER BY name"
        ))?;
        let rows = st.query_map(params![collection_id, start, end], row_object)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn object(&self, collection_id: i64, name: &str) -> Result<Option<Object>> {
        Ok(self
            .conn()
            .query_row(
                &format!(
                    "SELECT {OBJECT_COLS} FROM objects WHERE collection_id = ?1 AND name = ?2"
                ),
                params![collection_id, name],
                row_object,
            )
            .optional()?)
    }

    pub fn object_by_uid(&self, collection_id: i64, uid: &str) -> Result<Option<Object>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {OBJECT_COLS} FROM objects WHERE collection_id = ?1 AND uid = ?2 LIMIT 1"),
                params![collection_id, uid],
                row_object,
            )
            .optional()?)
    }

    /// The objects of a collection without their data, which is left
    /// empty: enough for etags and listings.
    pub fn objects_meta(&self, collection_id: i64) -> Result<Vec<Object>> {
        let conn = self.conn();
        let cols = OBJECT_COLS.replace("data", "'' AS data");
        let mut st = conn.prepare(&format!(
            "SELECT {cols} FROM objects WHERE collection_id = ?1 ORDER BY name"
        ))?;
        let rows = st.query_map([collection_id], row_object)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Bytes of data an account stores in its own collections.
    pub fn used_bytes(&self, owner_id: i64) -> Result<i64> {
        Ok(self.conn().query_row(
            "SELECT COALESCE(SUM(o.size), 0) FROM objects o JOIN collections c ON c.id = o.collection_id
             WHERE c.owner_id = ?1",
            [owner_id],
            |r| r.get(0),
        )?)
    }

    /// Creates or replaces a resource. With `expect` set, the current
    /// etag must match (`Some("")` meaning: must not exist yet), checked
    /// in the same transaction as the write. Returns the new etag.
    pub fn put_object(
        &self,
        collection_id: i64,
        owner_id: i64,
        obj: &NewObject,
        expect: Option<&str>,
    ) -> Result<(String, bool)> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let current: Option<(i64, String, i64)> = tx
            .query_row(
                "SELECT id, etag, size FROM objects WHERE collection_id = ?1 AND name = ?2",
                params![collection_id, obj.name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match (expect, &current) {
            (Some(""), Some(_)) => return Err(DbError::Exists(obj.name.clone())),
            (Some(e), Some((_, etag, _))) if !e.is_empty() && e != etag && e != "*" => {
                return Err(DbError::Exists(obj.name.clone()));
            }
            (Some(e), None) if !e.is_empty() => return Err(DbError::NotFound(obj.name.clone())),
            _ => {}
        }
        let kind: String = tx.query_row(
            "SELECT kind FROM collections WHERE id = ?1",
            [collection_id],
            |r| r.get(0),
        )?;
        if kind != "inbox" {
            let clash: Option<String> = tx
                .query_row(
                    "SELECT name FROM objects WHERE collection_id = ?1 AND uid = ?2 AND name != ?3",
                    params![collection_id, obj.uid, obj.name],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(other) = clash {
                return Err(DbError::Exists(format!("uid:{other}")));
            }
        }
        let size = obj.data.len() as i64;
        let used: i64 = tx.query_row(
            "SELECT COALESCE(SUM(o.size), 0) FROM objects o JOIN collections c ON c.id = o.collection_id
             WHERE c.owner_id = ?1",
            [owner_id],
            |r| r.get(0),
        )?;
        let before = current.as_ref().map_or(0, |c| c.2);
        if used - before + size > MAX_ACCOUNT_BYTES {
            return Err(DbError::Limit("quota".into()));
        }
        let etag = etag_of(&obj.data);
        let t = now();
        let created = current.is_none();
        match current {
            Some((id, _, _)) => {
                tx.execute(
                    "UPDATE objects SET uid = ?2, etag = ?3, component = ?4, first_start = ?5,
                     last_end = ?6, data = ?7, size = ?8, schedule_tag = ?9, modified_at = ?10
                     WHERE id = ?1",
                    params![
                        id,
                        obj.uid,
                        etag,
                        obj.component,
                        obj.first_start,
                        obj.last_end,
                        obj.data,
                        size,
                        obj.schedule_tag,
                        t
                    ],
                )?;
            }
            None => {
                let n: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM objects WHERE collection_id = ?1",
                    [collection_id],
                    |r| r.get(0),
                )?;
                if n >= MAX_OBJECTS {
                    return Err(DbError::Limit(format!(
                        "a collection may hold at most {MAX_OBJECTS} items"
                    )));
                }
                tx.execute(
                    "INSERT INTO objects(collection_id, name, uid, etag, component, first_start,
                     last_end, data, size, schedule_tag, created_at, modified_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
                    params![
                        collection_id,
                        obj.name,
                        obj.uid,
                        etag,
                        obj.component,
                        obj.first_start,
                        obj.last_end,
                        obj.data,
                        size,
                        obj.schedule_tag,
                        t
                    ],
                )?;
            }
        }
        touch(&tx, collection_id, &obj.name, false)?;
        tx.commit()?;
        Ok((etag, created))
    }

    /// Deletes a resource, if its etag still matches `expect` when given.
    pub fn delete_object(
        &self,
        collection_id: i64,
        name: &str,
        expect: Option<&str>,
    ) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let etag: Option<String> = tx
            .query_row(
                "SELECT etag FROM objects WHERE collection_id = ?1 AND name = ?2",
                params![collection_id, name],
                |r| r.get(0),
            )
            .optional()?;
        let Some(etag) = etag else {
            return Err(DbError::NotFound(name.to_owned()));
        };
        if let Some(e) = expect
            && e != etag
            && e != "*"
        {
            return Err(DbError::Exists(name.to_owned()));
        }
        tx.execute(
            "DELETE FROM objects WHERE collection_id = ?1 AND name = ?2",
            params![collection_id, name],
        )?;
        touch(&tx, collection_id, name, true)?;
        tx.commit()?;
        Ok(())
    }

    /// What changed after revision `since`.
    pub fn changes_since(&self, collection_id: i64, since: i64) -> Result<Changes> {
        let conn = self.conn();
        let revision: i64 = conn.query_row(
            "SELECT revision FROM collections WHERE id = ?1",
            [collection_id],
            |r| r.get(0),
        )?;
        let mut st = conn.prepare(
            "SELECT name, deleted FROM changes WHERE collection_id = ?1 AND revision > ?2 ORDER BY revision",
        )?;
        let mut changed = Vec::new();
        let mut deleted = Vec::new();
        for row in st.query_map(params![collection_id, since], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?))
        })? {
            let (name, gone) = row?;
            if gone {
                deleted.push(name);
            } else {
                changed.push(name);
            }
        }
        Ok(Changes {
            changed,
            deleted,
            revision,
        })
    }

    // ------------------------------------------------------- shares

    pub fn shares(&self, collection_id: i64) -> Result<Vec<Share>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT collection_id, account_id, account, writable, created_at FROM shares
             WHERE collection_id = ?1 ORDER BY account",
        )?;
        let rows = st.query_map([collection_id], |r| {
            Ok(Share {
                collection_id: r.get(0)?,
                with: Owner {
                    id: r.get(1)?,
                    address: r.get(2)?,
                },
                writable: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Collections shared with an account, with whether it may write.
    pub fn shared_with(&self, who: &Owner, kind: Kind) -> Result<Vec<(Collection, bool)>> {
        let conn = self.conn();
        let cols = COLLECTION_COLS
            .split(", ")
            .map(|c| format!("c.{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut st = conn.prepare(&format!(
            "SELECT {cols}, s.writable FROM shares s JOIN collections c ON c.id = s.collection_id
             WHERE s.account_id = ?1 AND s.account = ?2 AND c.kind = ?3 ORDER BY c.id"
        ))?;
        let rows = st.query_map(params![who.id, who.address, kind.as_str()], |r| {
            Ok((row_collection(r)?, r.get::<_, bool>(15)?))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Whether `who` has a share of collection `id`, and if it may write.
    pub fn share_access(&self, id: i64, who: &Owner) -> Result<Option<bool>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT writable FROM shares WHERE collection_id = ?1 AND account_id = ?2 AND account = ?3",
                params![id, who.id, who.address],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_share(&self, collection_id: i64, with: &Owner, writable: bool) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM shares WHERE collection_id = ?1",
            [collection_id],
            |r| r.get(0),
        )?;
        if n >= MAX_SHARES {
            return Err(DbError::Limit(format!(
                "a collection may be shared with at most {MAX_SHARES} people"
            )));
        }
        tx.execute(
            "INSERT INTO shares(collection_id, account_id, account, writable, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(collection_id, account_id) DO UPDATE SET account = ?3, writable = ?4",
            params![collection_id, with.id, with.address, writable, now()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_share(&self, collection_id: i64, account_id: i64) -> Result<()> {
        let n = self.conn().execute(
            "DELETE FROM shares WHERE collection_id = ?1 AND account_id = ?2",
            params![collection_id, account_id],
        )?;
        if n == 0 {
            return Err(DbError::NotFound("share".into()));
        }
        Ok(())
    }

    /// Removes everything of accounts that no longer exist: collections
    /// and shares whose (id, address) pair isn't in `accounts`.
    pub fn sweep_owners(&self, accounts: &[Owner]) -> Result<usize> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS live(id INTEGER, address TEXT); DELETE FROM live;",
        )?;
        for a in accounts {
            tx.execute(
                "INSERT INTO live(id, address) VALUES (?1, ?2)",
                params![a.id, a.address],
            )?;
        }
        let n = tx.execute(
            "DELETE FROM collections WHERE NOT EXISTS
             (SELECT 1 FROM live WHERE live.id = collections.owner_id AND live.address = collections.owner)",
            [],
        )?;
        tx.execute(
            "DELETE FROM shares WHERE NOT EXISTS
             (SELECT 1 FROM live WHERE live.id = shares.account_id AND live.address = shares.account)",
            [],
        )?;
        tx.execute("DELETE FROM live", [])?;
        tx.commit()?;
        Ok(n)
    }
}

fn apply_patch(tx: &Transaction<'_>, id: i64, p: &CollectionPatch) -> Result<()> {
    if let Some(v) = &p.displayname {
        tx.execute(
            "UPDATE collections SET displayname = ?2 WHERE id = ?1",
            params![id, v],
        )?;
    }
    if let Some(v) = &p.description {
        tx.execute(
            "UPDATE collections SET description = ?2 WHERE id = ?1",
            params![id, v],
        )?;
    }
    if let Some(v) = &p.color {
        tx.execute(
            "UPDATE collections SET color = ?2 WHERE id = ?1",
            params![id, v],
        )?;
    }
    if let Some(v) = p.order {
        tx.execute(
            "UPDATE collections SET sort_order = ?2 WHERE id = ?1",
            params![id, v],
        )?;
    }
    if let Some(v) = &p.timezone {
        tx.execute(
            "UPDATE collections SET timezone = ?2 WHERE id = ?1",
            params![id, v],
        )?;
    }
    if let Some(v) = &p.components {
        tx.execute(
            "UPDATE collections SET components = ?2 WHERE id = ?1",
            params![id, v.join(",")],
        )?;
    }
    if let Some(v) = p.transparent {
        tx.execute(
            "UPDATE collections SET transparent = ?2 WHERE id = ?1",
            params![id, v],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ana() -> Owner {
        Owner {
            id: 1,
            address: "ana@example.com".into(),
        }
    }

    fn obj(name: &str, uid: &str, data: &str) -> NewObject {
        NewObject {
            name: name.into(),
            uid: uid.into(),
            component: "VEVENT".into(),
            data: data.into(),
            ..Default::default()
        }
    }

    #[test]
    fn collections_objects_and_sync() {
        let db = Db::memory().unwrap();
        let c = db
            .create_collection(
                &ana(),
                Kind::Calendar,
                "work",
                &CollectionPatch {
                    displayname: Some("Work".into()),
                    components: Some(vec!["VEVENT".into()]),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(c.displayname, "Work");
        assert_eq!(c.components, ["VEVENT"]);
        assert!(matches!(
            db.create_collection(&ana(), Kind::Calendar, "work", &CollectionPatch::default()),
            Err(DbError::Exists(_))
        ));
        let other = Owner {
            id: 1,
            address: "someone-else@example.com".into(),
        };
        assert!(
            db.collection(&other, Kind::Calendar, "work")
                .unwrap()
                .is_none()
        );

        let (e1, created) = db
            .put_object(c.id, 1, &obj("a.ics", "a", "A"), Some(""))
            .unwrap();
        assert!(created);
        assert!(matches!(
            db.put_object(c.id, 1, &obj("a.ics", "a", "A2"), Some("")),
            Err(DbError::Exists(_))
        ));
        assert!(matches!(
            db.put_object(c.id, 1, &obj("a.ics", "a", "A2"), Some("\"nope\"")),
            Err(DbError::Exists(_))
        ));
        let (e2, created) = db
            .put_object(c.id, 1, &obj("a.ics", "a", "A2"), Some(&e1))
            .unwrap();
        assert!(!created);
        assert_ne!(e1, e2);
        // Same UID under another name.
        assert!(
            matches!(db.put_object(c.id, 1, &obj("b.ics", "a", "B"), None), Err(DbError::Exists(n)) if n == "uid:a.ics")
        );
        db.put_object(c.id, 1, &obj("b.ics", "b", "B"), None)
            .unwrap();
        let rev = db.collection_by_id(c.id).unwrap().unwrap().revision;
        db.delete_object(c.id, "a.ics", None).unwrap();
        let ch = db.changes_since(c.id, rev).unwrap();
        assert_eq!(ch.deleted, ["a.ics"]);
        assert!(ch.changed.is_empty());
        let ch = db.changes_since(c.id, 0).unwrap();
        assert_eq!(ch.changed, ["b.ics"]);
        assert_eq!(db.used_bytes(1).unwrap(), 1);
        assert!(matches!(
            db.delete_object(c.id, "a.ics", None),
            Err(DbError::NotFound(_))
        ));
    }

    #[test]
    fn props_shares_and_sweep() {
        let db = Db::memory().unwrap();
        let c = db
            .create_collection(
                &ana(),
                Kind::AddressBook,
                "default",
                &CollectionPatch::default(),
            )
            .unwrap();
        db.set_props(
            c.id,
            &[(
                "urn:x".into(),
                "a".into(),
                Some("<x:a xmlns:x=\"urn:x\"/>".into()),
            )],
        )
        .unwrap();
        assert_eq!(db.props(c.id).unwrap().len(), 1);
        db.set_props(c.id, &[("urn:x".into(), "a".into(), None)])
            .unwrap();
        assert!(db.props(c.id).unwrap().is_empty());
        let mihai = Owner {
            id: 2,
            address: "mihai@example.com".into(),
        };
        db.set_share(c.id, &mihai, false).unwrap();
        assert_eq!(db.share_access(c.id, &mihai).unwrap(), Some(false));
        assert_eq!(db.shared_with(&mihai, Kind::AddressBook).unwrap().len(), 1);
        assert!(db.shared_with(&mihai, Kind::Calendar).unwrap().is_empty());
        // Mihai's account is gone: the share goes; Ana's data stays.
        db.sweep_owners(&[ana()]).unwrap();
        assert!(db.shares(c.id).unwrap().is_empty());
        assert!(db.collection_by_id(c.id).unwrap().is_some());
        db.sweep_owners(&[]).unwrap();
        assert!(db.collection_by_id(c.id).unwrap().is_none());
    }
}

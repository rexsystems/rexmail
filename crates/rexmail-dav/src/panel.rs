//! What the web panel shows and changes: a person's calendars and address
//! books, and whom they are shared with. The panel checks who is signed
//! in; every call here is scoped to that account.

use crate::{
    Dav,
    db::{Collection, CollectionPatch, DbError, Kind, Owner},
    paths,
};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum PanelError {
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Internal(String),
}

impl From<DbError> for PanelError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::NotFound(m) => PanelError::NotFound(m),
            DbError::Exists(m) => PanelError::Invalid(format!("{m} already exists")),
            DbError::Limit(m) => PanelError::Invalid(m),
            e => PanelError::Internal(e.to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ShareInfo {
    pub account_id: i64,
    pub address: String,
    pub writable: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CollectionInfo {
    pub id: i64,
    /// `calendar` or `addressbook`.
    pub kind: &'static str,
    pub name: String,
    pub description: String,
    pub color: String,
    pub components: Vec<String>,
    pub items: usize,
    /// The path to add in a CalDAV or CardDAV app.
    pub path: String,
    /// The owner, when someone else shared it with you.
    pub shared_by: Option<String>,
    /// Whether you may change its items.
    pub writable: bool,
    /// Whom you shared it with (your own collections only).
    pub shares: Vec<ShareInfo>,
}

pub fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::AddressBook => "addressbook",
        _ => "calendar",
    }
}

fn parse_kind(s: &str) -> Result<Kind, PanelError> {
    match s {
        "calendar" => Ok(Kind::Calendar),
        "addressbook" => Ok(Kind::AddressBook),
        _ => Err(PanelError::Invalid(
            "kind must be calendar or addressbook".into(),
        )),
    }
}

fn check_name(name: &str) -> Result<String, PanelError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
        return Err(PanelError::Invalid(
            "give it a name of up to 200 characters".into(),
        ));
    }
    Ok(name.to_owned())
}

fn check_color(c: &str) -> Result<String, PanelError> {
    let c = c.trim();
    let ok = c.is_empty()
        || (c.starts_with('#')
            && matches!(c.len(), 7 | 9)
            && c[1..].chars().all(|x| x.is_ascii_hexdigit()));
    if !ok {
        return Err(PanelError::Invalid("colors look like #3b82f6".into()));
    }
    Ok(c.to_owned())
}

impl Dav {
    fn info(
        &self,
        me: &Owner,
        c: &Collection,
        shared: Option<bool>,
    ) -> Result<CollectionInfo, PanelError> {
        let slug = match shared {
            Some(_) => paths::shared_slug(c.id),
            None => c.slug.clone(),
        };
        let shares = if shared.is_none() {
            self.db
                .shares(c.id)?
                .into_iter()
                .map(|s| ShareInfo {
                    account_id: s.with.id,
                    address: s.with.address,
                    writable: s.writable,
                    created_at: s.created_at,
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(CollectionInfo {
            id: c.id,
            kind: kind_name(c.kind),
            name: if c.displayname.is_empty() {
                c.slug.clone()
            } else {
                c.displayname.clone()
            },
            description: c.description.clone(),
            color: c.color.clone(),
            components: c.components.clone(),
            items: self.db.objects_meta(c.id)?.len(),
            path: paths::collection(c.kind, &me.address, &slug),
            shared_by: shared.map(|_| c.owner.address.clone()),
            writable: shared.unwrap_or(true),
            shares,
        })
    }

    /// Every calendar and address book an account has or was given.
    pub fn panel_list(&self, me: &Owner) -> Result<Vec<CollectionInfo>, PanelError> {
        self.provision(me)?;
        let mut out = Vec::new();
        for kind in [Kind::Calendar, Kind::AddressBook] {
            for c in self.db.collections(me, kind)? {
                out.push(self.info(me, &c, None)?);
            }
            for (c, writable) in self.db.shared_with(me, kind)? {
                out.push(self.info(me, &c, Some(writable))?);
            }
        }
        Ok(out)
    }

    fn own(&self, me: &Owner, id: i64) -> Result<Collection, PanelError> {
        match self.db.collection_by_id(id)? {
            Some(c) if c.owner == *me && c.kind != Kind::Inbox => Ok(c),
            _ => Err(PanelError::NotFound("calendar or address book".into())),
        }
    }

    pub fn panel_create(
        &self,
        me: &Owner,
        kind: &str,
        name: &str,
        color: &str,
    ) -> Result<CollectionInfo, PanelError> {
        let kind = parse_kind(kind)?;
        let name = check_name(name)?;
        let color = check_color(color)?;
        self.provision(me)?;
        // A slug from the name, made unique.
        let base: String = name
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .split('-')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        let base = if base.is_empty() || !paths::valid_slug(&base) {
            "list".to_owned()
        } else {
            base.chars().take(40).collect()
        };
        let patch = CollectionPatch {
            displayname: Some(name),
            color: if kind == Kind::Calendar {
                Some(color)
            } else {
                None
            },
            components: if kind == Kind::Calendar {
                Some(vec!["VEVENT".into(), "VTODO".into()])
            } else {
                None
            },
            ..Default::default()
        };
        for n in 0..100 {
            let slug = if n == 0 {
                base.clone()
            } else {
                format!("{base}-{n}")
            };
            match self.db.create_collection(me, kind, &slug, &patch) {
                Ok(c) => return self.info(me, &c, None),
                Err(DbError::Exists(_)) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(PanelError::Invalid("pick another name".into()))
    }

    pub fn panel_update(
        &self,
        me: &Owner,
        id: i64,
        name: Option<&str>,
        color: Option<&str>,
        description: Option<&str>,
    ) -> Result<CollectionInfo, PanelError> {
        let c = self.own(me, id)?;
        let description = match description {
            Some(d) if d.chars().count() > 2000 => {
                return Err(PanelError::Invalid("the description is too long".into()));
            }
            d => d.map(|d| d.trim().to_owned()),
        };
        let patch = CollectionPatch {
            displayname: name.map(check_name).transpose()?,
            color: color.map(check_color).transpose()?,
            description,
            ..Default::default()
        };
        self.db.update_collection(c.id, &patch)?;
        let c = self.own(me, id)?;
        self.info(me, &c, None)
    }

    pub fn panel_delete(&self, me: &Owner, id: i64) -> Result<(), PanelError> {
        let c = self.own(me, id)?;
        self.db.delete_collection(c.id)?;
        Ok(())
    }

    /// Shares one of your collections with another account on this server.
    pub fn panel_share(
        &self,
        me: &Owner,
        id: i64,
        with: &str,
        writable: bool,
    ) -> Result<CollectionInfo, PanelError> {
        let c = self.own(me, id)?;
        let not_found =
            || PanelError::Invalid(format!("there's no account {} on this server", with.trim()));
        let target = self
            .store
            .resolve_recipient(with)
            .map_err(|e| PanelError::Internal(e.to_string()))?
            .ok_or_else(not_found)?;
        let info = self
            .store
            .account_info(target)
            .map_err(|e| PanelError::Internal(e.to_string()))?
            .ok_or_else(not_found)?;
        if info.id == me.id {
            return Err(PanelError::Invalid("that's you".into()));
        }
        let who = Owner {
            id: info.id,
            address: info.address,
        };
        self.db.set_share(c.id, &who, writable)?;
        self.info(me, &c, None)
    }

    pub fn panel_unshare(
        &self,
        me: &Owner,
        id: i64,
        account_id: i64,
    ) -> Result<CollectionInfo, PanelError> {
        let c = self.own(me, id)?;
        self.db.delete_share(c.id, account_id)?;
        self.info(me, &c, None)
    }

    /// Removes a collection someone shared with you from your own list.
    pub fn panel_leave(&self, me: &Owner, id: i64) -> Result<(), PanelError> {
        if self.db.share_access(id, me)?.is_none() {
            return Err(PanelError::NotFound(
                "shared calendar or address book".into(),
            ));
        }
        self.db.delete_share(id, me.id)?;
        Ok(())
    }
}

//! The WebDAV methods: OPTIONS, PROPFIND, PROPPATCH, MKCOL, MKCALENDAR,
//! GET, HEAD, PUT, DELETE, COPY, MOVE and POST (for the scheduling outbox).
//! REPORT is in `report`.

use crate::{
    Dav, MAX_RESOURCE, User,
    calendar::{CalendarObject, Invalid},
    db::{self, Collection, CollectionPatch, DbError, Kind, NewObject, Object},
    internal, paths,
    paths::Target as Path,
    props::{self, Target},
    report, sched, text,
    time::Zones,
    vcard::Card,
    vobject::{self, Component},
    xml::{self, CALDAV, CARDDAV, CS, DAV, Element, ICAL, Name, Writer},
};
use axum::{
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::sync::Arc;

/// Everything a method needs about its request.
pub(crate) struct Ctx {
    pub dav: Arc<Dav>,
    pub user: User,
    pub headers: HeaderMap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    Owner,
    /// Shared with the user, who may change items.
    Write,
    /// Shared with the user, read only.
    Read,
}

/// A collection as the signed-in user reaches it.
#[derive(Debug, Clone)]
pub(crate) struct Coll {
    pub c: Collection,
    pub access: Access,
    /// Its href in the user's home.
    pub href: String,
}

impl Coll {
    pub fn writable(&self) -> bool {
        self.access != Access::Read && self.c.kind != Kind::Inbox
    }
}

pub(crate) enum Resolved {
    Root,
    Principals,
    Principal,
    Home(Kind),
    Outbox,
    Collection(Coll),
    /// A collection name with nothing there yet.
    NoCollection(Kind, String),
    Object(Coll, String, Option<Object>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Depth {
    Zero,
    One,
    Infinity,
}

impl Ctx {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn depth(&self, default: Depth) -> Depth {
        match self.header("depth").map(str::trim) {
            Some("0") => Depth::Zero,
            Some("1") => Depth::One,
            Some(d) if d.eq_ignore_ascii_case("infinity") => Depth::Infinity,
            _ => default,
        }
    }

    /// The user's own address and aliases.
    pub fn addresses(&self) -> Vec<String> {
        let me = self.user.owner.address.clone();
        let mut v = vec![me.clone()];
        if let Ok(aliases) = self.dav.store.aliases() {
            v.extend(
                aliases
                    .into_iter()
                    .filter(|a| a.target == me)
                    .map(|a| a.address),
            );
        }
        v
    }

    /// The calendar new invitations go to: `default`, else the first.
    pub fn default_calendar(&self) -> Option<Collection> {
        default_calendar(&self.dav, &self.user.owner)
    }

    pub fn me(&self) -> &str {
        &self.user.owner.address
    }
}

pub(crate) fn default_calendar(dav: &Dav, owner: &db::Owner) -> Option<Collection> {
    let cals = dav.db.collections(owner, Kind::Calendar).ok()?;
    let takes_events =
        |c: &&Collection| c.components.is_empty() || c.components.iter().any(|x| x == "VEVENT");
    cals.iter()
        .filter(takes_events)
        .find(|c| c.slug == "default")
        .or_else(|| cals.iter().find(takes_events))
        .cloned()
}

/// The time zone of a calendar, as a VCALENDAR, for floating times.
pub(crate) fn collection_zone(c: &Collection) -> Option<Component> {
    if c.timezone.is_empty() {
        return None;
    }
    vobject::parse(&c.timezone).ok()?.into_iter().next()
}

// ------------------------------------------------------------ answers

pub(crate) fn status(code: StatusCode) -> Response {
    code.into_response()
}

pub(crate) fn xml_response(code: StatusCode, body: String) -> Response {
    let mut res = (code, body).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    res
}

pub(crate) fn multistatus(body: String) -> Response {
    xml_response(StatusCode::MULTI_STATUS, body)
}

/// An error with a precondition element (RFC 4918 section 16).
pub(crate) fn dav_error(code: StatusCode, ns: &str, name: &str) -> Response {
    let mut w = Writer::new();
    w.open(DAV, "error").empty(ns, name);
    xml_response(code, w.finish())
}

fn dav_error_href(code: StatusCode, ns: &str, name: &str, href: &str) -> Response {
    let mut w = Writer::new();
    w.open(DAV, "error").open(ns, name).href(href);
    xml_response(code, w.finish())
}

pub(crate) fn status_line(code: StatusCode) -> String {
    format!(
        "HTTP/1.1 {} {}",
        code.as_u16(),
        code.canonical_reason().unwrap_or("")
    )
}

fn not_found() -> Response {
    text(StatusCode::NOT_FOUND, "nothing here")
}

fn forbidden(msg: &str) -> Response {
    text(StatusCode::FORBIDDEN, msg)
}

fn need_privileges() -> Response {
    dav_error(StatusCode::FORBIDDEN, DAV, "need-privileges")
}

pub(crate) fn db_error(e: DbError) -> Response {
    match e {
        DbError::NotFound(_) => not_found(),
        DbError::Exists(_) => status(StatusCode::PRECONDITION_FAILED),
        DbError::Limit(m) if m == "quota" => {
            dav_error(StatusCode::INSUFFICIENT_STORAGE, DAV, "quota-not-exceeded")
        }
        DbError::Limit(m) => text(StatusCode::FORBIDDEN, &m),
        e => internal(e),
    }
}

/// Parses a request body, if there is one.
pub(crate) fn parse_body(body: &[u8]) -> Result<Option<Element>, Response> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let s = std::str::from_utf8(body)
        .map_err(|_| text(StatusCode::BAD_REQUEST, "the body isn't UTF-8"))?;
    xml::parse(s)
        .map(Some)
        .map_err(|e| text(StatusCode::BAD_REQUEST, &e.to_string()))
}

// ------------------------------------------------------------ resolving

fn lookup(ctx: &Ctx, kind: Kind, slug: &str) -> Result<Option<Coll>, Response> {
    let me = &ctx.user.owner;
    let href = paths::collection(kind, &me.address, slug);
    if kind == Kind::Calendar && slug == "inbox" {
        let c = ctx
            .dav
            .db
            .collection(me, Kind::Inbox, "inbox")
            .map_err(internal)?;
        return Ok(c.map(|c| Coll {
            c,
            access: Access::Owner,
            href,
        }));
    }
    if let Some(id) = paths::parse_shared_slug(slug) {
        let Some(writable) = ctx.dav.db.share_access(id, me).map_err(internal)? else {
            return Ok(None);
        };
        let c = ctx.dav.db.collection_by_id(id).map_err(internal)?;
        return Ok(c.filter(|c| c.kind == kind).map(|c| Coll {
            c,
            access: if writable {
                Access::Write
            } else {
                Access::Read
            },
            href,
        }));
    }
    let c = ctx.dav.db.collection(me, kind, slug).map_err(internal)?;
    Ok(c.map(|c| Coll {
        c,
        access: Access::Owner,
        href,
    }))
}

pub(crate) fn resolve(ctx: &Ctx, target: &Path) -> Result<Resolved, Response> {
    let me = ctx.me();
    let mine = |a: &str| if a == me { Ok(()) } else { Err(not_found()) };
    Ok(match target {
        Path::Root => Resolved::Root,
        Path::Principals => Resolved::Principals,
        Path::Principal(a) => {
            mine(a)?;
            Resolved::Principal
        }
        Path::Home(k, a) => {
            mine(a)?;
            Resolved::Home(*k)
        }
        Path::Outbox(a) => {
            mine(a)?;
            Resolved::Outbox
        }
        Path::Collection(k, a, slug) => {
            mine(a)?;
            match lookup(ctx, *k, slug)? {
                Some(c) => Resolved::Collection(c),
                None => Resolved::NoCollection(*k, slug.clone()),
            }
        }
        Path::Object(k, a, slug, name) => {
            mine(a)?;
            let Some(c) = lookup(ctx, *k, slug)? else {
                return Err(not_found());
            };
            let o = ctx.dav.db.object(c.c.id, name).map_err(internal)?;
            Resolved::Object(c, name.clone(), o)
        }
    })
}

/// Resolves an href from a request body to an object in `coll`.
pub(crate) fn object_by_href(ctx: &Ctx, coll: &Coll, href: &str) -> Option<Object> {
    let path = paths::href_path(href);
    match paths::parse(&path)? {
        Path::Object(k, a, slug, name) if a == ctx.me() && k == coll.c.kind => {
            let same = lookup(ctx, k, &slug).ok()??;
            if same.c.id != coll.c.id {
                return None;
            }
            ctx.dav.db.object(coll.c.id, &name).ok()?
        }
        _ => None,
    }
}

// ------------------------------------------------------------ dispatch

pub(crate) fn dispatch(ctx: &Ctx, method: &Method, path: &str, body: &[u8]) -> Response {
    let Some(target) = paths::parse(path) else {
        return not_found();
    };
    match method.as_str() {
        "PROPFIND" => propfind(ctx, &target, body),
        "PROPPATCH" => proppatch(ctx, &target, body),
        "MKCOL" => mkcol(ctx, &target, body, false),
        "MKCALENDAR" => mkcol(ctx, &target, body, true),
        "GET" => get(ctx, &target, false),
        "HEAD" => get(ctx, &target, true),
        "PUT" => put(ctx, &target, body),
        "DELETE" => delete(ctx, &target),
        "COPY" => copy_move(ctx, &target, false),
        "MOVE" => copy_move(ctx, &target, true),
        "REPORT" => report::report(ctx, &target, body),
        "POST" => post(ctx, &target, body),
        "ACL" => dav_error(StatusCode::FORBIDDEN, DAV, "no-ace-conflict"),
        _ => {
            let mut r = status(StatusCode::METHOD_NOT_ALLOWED);
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static(ALLOW));
            r
        }
    }
}

const ALLOW: &str = "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MKCALENDAR, REPORT, COPY, MOVE, POST";

pub(crate) fn options() -> Response {
    let mut r = status(StatusCode::OK);
    let h = r.headers_mut();
    h.insert(header::ALLOW, HeaderValue::from_static(ALLOW));
    h.insert("dav", HeaderValue::from_static(crate::DAV_HEADER));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    r
}

// ------------------------------------------------------------ PROPFIND

/// What a PROPFIND or REPORT asks to see.
pub(crate) enum PropReq {
    All(Vec<Element>),
    Names,
    Some(Vec<Element>),
}

impl PropReq {
    /// Reads `prop`, `allprop` or `propname` from a request element.
    pub fn from_parent(el: Option<&Element>) -> PropReq {
        let Some(el) = el else {
            return PropReq::All(Vec::new());
        };
        if let Some(p) = el.child(DAV, "prop") {
            return PropReq::Some(p.children.clone());
        }
        if el.child(DAV, "propname").is_some() {
            return PropReq::Names;
        }
        let include = el
            .child(DAV, "include")
            .map(|i| i.children.clone())
            .unwrap_or_default();
        PropReq::All(include)
    }
}

/// Writes one `response` element for a resource.
pub(crate) fn prop_response(ctx: &Ctx, w: &mut Writer, href: &str, t: &Target<'_>, req: &PropReq) {
    let dead: Vec<(String, String, String)> = match t {
        Target::Collection(c) => ctx.dav.db.props(c.c.id).unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut found = Writer::fragment();
    let mut missing = Writer::fragment();
    let live = props::names(t);
    let ask = |el: &Element, found: &mut Writer, missing: &mut Writer| {
        if props::write(ctx, t, el, found) {
            return;
        }
        if let Some((_, _, xml)) = dead.iter().find(|(ns, n, _)| *ns == el.ns && *n == el.name) {
            found.raw(xml);
            return;
        }
        missing.empty(&el.ns, &el.name);
    };
    match req {
        PropReq::Some(list) => {
            for el in list {
                ask(el, &mut found, &mut missing);
            }
        }
        PropReq::All(include) => {
            for n in &live {
                let el = Element::new(&n.ns, &n.name);
                let mut sink = Writer::fragment();
                ask(&el, &mut found, &mut sink);
            }
            for (_, _, xml) in &dead {
                found.raw(xml);
            }
            for el in include {
                if !live.iter().any(|n| n.is(&el.ns, &el.name)) {
                    ask(el, &mut found, &mut missing);
                }
            }
        }
        PropReq::Names => {
            for n in &live {
                found.empty(&n.ns, &n.name);
            }
            for (ns, n, _) in &dead {
                found.empty(ns, n);
            }
        }
    }
    w.open(DAV, "response").href(href);
    for (part, code) in [(found, StatusCode::OK), (missing, StatusCode::NOT_FOUND)] {
        if part.is_empty() {
            continue;
        }
        w.open(DAV, "propstat")
            .open(DAV, "prop")
            .raw(&part.finish())
            .close()
            .text_el(DAV, "status", &status_line(code))
            .close();
    }
    if matches!(req, PropReq::Some(l) if l.is_empty()) {
        w.open(DAV, "propstat")
            .empty(DAV, "prop")
            .text_el(DAV, "status", &status_line(StatusCode::OK))
            .close();
    }
    w.close();
}

/// The collections in a home, as the user sees them.
pub(crate) fn home_children(ctx: &Ctx, kind: Kind) -> Result<Vec<Coll>, Response> {
    let me = &ctx.user.owner;
    let mut out: Vec<Coll> = ctx
        .dav
        .db
        .collections(me, kind)
        .map_err(internal)?
        .into_iter()
        .map(|c| Coll {
            href: paths::collection(kind, &me.address, &c.slug),
            c,
            access: Access::Owner,
        })
        .collect();
    for (c, writable) in ctx.dav.db.shared_with(me, kind).map_err(internal)? {
        out.push(Coll {
            href: paths::collection(kind, &me.address, &paths::shared_slug(c.id)),
            c,
            access: if writable {
                Access::Write
            } else {
                Access::Read
            },
        });
    }
    if kind == Kind::Calendar
        && let Some(c) = ctx
            .dav
            .db
            .collection(me, Kind::Inbox, "inbox")
            .map_err(internal)?
    {
        out.push(Coll {
            href: paths::collection(Kind::Calendar, &me.address, "inbox"),
            c,
            access: Access::Owner,
        });
    }
    Ok(out)
}

fn needs_data(req: &PropReq) -> bool {
    match req {
        PropReq::Some(l) => l
            .iter()
            .any(|e| e.is(CALDAV, "calendar-data") || e.is(CARDDAV, "address-data")),
        _ => false,
    }
}

fn propfind(ctx: &Ctx, target: &Path, body: &[u8]) -> Response {
    let depth = ctx.depth(Depth::Zero);
    if depth == Depth::Infinity {
        return dav_error(StatusCode::FORBIDDEN, DAV, "propfind-finite-depth");
    }
    let root = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if let Some(r) = &root
        && !r.is(DAV, "propfind")
    {
        return text(StatusCode::BAD_REQUEST, "expected a propfind element");
    }
    let req = PropReq::from_parent(root.as_ref());
    let resolved = match resolve(ctx, target) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let me = ctx.me().to_owned();
    let mut w = Writer::new();
    w.open(DAV, "multistatus");
    match resolved {
        Resolved::Root => {
            prop_response(
                ctx,
                &mut w,
                &format!("{}/", crate::BASE),
                &Target::Root,
                &req,
            );
            if depth == Depth::One {
                prop_response(
                    ctx,
                    &mut w,
                    &format!("{}/principals/", crate::BASE),
                    &Target::Principals,
                    &req,
                );
                prop_response(
                    ctx,
                    &mut w,
                    &paths::home(Kind::Calendar, &me),
                    &Target::Home(Kind::Calendar),
                    &req,
                );
                prop_response(
                    ctx,
                    &mut w,
                    &paths::home(Kind::AddressBook, &me),
                    &Target::Home(Kind::AddressBook),
                    &req,
                );
            }
        }
        Resolved::Principals => {
            prop_response(
                ctx,
                &mut w,
                &format!("{}/principals/", crate::BASE),
                &Target::Principals,
                &req,
            );
            if depth == Depth::One {
                prop_response(
                    ctx,
                    &mut w,
                    &paths::principal(&me),
                    &Target::Principal,
                    &req,
                );
            }
        }
        Resolved::Principal => {
            prop_response(
                ctx,
                &mut w,
                &paths::principal(&me),
                &Target::Principal,
                &req,
            );
        }
        Resolved::Outbox => {
            prop_response(ctx, &mut w, &paths::outbox(&me), &Target::Outbox, &req);
        }
        Resolved::Home(kind) => {
            prop_response(
                ctx,
                &mut w,
                &paths::home(kind, &me),
                &Target::Home(kind),
                &req,
            );
            if depth == Depth::One {
                let children = match home_children(ctx, kind) {
                    Ok(c) => c,
                    Err(e) => return e,
                };
                for c in &children {
                    prop_response(ctx, &mut w, &c.href, &Target::Collection(c), &req);
                }
                if kind == Kind::Calendar {
                    prop_response(ctx, &mut w, &paths::outbox(&me), &Target::Outbox, &req);
                }
            }
        }
        Resolved::Collection(c) => {
            prop_response(ctx, &mut w, &c.href, &Target::Collection(&c), &req);
            if depth == Depth::One {
                let objects = if needs_data(&req) {
                    ctx.dav.db.objects(c.c.id)
                } else {
                    ctx.dav.db.objects_meta(c.c.id)
                };
                let objects = match objects {
                    Ok(o) => o,
                    Err(e) => return internal(e),
                };
                for o in &objects {
                    prop_response(
                        ctx,
                        &mut w,
                        &paths::object(&c.href, &o.name),
                        &Target::Object(&c, o),
                        &req,
                    );
                }
            }
        }
        Resolved::Object(c, _, Some(o)) => {
            prop_response(
                ctx,
                &mut w,
                &paths::object(&c.href, &o.name),
                &Target::Object(&c, &o),
                &req,
            );
        }
        Resolved::Object(_, _, None) | Resolved::NoCollection(..) => return not_found(),
    }
    multistatus(w.finish())
}

// ------------------------------------------------------------ PROPPATCH

/// A change asked for one property.
enum Change {
    Live(CollectionPatch),
    Dead(String, String, Option<String>),
}

/// Reads one property of a PROPPATCH, MKCOL or MKCALENDAR into a change
/// of the collection, or says why it can't be set.
fn property_change(
    kind: Kind,
    el: &Element,
    remove: bool,
    creating: bool,
) -> Result<Change, StatusCode> {
    let mut p = CollectionPatch::default();
    let text = || {
        if remove {
            String::new()
        } else {
            el.all_text().trim().to_owned()
        }
    };
    let limit = |s: String, n: usize| -> Result<String, StatusCode> {
        if s.chars().count() > n {
            Err(StatusCode::CONFLICT)
        } else {
            Ok(s)
        }
    };
    match (el.ns.as_str(), el.name.as_str()) {
        (DAV, "displayname") => p.displayname = Some(limit(text(), 200)?),
        (CALDAV, "calendar-description") if kind == Kind::Calendar => {
            p.description = Some(limit(text(), 2000)?)
        }
        (CARDDAV, "addressbook-description") if kind == Kind::AddressBook => {
            p.description = Some(limit(text(), 2000)?)
        }
        (ICAL, "calendar-color") if kind == Kind::Calendar => {
            let c = text();
            let ok = c.is_empty()
                || (c.starts_with('#')
                    && c.len() <= 9
                    && c[1..].chars().all(|x| x.is_ascii_hexdigit()));
            if !ok {
                return Err(StatusCode::CONFLICT);
            }
            p.color = Some(c);
        }
        (ICAL, "calendar-order") if kind == Kind::Calendar => {
            p.order = Some(if remove {
                0
            } else {
                text().parse().map_err(|_| StatusCode::CONFLICT)?
            })
        }
        (CALDAV, "calendar-timezone") if kind == Kind::Calendar => {
            let tz = text();
            if !tz.is_empty() {
                let ok = vobject::parse(&tz).ok().is_some_and(|c| {
                    c.len() == 1
                        && c[0].name == "VCALENDAR"
                        && c[0].comps_named("VTIMEZONE").count() == 1
                });
                if !ok || tz.len() > 64 * 1024 {
                    return Err(StatusCode::CONFLICT);
                }
            }
            p.timezone = Some(tz);
        }
        (CALDAV, "schedule-calendar-transp") if kind == Kind::Calendar => {
            p.transparent = Some(!remove && el.child(CALDAV, "transparent").is_some());
        }
        (CALDAV, "supported-calendar-component-set") if kind == Kind::Calendar => {
            if !creating {
                return Err(StatusCode::FORBIDDEN);
            }
            let comps: Vec<String> = el
                .children_named(CALDAV, "comp")
                .filter_map(|c| c.attr("name"))
                .map(|n| n.to_ascii_uppercase())
                .filter(|n| matches!(n.as_str(), "VEVENT" | "VTODO" | "VJOURNAL" | "VFREEBUSY"))
                .collect();
            if comps.is_empty() {
                return Err(StatusCode::CONFLICT);
            }
            p.components = Some(comps);
        }
        (DAV, "resourcetype") if creating => return Ok(Change::Live(p)),
        // Live properties nobody may set.
        (DAV, _) | (CALDAV, _) | (CARDDAV, _) | (CS, "getctag") => {
            return Err(StatusCode::FORBIDDEN);
        }
        (ns, name) => {
            let xml = if remove { None } else { Some(el.to_xml()) };
            if xml.as_ref().is_some_and(|x| x.len() > db::MAX_PROP_SIZE) {
                return Err(StatusCode::INSUFFICIENT_STORAGE);
            }
            return Ok(Change::Dead(ns.to_owned(), name.to_owned(), xml));
        }
    }
    Ok(Change::Live(p))
}

fn merge_patch(into: &mut CollectionPatch, p: CollectionPatch) {
    into.displayname = p.displayname.or(into.displayname.take());
    into.description = p.description.or(into.description.take());
    into.color = p.color.or(into.color.take());
    into.order = p.order.or(into.order);
    into.timezone = p.timezone.or(into.timezone.take());
    into.components = p.components.or(into.components.take());
    into.transparent = p.transparent.or(into.transparent);
}

/// Reads every set and remove of a propertyupdate (or the set of a mkcol)
/// into one patch, or the status of each property when any fails.
#[allow(clippy::type_complexity)]
fn collect_changes(
    kind: Kind,
    update: &Element,
    creating: bool,
) -> (
    CollectionPatch,
    Vec<(String, String, Option<String>)>,
    Vec<(Name, StatusCode)>,
) {
    let mut patch = CollectionPatch::default();
    let mut dead = Vec::new();
    let mut statuses = Vec::new();
    for op in &update.children {
        let remove = op.is(DAV, "remove");
        if !remove && !op.is(DAV, "set") {
            continue;
        }
        for prop in op.children_named(DAV, "prop") {
            for el in &prop.children {
                let code = match property_change(kind, el, remove, creating) {
                    Ok(Change::Live(p)) => {
                        merge_patch(&mut patch, p);
                        StatusCode::OK
                    }
                    Ok(Change::Dead(ns, n, x)) => {
                        dead.push((ns, n, x));
                        StatusCode::OK
                    }
                    Err(code) => code,
                };
                statuses.push((el.qname(), code));
            }
        }
    }
    (patch, dead, statuses)
}

/// The multistatus answer of a PROPPATCH: when one failed, the others
/// are 424 Failed Dependency.
fn proppatch_answer(href: &str, statuses: &[(Name, StatusCode)]) -> Response {
    let failed = statuses.iter().any(|(_, c)| *c != StatusCode::OK);
    let mut groups: Vec<(StatusCode, Vec<&Name>)> = Vec::new();
    for (n, c) in statuses {
        let c = if failed && *c == StatusCode::OK {
            StatusCode::FAILED_DEPENDENCY
        } else {
            *c
        };
        match groups.iter_mut().find(|(g, _)| *g == c) {
            Some((_, v)) => v.push(n),
            None => groups.push((c, vec![n])),
        }
    }
    let mut w = Writer::new();
    w.open(DAV, "multistatus").open(DAV, "response").href(href);
    for (code, names) in groups {
        w.open(DAV, "propstat").open(DAV, "prop");
        for n in names {
            w.empty(&n.ns, &n.name);
        }
        w.close().text_el(DAV, "status", &status_line(code)).close();
    }
    multistatus(w.finish())
}

fn proppatch(ctx: &Ctx, target: &Path, body: &[u8]) -> Response {
    let root = match parse_body(body) {
        Ok(Some(r)) if r.is(DAV, "propertyupdate") => r,
        Ok(_) => return text(StatusCode::BAD_REQUEST, "expected a propertyupdate element"),
        Err(e) => return e,
    };
    let resolved = match resolve(ctx, target) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (coll, href) = match resolved {
        Resolved::Collection(c) => {
            let href = c.href.clone();
            (Some(c), href)
        }
        Resolved::Principal => (None, paths::principal(ctx.me())),
        Resolved::Home(k) => (None, paths::home(k, ctx.me())),
        Resolved::Object(c, name, Some(_)) => (None, paths::object(&c.href, &name)),
        Resolved::Root | Resolved::Principals | Resolved::Outbox => (None, target_href(target)),
        Resolved::Object(_, _, None) | Resolved::NoCollection(..) => return not_found(),
    };
    let Some(coll) = coll.filter(|c| c.access == Access::Owner) else {
        // Nothing but our own collections takes property changes.
        let mut statuses = Vec::new();
        for op in &root.children {
            for prop in op.children_named(DAV, "prop") {
                for el in &prop.children {
                    statuses.push((el.qname(), StatusCode::FORBIDDEN));
                }
            }
        }
        return proppatch_answer(&href, &statuses);
    };
    let (patch, dead, statuses) = collect_changes(coll.c.kind, &root, false);
    if statuses.iter().all(|(_, c)| *c == StatusCode::OK) {
        if let Err(e) = ctx.dav.db.update_collection(coll.c.id, &patch) {
            return db_error(e);
        }
        if !dead.is_empty()
            && let Err(e) = ctx.dav.db.set_props(coll.c.id, &dead)
        {
            return match e {
                DbError::Limit(_) => {
                    let s: Vec<(Name, StatusCode)> = statuses
                        .iter()
                        .map(|(n, _)| (n.clone(), StatusCode::INSUFFICIENT_STORAGE))
                        .collect();
                    proppatch_answer(&href, &s)
                }
                e => db_error(e),
            };
        }
    }
    proppatch_answer(&href, &statuses)
}

fn target_href(t: &Path) -> String {
    match t {
        Path::Root => format!("{}/", crate::BASE),
        Path::Principals => format!("{}/principals/", crate::BASE),
        Path::Outbox(a) => paths::outbox(a),
        Path::Principal(a) => paths::principal(a),
        Path::Home(k, a) => paths::home(*k, a),
        Path::Collection(k, a, s) => paths::collection(*k, a, s),
        Path::Object(k, a, s, o) => paths::object(&paths::collection(*k, a, s), o),
    }
}

// ------------------------------------------------------------ MKCOL

fn mkcol(ctx: &Ctx, target: &Path, body: &[u8], calendar: bool) -> Response {
    let resolved = match resolve(ctx, target) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (kind, slug) = match resolved {
        Resolved::NoCollection(k, s) => (k, s),
        Resolved::Collection(_)
        | Resolved::Home(_)
        | Resolved::Root
        | Resolved::Principals
        | Resolved::Principal
        | Resolved::Outbox => {
            return status(StatusCode::METHOD_NOT_ALLOWED);
        }
        Resolved::Object(..) => return status(StatusCode::CONFLICT),
    };
    if calendar && kind != Kind::Calendar {
        return dav_error(
            StatusCode::FORBIDDEN,
            CALDAV,
            "calendar-collection-location-ok",
        );
    }
    if !paths::valid_slug(&slug) {
        return forbidden(
            "collection names may use letters, digits, '-', '_', '.', '@' and '+', up to 64",
        );
    }
    let root = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let expected = if calendar {
        (CALDAV, "mkcalendar")
    } else {
        (DAV, "mkcol")
    };
    if let Some(r) = &root
        && !r.is(expected.0, expected.1)
    {
        return status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if !calendar {
        // Extended MKCOL must say what it makes; a plain MKCOL makes an
        // address book in the contacts home.
        let rt = root
            .as_ref()
            .and_then(|r| r.child(DAV, "set"))
            .and_then(|s| s.child(DAV, "prop"))
            .and_then(|p| p.child(DAV, "resourcetype"));
        let ok = match (kind, rt) {
            (Kind::Calendar, Some(rt)) => rt.child(CALDAV, "calendar").is_some(),
            (Kind::AddressBook, Some(rt)) => rt.child(CARDDAV, "addressbook").is_some(),
            (Kind::AddressBook, None) => true,
            _ => false,
        };
        if !ok {
            return dav_error(StatusCode::FORBIDDEN, DAV, "valid-resourcetype");
        }
    }
    let (mut patch, dead, statuses) = match &root {
        Some(r) => collect_changes(kind, r, true),
        None => (CollectionPatch::default(), Vec::new(), Vec::new()),
    };
    if statuses.iter().any(|(_, c)| *c != StatusCode::OK) {
        let href = paths::collection(kind, ctx.me(), &slug);
        let mut w = Writer::new();
        w.open(
            if calendar { CALDAV } else { DAV },
            if calendar {
                "mkcalendar-response"
            } else {
                "mkcol-response"
            },
        );
        for (n, c) in &statuses {
            let c = if *c == StatusCode::OK {
                StatusCode::FAILED_DEPENDENCY
            } else {
                *c
            };
            w.open(DAV, "propstat")
                .open(DAV, "prop")
                .empty(&n.ns, &n.name)
                .close()
                .text_el(DAV, "status", &status_line(c))
                .close();
        }
        let _ = href;
        return xml_response(StatusCode::FORBIDDEN, w.finish());
    }
    if kind == Kind::Calendar && patch.components.is_none() {
        patch.components = Some(vec!["VEVENT".into(), "VTODO".into()]);
    }
    if patch.displayname.is_none() {
        patch.displayname = Some(slug.clone());
    }
    let c = match ctx
        .dav
        .db
        .create_collection(&ctx.user.owner, kind, &slug, &patch)
    {
        Ok(c) => c,
        Err(DbError::Exists(_)) => return status(StatusCode::METHOD_NOT_ALLOWED),
        Err(e) => return db_error(e),
    };
    if !dead.is_empty()
        && let Err(e) = ctx.dav.db.set_props(c.id, &dead)
    {
        let _ = ctx.dav.db.delete_collection(c.id);
        return db_error(e);
    }
    let mut r = status(StatusCode::CREATED);
    r.headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    r
}

// ------------------------------------------------------------ GET

fn etag_matches(list: &str, etag: &str) -> bool {
    list.split(',')
        .map(str::trim)
        .any(|t| t == "*" || t == etag || t.strip_prefix("W/") == Some(etag))
}

fn get(ctx: &Ctx, target: &Path, head: bool) -> Response {
    let resolved = match resolve(ctx, target) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (body, ctype, etag, extra) = match resolved {
        Resolved::Object(c, _, Some(o)) => {
            let mut extra = Vec::new();
            if !o.schedule_tag.is_empty() {
                extra.push(("schedule-tag", o.schedule_tag.clone()));
            }
            extra.push(("last-modified", props::http_date(o.modified_at)));
            let ctype = props::content_type(&c.c, &o);
            (o.data, ctype, Some(o.etag), extra)
        }
        Resolved::Collection(c) => match export(ctx, &c) {
            Ok((body, ctype)) => (
                body,
                ctype,
                Some(format!("\"{}\"", props::ctag(&c.c))),
                Vec::new(),
            ),
            Err(e) => return e,
        },
        Resolved::Object(_, _, None) | Resolved::NoCollection(..) => return not_found(),
        _ => (
            "This is a CalDAV and CardDAV address. Add it to your calendar or contacts app.\n"
                .to_owned(),
            "text/plain; charset=utf-8".to_owned(),
            None,
            Vec::new(),
        ),
    };
    if let (Some(inm), Some(e)) = (ctx.header("if-none-match"), &etag)
        && etag_matches(inm, e)
    {
        let mut r = status(StatusCode::NOT_MODIFIED);
        if let Ok(v) = HeaderValue::from_str(e) {
            r.headers_mut().insert(header::ETAG, v);
        }
        return r;
    }
    let len = body.len();
    let mut r = if head {
        status(StatusCode::OK)
    } else {
        (StatusCode::OK, body).into_response()
    };
    let h = r.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&ctype) {
        h.insert(header::CONTENT_TYPE, v);
    }
    if head {
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    }
    if let Some(e) = etag
        && let Ok(v) = HeaderValue::from_str(&e)
    {
        h.insert(header::ETAG, v);
    }
    for (k, v) in extra {
        if let Ok(v) = HeaderValue::from_str(&v) {
            h.insert(k, v);
        }
    }
    r
}

/// A whole calendar as one iCalendar file, or a whole address book as
/// one vCard file.
fn export(ctx: &Ctx, c: &Coll) -> Result<(String, String), Response> {
    let objects = ctx.dav.db.objects(c.c.id).map_err(internal)?;
    if c.c.kind == Kind::AddressBook {
        let mut out = String::new();
        for o in objects {
            out.push_str(o.data.trim_end());
            out.push_str("\r\n");
        }
        return Ok((out, "text/vcard; charset=utf-8".into()));
    }
    let mut cal = Component::new("VCALENDAR");
    cal.set("VERSION", "2.0");
    cal.set("PRODID", crate::PRODID);
    if !c.c.displayname.is_empty() {
        cal.set("X-WR-CALNAME", vobject::escape_text(&c.c.displayname));
    }
    let mut zones = std::collections::HashSet::new();
    for o in objects {
        let Ok(parsed) = vobject::parse(&o.data) else {
            continue;
        };
        for vcal in parsed {
            for comp in vcal.comps {
                if comp.name == "VTIMEZONE" {
                    let id = comp.value("TZID").unwrap_or("").to_owned();
                    if !zones.insert(id) {
                        continue;
                    }
                }
                cal.comps.push(comp);
            }
        }
    }
    Ok((cal.serialize(), "text/calendar; charset=utf-8".into()))
}

// ------------------------------------------------------------ PUT

/// What `If-Match` and `If-None-Match` ask of the current etag:
/// `Some("")` must not exist, `Some("*")` must exist, `Some(etag)` must
/// match.
fn expectation(ctx: &Ctx) -> Option<String> {
    if ctx.header("if-none-match").map(str::trim) == Some("*") {
        return Some(String::new());
    }
    ctx.header("if-match").map(|m| {
        let first = m.split(',').next().unwrap_or("").trim();
        first.strip_prefix("W/").unwrap_or(first).to_owned()
    })
}

fn content_type_ok(ctx: &Ctx, kind: Kind) -> bool {
    let Some(ct) = ctx.header("content-type") else {
        return true;
    };
    let base = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match kind {
        Kind::AddressBook => matches!(
            base.as_str(),
            "text/vcard" | "text/x-vcard" | "text/directory"
        ),
        _ => base == "text/calendar",
    }
}

fn put(ctx: &Ctx, target: &Path, body: &[u8]) -> Response {
    let resolved = match resolve(ctx, target) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (coll, name, current) = match resolved {
        Resolved::Object(c, n, o) => (c, n, o),
        Resolved::NoCollection(..) => return status(StatusCode::CONFLICT),
        _ => return status(StatusCode::METHOD_NOT_ALLOWED),
    };
    if !coll.writable() {
        return need_privileges();
    }
    let kind = coll.c.kind;
    let ns = if kind == Kind::AddressBook {
        CARDDAV
    } else {
        CALDAV
    };
    if !content_type_ok(ctx, kind) {
        return dav_error(
            StatusCode::FORBIDDEN,
            ns,
            if kind == Kind::AddressBook {
                "supported-address-data"
            } else {
                "supported-calendar-data"
            },
        );
    }
    if body.len() > MAX_RESOURCE {
        return dav_error(StatusCode::FORBIDDEN, ns, "max-resource-size");
    }
    let Ok(data) = std::str::from_utf8(body) else {
        return dav_error(
            StatusCode::FORBIDDEN,
            ns,
            if kind == Kind::AddressBook {
                "valid-address-data"
            } else {
                "valid-calendar-data"
            },
        );
    };
    let expect = expectation(ctx);
    if let Some(tag) = ctx.header("if-schedule-tag-match") {
        let tag = tag.trim();
        match &current {
            Some(o) if o.schedule_tag == tag => {}
            _ => return status(StatusCode::PRECONDITION_FAILED),
        }
    }
    let mut new = NewObject {
        name: name.clone(),
        ..Default::default()
    };
    let mut changed_by_server = false;
    if kind == Kind::AddressBook {
        let card = match Card::parse(data) {
            Ok(c) => c,
            Err(e) => {
                return dav_error_text(StatusCode::FORBIDDEN, CARDDAV, "valid-address-data", &e);
            }
        };
        new.uid = card.uid;
        new.component = "VCARD".into();
        new.data = data.to_owned();
    } else {
        let obj = match CalendarObject::parse(data) {
            Ok(o) => o,
            Err(Invalid::Uid) => {
                return dav_error(
                    StatusCode::FORBIDDEN,
                    CALDAV,
                    "valid-calendar-object-resource",
                );
            }
            Err(e) => {
                return dav_error_text(
                    StatusCode::FORBIDDEN,
                    CALDAV,
                    "valid-calendar-data",
                    &e.to_string(),
                );
            }
        };
        if !coll.c.components.is_empty() && !coll.c.components.contains(&obj.kind) {
            return dav_error(
                StatusCode::FORBIDDEN,
                CALDAV,
                "supported-calendar-component",
            );
        }
        let old = current
            .as_ref()
            .and_then(|o| CalendarObject::parse(&o.data).ok());
        // Organizers and attendees: send what changed to the others.
        let mut obj = obj;
        let sched = sched::on_put(ctx, &coll, old.as_ref(), &mut obj);
        if let Err(e) = sched {
            return e;
        }
        changed_by_server = sched.unwrap_or(false);
        let data = if changed_by_server {
            obj.cal.serialize()
        } else {
            data.to_owned()
        };
        let tz = collection_zone(&coll.c);
        let mut zones = Zones::new(Some(&obj.cal), tz.as_ref());
        let (lo, hi) = obj.bounds(&mut zones);
        new.uid = obj.uid.clone();
        new.component = obj.kind.clone();
        new.first_start = Some(lo);
        new.last_end = hi;
        new.data = data;
        new.schedule_tag = if sched::is_scheduling_object(&obj) {
            format!(
                "\"{}\"",
                crate::db::etag_of(&format!("{}{}", new.data, db::now())).trim_matches('"')
            )
        } else {
            String::new()
        };
    }
    let owner_id = coll.c.owner.id;
    match ctx
        .dav
        .db
        .put_object(coll.c.id, owner_id, &new, expect.as_deref())
    {
        Ok((etag, created)) => {
            let mut r = status(if created {
                StatusCode::CREATED
            } else {
                StatusCode::NO_CONTENT
            });
            let h = r.headers_mut();
            // A changed copy has no etag the client could trust.
            if !changed_by_server && let Ok(v) = HeaderValue::from_str(&etag) {
                h.insert(header::ETAG, v);
            }
            if !new.schedule_tag.is_empty()
                && let Ok(v) = HeaderValue::from_str(&new.schedule_tag)
            {
                h.insert("schedule-tag", v);
            }
            h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
            r
        }
        Err(DbError::Exists(n)) if n.starts_with("uid:") => {
            let other = &n[4..];
            dav_error_href(
                StatusCode::FORBIDDEN,
                if kind == Kind::AddressBook {
                    CARDDAV
                } else {
                    CALDAV
                },
                "no-uid-conflict",
                &paths::object(&coll.href, other),
            )
        }
        Err(DbError::Exists(_)) | Err(DbError::NotFound(_)) => {
            status(StatusCode::PRECONDITION_FAILED)
        }
        Err(e) => db_error(e),
    }
}

/// A precondition error with a human-readable reason next to it.
fn dav_error_text(code: StatusCode, ns: &str, name: &str, why: &str) -> Response {
    let mut w = Writer::new();
    w.open(DAV, "error")
        .empty(ns, name)
        .text_el("http://rexmail.org/ns/", "reason", why);
    xml_response(code, w.finish())
}

// ------------------------------------------------------------ DELETE

fn delete(ctx: &Ctx, target: &Path) -> Response {
    let resolved = match resolve(ctx, target) {
        Ok(r) => r,
        Err(e) => return e,
    };
    match resolved {
        Resolved::Object(c, name, Some(o)) => {
            if c.access == Access::Read {
                return need_privileges();
            }
            if let Some(e) = expectation(ctx)
                && !e.is_empty()
                && e != "*"
                && e != o.etag
            {
                return status(StatusCode::PRECONDITION_FAILED);
            }
            if let Some(tag) = ctx.header("if-schedule-tag-match")
                && tag.trim() != o.schedule_tag
            {
                return status(StatusCode::PRECONDITION_FAILED);
            }
            if c.c.kind == Kind::Calendar
                && let Ok(obj) = CalendarObject::parse(&o.data)
            {
                sched::on_delete(ctx, &c, &obj);
            }
            match ctx.dav.db.delete_object(c.c.id, &name, Some(&o.etag)) {
                Ok(()) => status(StatusCode::NO_CONTENT),
                Err(DbError::Exists(_)) => status(StatusCode::PRECONDITION_FAILED),
                Err(e) => db_error(e),
            }
        }
        Resolved::Collection(c) => match c.access {
            Access::Owner if c.c.kind == Kind::Inbox => {
                forbidden("the scheduling inbox can't be deleted")
            }
            Access::Owner => match ctx.dav.db.delete_collection(c.c.id) {
                Ok(()) => status(StatusCode::NO_CONTENT),
                Err(e) => db_error(e),
            },
            // Removing a shared collection only removes it from one's own
            // list.
            _ => match ctx.dav.db.delete_share(c.c.id, ctx.user.owner.id) {
                Ok(()) => status(StatusCode::NO_CONTENT),
                Err(e) => db_error(e),
            },
        },
        Resolved::Object(_, _, None) | Resolved::NoCollection(..) => not_found(),
        _ => forbidden("this can't be deleted"),
    }
}

// ------------------------------------------------------------ COPY, MOVE

fn copy_move(ctx: &Ctx, target: &Path, remove_source: bool) -> Response {
    let resolved = match resolve(ctx, target) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (src, name, obj) = match resolved {
        Resolved::Object(c, n, Some(o)) => (c, n, o),
        Resolved::Object(_, _, None) | Resolved::NoCollection(..) => return not_found(),
        _ => return forbidden("only calendar objects and contacts can be copied or moved"),
    };
    if remove_source && !src.writable() && src.c.kind != Kind::Inbox {
        return need_privileges();
    }
    let Some(dest) = ctx.header("destination").map(paths::href_path) else {
        return text(StatusCode::BAD_REQUEST, "a Destination header is needed");
    };
    let Some(dest_target @ Path::Object(..)) = paths::parse(&dest) else {
        return status(StatusCode::BAD_GATEWAY);
    };
    let (dst, dst_name, existing) = match resolve(ctx, &dest_target) {
        Ok(Resolved::Object(c, n, o)) => (c, n, o),
        Ok(_) => return status(StatusCode::CONFLICT),
        Err(e) => return e,
    };
    let kind_of = |k: Kind| if k == Kind::Inbox { Kind::Calendar } else { k };
    if kind_of(dst.c.kind) != kind_of(src.c.kind) {
        return status(StatusCode::FORBIDDEN);
    }
    if !dst.writable() {
        return need_privileges();
    }
    if dst.c.id == src.c.id && dst_name == name {
        return status(StatusCode::FORBIDDEN);
    }
    let overwrite = !matches!(ctx.header("overwrite").map(str::trim), Some("F" | "f"));
    if existing.is_some() && !overwrite {
        return status(StatusCode::PRECONDITION_FAILED);
    }
    if dst.c.kind == Kind::Calendar
        && let Ok(o) = CalendarObject::parse(&obj.data)
        && !dst.c.components.is_empty()
        && !dst.c.components.contains(&o.kind)
    {
        return dav_error(
            StatusCode::FORBIDDEN,
            CALDAV,
            "supported-calendar-component",
        );
    }
    let (first_start, last_end) = if dst.c.kind == Kind::Calendar {
        match CalendarObject::parse(&obj.data) {
            Ok(o) => {
                let tz = collection_zone(&dst.c);
                let mut zones = Zones::new(Some(&o.cal), tz.as_ref());
                let (lo, hi) = o.bounds(&mut zones);
                (Some(lo), hi)
            }
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };
    let new = NewObject {
        name: dst_name.clone(),
        uid: obj.uid.clone(),
        component: obj.component.clone(),
        data: obj.data.clone(),
        first_start,
        last_end,
        schedule_tag: obj.schedule_tag.clone(),
    };
    let created = match ctx.dav.db.put_object(dst.c.id, dst.c.owner.id, &new, None) {
        Ok((_, created)) => created,
        Err(DbError::Exists(n)) if n.starts_with("uid:") => {
            return dav_error_href(
                StatusCode::FORBIDDEN,
                if dst.c.kind == Kind::AddressBook {
                    CARDDAV
                } else {
                    CALDAV
                },
                "no-uid-conflict",
                &paths::object(&dst.href, &n[4..]),
            );
        }
        Err(e) => return db_error(e),
    };
    if remove_source && let Err(e) = ctx.dav.db.delete_object(src.c.id, &name, None) {
        return db_error(e);
    }
    status(if created {
        StatusCode::CREATED
    } else {
        StatusCode::NO_CONTENT
    })
}

// ------------------------------------------------------------ POST

fn post(ctx: &Ctx, target: &Path, body: &[u8]) -> Response {
    match resolve(ctx, target) {
        Ok(Resolved::Outbox) => sched::outbox_post(ctx, body),
        Ok(_) => status(StatusCode::METHOD_NOT_ALLOWED),
        Err(e) => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etags() {
        assert!(etag_matches("\"a\", \"b\"", "\"b\""));
        assert!(etag_matches("*", "\"x\""));
        assert!(etag_matches("W/\"x\"", "\"x\""));
        assert!(!etag_matches("\"a\"", "\"b\""));
    }

    #[test]
    fn property_changes() {
        let el = |x: &str| xml::parse(x).unwrap();
        assert!(matches!(
            property_change(Kind::Calendar, &el(r#"<x:calendar-color xmlns:x="http://apple.com/ns/ical/">#FF0000FF</x:calendar-color>"#), false, false),
            Ok(Change::Live(p)) if p.color.as_deref() == Some("#FF0000FF")
        ));
        assert!(property_change(Kind::Calendar, &el(r#"<x:calendar-color xmlns:x="http://apple.com/ns/ical/">red</x:calendar-color>"#), false, false).is_err());
        assert_eq!(
            property_change(
                Kind::Calendar,
                &el(r#"<d:getetag xmlns:d="DAV:"/>"#),
                false,
                false
            )
            .err(),
            Some(StatusCode::FORBIDDEN)
        );
        assert!(matches!(
            property_change(Kind::Calendar, &el(r#"<z:thing xmlns:z="urn:z">1</z:thing>"#), false, false),
            Ok(Change::Dead(ns, n, Some(_))) if ns == "urn:z" && n == "thing"
        ));
        assert_eq!(
            property_change(Kind::Calendar, &el(r#"<c:supported-calendar-component-set xmlns:c="urn:ietf:params:xml:ns:caldav"><c:comp name="VTODO"/></c:supported-calendar-component-set>"#), false, false).err(),
            Some(StatusCode::FORBIDDEN)
        );
    }
}

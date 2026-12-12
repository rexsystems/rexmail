//! REPORT: calendar-query, calendar-multiget and free-busy-query (RFC
//! 4791), addressbook-query and addressbook-multiget (RFC 6352),
//! sync-collection (RFC 6578), and the principal reports of RFC 3744
//! that clients use to look themselves up.

use crate::{
    MAX_MULTIGET,
    calendar::{self, CalendarObject},
    db::{Kind, Object},
    filter::{self, FilterError, TimeRange},
    internal,
    methods::{
        Coll, Ctx, PropReq, Resolved, collection_zone, dav_error, multistatus, object_by_href,
        parse_body, prop_response, resolve, status_line,
    },
    paths::{self, Target as Path},
    props::{self, Target},
    text,
    time::Zones,
    vobject,
    xml::{CALDAV, CARDDAV, DAV, Element, Writer},
};
use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};

pub(crate) fn report(ctx: &Ctx, target: &Path, body: &[u8]) -> Response {
    let root = match parse_body(body) {
        Ok(Some(r)) => r,
        Ok(None) => return text(StatusCode::BAD_REQUEST, "REPORT needs a body"),
        Err(e) => return e,
    };
    let resolved = match resolve(ctx, target) {
        Ok(r) => r,
        Err(e) => return e,
    };
    match (root.ns.as_str(), root.name.as_str()) {
        (DAV, "expand-property") => return expand_property(ctx, &resolved, &root),
        (DAV, "principal-property-search") => return principal_search(ctx, &root),
        (DAV, "principal-search-property-set") => return search_property_set(),
        _ => {}
    }
    let (coll, only) = match resolved {
        Resolved::Collection(c) => (c, None),
        Resolved::Object(c, _, Some(o)) => (c, Some(o)),
        Resolved::Object(_, _, None) | Resolved::NoCollection(..) => {
            return text(StatusCode::NOT_FOUND, "nothing here");
        }
        _ => return dav_error(StatusCode::FORBIDDEN, DAV, "supported-report"),
    };
    let is_cal = coll.c.kind != Kind::AddressBook;
    match (root.ns.as_str(), root.name.as_str()) {
        (CALDAV, "calendar-query") if is_cal => calendar_query(ctx, &coll, only, &root),
        (CALDAV, "calendar-multiget") if is_cal => multiget(ctx, &coll, &root),
        (CALDAV, "free-busy-query") if coll.c.kind == Kind::Calendar => {
            free_busy(ctx, &coll, &root)
        }
        (CARDDAV, "addressbook-query") if !is_cal => addressbook_query(ctx, &coll, only, &root),
        (CARDDAV, "addressbook-multiget") if !is_cal => multiget(ctx, &coll, &root),
        (DAV, "sync-collection") if only.is_none() => sync_collection(ctx, &coll, &root),
        _ => dav_error(StatusCode::FORBIDDEN, DAV, "supported-report"),
    }
}

fn filter_error(e: FilterError) -> Response {
    match e {
        FilterError::Collation(_) => {
            dav_error(StatusCode::FORBIDDEN, CALDAV, "supported-collation")
        }
        FilterError::Invalid(m) => {
            let mut r = dav_error(StatusCode::FORBIDDEN, CALDAV, "valid-filter");
            if let Ok(v) = HeaderValue::from_str(&m.replace(['\r', '\n'], " ")) {
                r.headers_mut().insert("x-rexmail-reason", v);
            }
            r
        }
    }
}

fn objects_for(
    ctx: &Ctx,
    coll: &Coll,
    only: Option<Object>,
    range: Option<TimeRange>,
) -> Result<Vec<Object>, Response> {
    if let Some(o) = only {
        return Ok(vec![o]);
    }
    match range {
        Some(r) => ctx.dav.db.objects_in_range(coll.c.id, r.start, r.end),
        None => ctx.dav.db.objects(coll.c.id),
    }
    .map_err(internal)
}

fn calendar_query(ctx: &Ctx, coll: &Coll, only: Option<Object>, root: &Element) -> Response {
    let Some(f) = root.child(CALDAV, "filter") else {
        return dav_error(StatusCode::FORBIDDEN, CALDAV, "valid-filter");
    };
    let filter = match filter::parse_cal_filter(f) {
        Ok(f) => f,
        Err(e) => return filter_error(e),
    };
    // A time zone in the request stands for the calendar's own.
    let tz = root
        .child(CALDAV, "timezone")
        .and_then(|t| vobject::parse(&t.text).ok())
        .and_then(|mut v| {
            if v.is_empty() {
                None
            } else {
                Some(v.remove(0))
            }
        })
        .or_else(|| collection_zone(&coll.c));
    let req = PropReq::from_parent(Some(root));
    let candidates = match objects_for(ctx, coll, only, filter.main_time_range()) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let kind = filter.wanted_kind().map(str::to_owned);
    let mut w = Writer::new();
    w.open(DAV, "multistatus");
    for o in &candidates {
        if let Some(k) = &kind
            && !o.component.eq_ignore_ascii_case(k)
            && filter.comps.iter().all(|c| !c.not_defined)
        {
            continue;
        }
        let parsed = if coll.c.kind == Kind::Inbox {
            CalendarObject::parse_message(&o.data)
        } else {
            CalendarObject::parse(&o.data)
        };
        let Ok(obj) = parsed else {
            continue;
        };
        let mut zones = Zones::new(Some(&obj.cal), tz.as_ref());
        if !filter.matches(&obj, &mut zones) {
            continue;
        }
        prop_response(
            ctx,
            &mut w,
            &paths::object(&coll.href, &o.name),
            &Target::Object(coll, o),
            &req,
        );
    }
    multistatus(w.finish())
}

fn addressbook_query(ctx: &Ctx, coll: &Coll, only: Option<Object>, root: &Element) -> Response {
    let filter = match root.child(CARDDAV, "filter").map(filter::parse_card_filter) {
        Some(Ok(f)) => f,
        Some(Err(FilterError::Collation(_))) => {
            return dav_error(StatusCode::FORBIDDEN, CARDDAV, "supported-collation");
        }
        Some(Err(_)) | None => {
            return dav_error(StatusCode::FORBIDDEN, CARDDAV, "supported-filter");
        }
    };
    let limit: Option<usize> = root
        .child(CARDDAV, "limit")
        .and_then(|l| l.child(CARDDAV, "nresults"))
        .and_then(|n| n.text.trim().parse().ok());
    let req = PropReq::from_parent(Some(root));
    let candidates = match objects_for(ctx, coll, only, None) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let mut w = Writer::new();
    w.open(DAV, "multistatus");
    let mut n = 0;
    let mut truncated = false;
    for o in &candidates {
        let Ok(card) = crate::vcard::Card::parse(&o.data) else {
            continue;
        };
        if !filter.matches(&card.card) {
            continue;
        }
        if limit.is_some_and(|l| n >= l) {
            truncated = true;
            break;
        }
        n += 1;
        prop_response(
            ctx,
            &mut w,
            &paths::object(&coll.href, &o.name),
            &Target::Object(coll, o),
            &req,
        );
    }
    if truncated {
        w.open(DAV, "response")
            .href(&coll.href)
            .text_el(
                DAV,
                "status",
                &status_line(StatusCode::INSUFFICIENT_STORAGE),
            )
            .open(DAV, "error")
            .empty(DAV, "number-of-matches-within-limits")
            .close()
            .close();
    }
    multistatus(w.finish())
}

fn multiget(ctx: &Ctx, coll: &Coll, root: &Element) -> Response {
    let hrefs: Vec<&Element> = root.children_named(DAV, "href").collect();
    if hrefs.len() > MAX_MULTIGET {
        return text(
            StatusCode::FORBIDDEN,
            &format!("ask for at most {MAX_MULTIGET} items at once"),
        );
    }
    let req = PropReq::from_parent(Some(root));
    let mut w = Writer::new();
    w.open(DAV, "multistatus");
    for h in hrefs {
        let href = h.text.trim();
        match object_by_href(ctx, coll, href) {
            Some(o) => prop_response(
                ctx,
                &mut w,
                &paths::object(&coll.href, &o.name),
                &Target::Object(coll, &o),
                &req,
            ),
            None => {
                w.open(DAV, "response")
                    .href(href)
                    .text_el(DAV, "status", &status_line(StatusCode::NOT_FOUND))
                    .close();
            }
        }
    }
    multistatus(w.finish())
}

fn free_busy(ctx: &Ctx, coll: &Coll, root: &Element) -> Response {
    let range = match root.child(CALDAV, "time-range").map(TimeRange::parse) {
        Some(Ok(r)) => r,
        _ => {
            return text(
                StatusCode::BAD_REQUEST,
                "free-busy-query needs a time-range",
            );
        }
    };
    let mut busy = Vec::new();
    if !coll.c.transparent {
        let objects = match ctx
            .dav
            .db
            .objects_in_range(coll.c.id, range.start, range.end)
        {
            Ok(o) => o,
            Err(e) => return internal(e),
        };
        let tz = collection_zone(&coll.c);
        for o in objects {
            let Ok(obj) = CalendarObject::parse(&o.data) else {
                continue;
            };
            let mut zones = Zones::new(Some(&obj.cal), tz.as_ref());
            busy.extend(calendar::busy_periods(
                &obj,
                &mut zones,
                range.start,
                range.end,
            ));
        }
    }
    let cal = calendar::freebusy_calendar(
        &calendar::merge_busy(busy),
        range.start,
        range.end,
        crate::db::now(),
        &[],
        None,
    );
    let mut r = (StatusCode::OK, cal.serialize()).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/calendar; charset=utf-8"),
    );
    r
}

fn sync_collection(ctx: &Ctx, coll: &Coll, root: &Element) -> Response {
    let token = root
        .child(DAV, "sync-token")
        .map(|t| t.text.trim().to_owned())
        .unwrap_or_default();
    if root
        .child(DAV, "sync-level")
        .is_some_and(|l| l.text.trim() != "1")
    {
        // Our collections have no sub-collections.
        return dav_error(StatusCode::FORBIDDEN, DAV, "sync-traversal-supported");
    }
    let since = if token.is_empty() {
        None
    } else {
        match props::parse_sync_token(&coll.c, &token) {
            Some(r) if r >= coll.c.min_revision && r <= coll.c.revision => Some(r),
            _ => return dav_error(StatusCode::FORBIDDEN, DAV, "valid-sync-token"),
        }
    };
    let req = PropReq::from_parent(Some(root));
    let mut w = Writer::new();
    w.open(DAV, "multistatus");
    let revision = match since {
        None => {
            let objects = match ctx.dav.db.objects(coll.c.id) {
                Ok(o) => o,
                Err(e) => return internal(e),
            };
            for o in &objects {
                prop_response(
                    ctx,
                    &mut w,
                    &paths::object(&coll.href, &o.name),
                    &Target::Object(coll, o),
                    &req,
                );
            }
            // The revision read before listing: a change made meanwhile
            // shows up again next time, never not at all.
            coll.c.revision
        }
        Some(since) => {
            let changes = match ctx.dav.db.changes_since(coll.c.id, since) {
                Ok(c) => c,
                Err(e) => return internal(e),
            };
            for name in &changes.changed {
                if let Ok(Some(o)) = ctx.dav.db.object(coll.c.id, name) {
                    prop_response(
                        ctx,
                        &mut w,
                        &paths::object(&coll.href, name),
                        &Target::Object(coll, &o),
                        &req,
                    );
                }
            }
            for name in &changes.deleted {
                w.open(DAV, "response")
                    .href(&paths::object(&coll.href, name))
                    .text_el(DAV, "status", &status_line(StatusCode::NOT_FOUND))
                    .close();
            }
            changes.revision
        }
    };
    let mut c = coll.c.clone();
    c.revision = revision;
    w.text_el(DAV, "sync-token", &props::sync_token(&c));
    multistatus(w.finish())
}

/// RFC 3744 expand-property, as Apple's clients use it on principals:
/// the properties asked for, with hrefs inside replaced by the
/// properties of what they point to, when that is the user's own
/// principal.
fn expand_property(ctx: &Ctx, resolved: &Resolved, root: &Element) -> Response {
    let (href, target) = match resolved {
        Resolved::Principal => (paths::principal(ctx.me()), Target::Principal),
        Resolved::Root => (format!("{}/", crate::BASE), Target::Root),
        Resolved::Home(k) => (paths::home(*k, ctx.me()), Target::Home(*k)),
        _ => return dav_error(StatusCode::FORBIDDEN, DAV, "supported-report"),
    };
    let mut w = Writer::new();
    w.open(DAV, "multistatus");
    write_expanded(ctx, &mut w, &href, &target, root, 0);
    multistatus(w.finish())
}

fn write_expanded(
    ctx: &Ctx,
    w: &mut Writer,
    href: &str,
    target: &Target<'_>,
    spec: &Element,
    depth: usize,
) {
    let mut found = Writer::fragment();
    let mut missing = Writer::fragment();
    for p in spec.children_named(DAV, "property") {
        let ns = p.attr("namespace").unwrap_or(DAV);
        let name = p.attr("name").unwrap_or("");
        let el = Element::new(ns, name);
        let mut tmp = Writer::fragment();
        if !props::write(ctx, target, &el, &mut tmp) {
            missing.empty(ns, name);
            continue;
        }
        let nested: Vec<&Element> = p.children_named(DAV, "property").collect();
        let own_principal = paths::principal(ctx.me());
        if nested.is_empty() || depth > 2 || !props_have_href(ctx, target, &el, &own_principal) {
            found.raw(&tmp.finish());
            continue;
        }
        // The value names the user's own principal: put its properties in.
        found.open(ns, name);
        write_expanded(
            ctx,
            &mut found,
            &own_principal,
            &Target::Principal,
            p,
            depth + 1,
        );
        found.close();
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
    w.close();
}

fn props_have_href(ctx: &Ctx, target: &Target<'_>, el: &Element, href: &str) -> bool {
    let mut tmp = Writer::fragment();
    props::write(ctx, target, el, &mut tmp);
    tmp.finish()
        .contains(&format!("<d:href>{}</d:href>", crate::xml::escape(href)))
}

/// principal-property-search: only ever finds the user's own principal,
/// so it can't be used to list the server's accounts.
fn principal_search(ctx: &Ctx, root: &Element) -> Response {
    let me = ctx.me().to_owned();
    let display = ctx.user.display_name.to_lowercase();
    let mut all = true;
    let mut any = false;
    for ps in root.children_named(DAV, "property-search") {
        let needle = ps
            .child(DAV, "match")
            .map(|m| m.text.trim().to_lowercase())
            .unwrap_or_default();
        let hit = !needle.is_empty()
            && ctx
                .addresses()
                .iter()
                .map(|a| a.to_lowercase())
                .chain([display.clone(), format!("mailto:{me}")])
                .any(|v| v.contains(needle.trim_start_matches("mailto:")));
        all &= hit;
        any |= hit;
    }
    let matched = if root.attr("test") == Some("anyof") {
        any
    } else {
        all && any
    };
    let req = PropReq::from_parent(Some(root));
    let mut w = Writer::new();
    w.open(DAV, "multistatus");
    if matched {
        prop_response(
            ctx,
            &mut w,
            &paths::principal(&me),
            &Target::Principal,
            &req,
        );
    }
    multistatus(w.finish())
}

fn search_property_set() -> Response {
    let mut w = Writer::new();
    w.open(DAV, "principal-search-property-set");
    for (ns, name, desc) in [
        (DAV, "displayname", "Name"),
        (CALDAV, "calendar-user-address-set", "Email address"),
    ] {
        w.open(DAV, "principal-search-property")
            .open(DAV, "prop")
            .empty(ns, name)
            .close()
            .open_attrs(DAV, "description", &[("xml:lang", "en")])
            .text(desc)
            .close()
            .close();
    }
    crate::methods::xml_response(StatusCode::OK, w.finish())
}

//! Properties: what PROPFIND and REPORT show of each resource.

use crate::{
    MAX_RESOURCE,
    calendar::{self, CalendarObject, CompSelect},
    db::{self, Collection, Kind, Object},
    methods::{Access, Coll, Ctx},
    paths,
    time::{Civil, Zones, parse_utc},
    vcard::Card,
    xml::{CALDAV, CARDDAV, CS, DAV, Element, ICAL, Name, Writer},
};

/// What a property is asked of.
pub(crate) enum Target<'a> {
    Root,
    Principals,
    Principal,
    Home(Kind),
    Outbox,
    Collection(&'a Coll),
    Object(&'a Coll, &'a Object),
}

/// Live properties shown for `allprop` and `propname`.
pub(crate) fn names(t: &Target<'_>) -> Vec<Name> {
    let n = |ns: &str, name: &str| Name::new(ns, name);
    let mut v = vec![n(DAV, "resourcetype")];
    match t {
        Target::Root | Target::Principals => {
            v.push(n(DAV, "current-user-principal"));
            v.push(n(DAV, "principal-collection-set"));
        }
        Target::Principal => {
            for x in [
                "displayname",
                "principal-URL",
                "current-user-principal",
                "principal-collection-set",
                "group-membership",
                "alternate-URI-set",
            ] {
                v.push(n(DAV, x));
            }
            for x in [
                "calendar-home-set",
                "calendar-user-address-set",
                "schedule-inbox-URL",
                "schedule-outbox-URL",
                "calendar-user-type",
            ] {
                v.push(n(CALDAV, x));
            }
            v.push(n(CARDDAV, "addressbook-home-set"));
            v.push(n(CS, "email-address-set"));
        }
        Target::Home(_) | Target::Outbox => {
            v.push(n(DAV, "displayname"));
            v.push(n(DAV, "owner"));
            v.push(n(DAV, "current-user-principal"));
        }
        Target::Collection(c) => {
            for x in ["displayname", "owner", "sync-token", "getetag"] {
                v.push(n(DAV, x));
            }
            v.push(n(CS, "getctag"));
            match c.c.kind {
                Kind::Calendar => {
                    v.push(n(CALDAV, "calendar-description"));
                    v.push(n(CALDAV, "supported-calendar-component-set"));
                    v.push(n(CALDAV, "calendar-timezone"));
                    v.push(n(CALDAV, "schedule-calendar-transp"));
                    v.push(n(ICAL, "calendar-color"));
                    v.push(n(ICAL, "calendar-order"));
                }
                Kind::AddressBook => v.push(n(CARDDAV, "addressbook-description")),
                Kind::Inbox => v.push(n(CALDAV, "schedule-default-calendar-URL")),
            }
        }
        Target::Object(c, _) => {
            for x in [
                "getetag",
                "getcontenttype",
                "getcontentlength",
                "getlastmodified",
            ] {
                v.push(n(DAV, x));
            }
            if c.c.kind != Kind::AddressBook {
                v.push(n(CALDAV, "schedule-tag"));
            }
        }
    }
    v
}

/// The current user's privileges on a target.
fn privileges(t: &Target<'_>) -> Vec<(&'static str, &'static str)> {
    let read = [(DAV, "read"), (DAV, "read-current-user-privilege-set")];
    let write = [
        (DAV, "write"),
        (DAV, "write-properties"),
        (DAV, "write-content"),
        (DAV, "bind"),
        (DAV, "unbind"),
    ];
    let mut v: Vec<(&str, &str)> = read.to_vec();
    let access = match t {
        Target::Collection(c) | Target::Object(c, _) => c.access,
        Target::Home(_) | Target::Principal => Access::Owner,
        Target::Outbox => {
            v.push((CALDAV, "schedule-send"));
            return v;
        }
        _ => Access::Read,
    };
    match access {
        Access::Owner => {
            v.extend(write);
            v.push((DAV, "all"));
        }
        Access::Write => {
            v.extend([(DAV, "write-content"), (DAV, "bind"), (DAV, "unbind")]);
        }
        Access::Read => {}
    }
    if let Target::Collection(c) = t
        && c.c.kind == Kind::Inbox
    {
        v.push((CALDAV, "schedule-deliver"));
    }
    v
}

pub(crate) fn ctag(c: &Collection) -> String {
    format!("{}-{}", c.id, c.revision)
}

pub(crate) fn sync_token(c: &Collection) -> String {
    format!("urn:rexmail:sync:{}:{}", c.id, c.revision)
}

/// The revision a sync token stands for, if it is one of this
/// collection's.
pub(crate) fn parse_sync_token(c: &Collection, token: &str) -> Option<i64> {
    let rest = token.trim().strip_prefix("urn:rexmail:sync:")?;
    let (id, rev) = rest.split_once(':')?;
    if id.parse::<i64>().ok()? != c.id {
        return None;
    }
    rev.parse().ok()
}

/// An HTTP date, like `Sat, 12 Dec 2026 10:00:00 GMT`.
pub(crate) fn http_date(t: i64) -> String {
    let c = Civil::from_secs(t);
    let (y, m, d) = c.ymd();
    let (h, mi, s) = c.hms();
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {d:02} {} {y:04} {h:02}:{mi:02}:{s:02} GMT",
        DAYS[crate::time::weekday(c.days) as usize],
        MONTHS[(m - 1) as usize]
    )
}

pub(crate) fn content_type(c: &Collection, o: &Object) -> String {
    match c.kind {
        Kind::AddressBook => "text/vcard; charset=utf-8".into(),
        _ if o.component.is_empty() => "text/calendar; charset=utf-8".into(),
        _ => format!(
            "text/calendar; charset=utf-8; component={}",
            o.component.to_ascii_lowercase()
        ),
    }
}

/// Writes the value of one property into `w` (as the whole property
/// element). False when the target doesn't have it.
pub(crate) fn write(ctx: &Ctx, t: &Target<'_>, req: &Element, w: &mut Writer) -> bool {
    let me = &ctx.user.owner.address;
    let (ns, name) = (req.ns.as_str(), req.name.as_str());
    let el = |w: &mut Writer, f: &dyn Fn(&mut Writer)| {
        w.open(ns, name);
        f(w);
        w.close();
    };
    let href_el = |w: &mut Writer, href: &str| {
        w.open(ns, name).href(href).close();
    };
    match (ns, name, t) {
        // ---------------------------------------------------- everywhere
        (DAV, "resourcetype", _) => {
            el(w, &|w| match t {
                Target::Root | Target::Principals | Target::Home(_) => {
                    w.empty(DAV, "collection");
                }
                Target::Principal => {
                    w.empty(DAV, "principal");
                }
                Target::Outbox => {
                    w.empty(DAV, "collection").empty(CALDAV, "schedule-outbox");
                }
                Target::Collection(c) => {
                    w.empty(DAV, "collection");
                    match c.c.kind {
                        Kind::Calendar => w.empty(CALDAV, "calendar"),
                        Kind::AddressBook => w.empty(CARDDAV, "addressbook"),
                        Kind::Inbox => w.empty(CALDAV, "schedule-inbox"),
                    };
                    if c.access != Access::Owner {
                        w.empty(CS, "shared");
                    }
                }
                Target::Object(..) => {}
            });
            true
        }
        (DAV, "current-user-principal", _) => {
            href_el(w, &paths::principal(me));
            true
        }
        (
            DAV,
            "principal-collection-set",
            Target::Root | Target::Principals | Target::Principal,
        ) => {
            href_el(w, &format!("{}/principals/", crate::BASE));
            true
        }
        (DAV, "current-user-privilege-set", _) => {
            el(w, &|w| {
                for (pns, p) in privileges(t) {
                    w.open(DAV, "privilege").empty(pns, p).close();
                }
            });
            true
        }
        (DAV, "supported-report-set", _) => {
            let reports: Vec<(&str, &str)> = match t {
                Target::Collection(c) => match c.c.kind {
                    Kind::Calendar => vec![
                        (CALDAV, "calendar-query"),
                        (CALDAV, "calendar-multiget"),
                        (CALDAV, "free-busy-query"),
                        (DAV, "sync-collection"),
                    ],
                    Kind::Inbox => vec![
                        (CALDAV, "calendar-query"),
                        (CALDAV, "calendar-multiget"),
                        (DAV, "sync-collection"),
                    ],
                    Kind::AddressBook => vec![
                        (CARDDAV, "addressbook-query"),
                        (CARDDAV, "addressbook-multiget"),
                        (DAV, "sync-collection"),
                    ],
                },
                Target::Object(..) => vec![],
                _ => vec![
                    (DAV, "expand-property"),
                    (DAV, "principal-property-search"),
                    (DAV, "principal-search-property-set"),
                ],
            };
            el(w, &|w| {
                for (rns, r) in &reports {
                    w.open(DAV, "supported-report")
                        .open(DAV, "report")
                        .empty(rns, r)
                        .close()
                        .close();
                }
            });
            true
        }
        (DAV, "owner", Target::Collection(c) | Target::Object(c, _)) => {
            href_el(w, &paths::principal(&c.c.owner.address));
            true
        }
        (DAV, "owner", Target::Home(_) | Target::Outbox | Target::Principal) => {
            href_el(w, &paths::principal(me));
            true
        }
        (DAV, "displayname", Target::Principal) => {
            let shown = if ctx.user.display_name.trim().is_empty() {
                me.clone()
            } else {
                ctx.user.display_name.clone()
            };
            w.text_el(ns, name, &shown);
            true
        }
        (DAV, "displayname", Target::Home(k)) => {
            w.text_el(
                ns,
                name,
                if *k == Kind::AddressBook {
                    "Address books"
                } else {
                    "Calendars"
                },
            );
            true
        }
        (DAV, "displayname", Target::Outbox) => {
            w.text_el(ns, name, "Outbox");
            true
        }
        // ---------------------------------------------------- principal
        (DAV, "principal-URL", Target::Principal) => {
            href_el(w, &paths::principal(me));
            true
        }
        (DAV, "group-membership" | "alternate-URI-set" | "group-member-set", Target::Principal) => {
            w.empty(ns, name);
            true
        }
        (CALDAV, "calendar-home-set", Target::Principal) => {
            href_el(w, &paths::home(Kind::Calendar, me));
            true
        }
        (CARDDAV, "addressbook-home-set", Target::Principal) => {
            href_el(w, &paths::home(Kind::AddressBook, me));
            true
        }
        (CALDAV, "schedule-inbox-URL", Target::Principal) => {
            href_el(w, &paths::collection(Kind::Calendar, me, "inbox"));
            true
        }
        (CALDAV, "schedule-outbox-URL", Target::Principal) => {
            href_el(w, &paths::outbox(me));
            true
        }
        (CALDAV, "calendar-user-type", Target::Principal) => {
            w.text_el(ns, name, "INDIVIDUAL");
            true
        }
        (CALDAV, "calendar-user-address-set", Target::Principal) => {
            let addrs = ctx.addresses();
            el(w, &|w| {
                for a in &addrs {
                    w.href(&format!("mailto:{a}"));
                }
                w.href(&paths::principal(me));
            });
            true
        }
        (CS, "email-address-set", Target::Principal) => {
            let addrs = ctx.addresses();
            el(w, &|w| {
                for a in &addrs {
                    w.text_el(CS, "email-address", a);
                }
            });
            true
        }
        (CARDDAV, "principal-address", Target::Principal) => false,
        // ---------------------------------------------------- homes
        (
            DAV,
            "quota-used-bytes" | "quota-available-bytes",
            Target::Home(_) | Target::Collection(_),
        ) => {
            if let Target::Collection(c) = t
                && c.access != Access::Owner
            {
                return false;
            }
            let used = ctx.dav.db.used_bytes(ctx.user.owner.id).unwrap_or(0);
            let v = if name == "quota-used-bytes" {
                used
            } else {
                (db::MAX_ACCOUNT_BYTES - used).max(0)
            };
            w.text_el(ns, name, &v.to_string());
            true
        }
        // ---------------------------------------------------- collections
        (DAV, "displayname", Target::Collection(c)) => {
            w.text_el(ns, name, &c.c.displayname);
            true
        }
        (DAV, "sync-token", Target::Collection(c)) => {
            w.text_el(ns, name, &sync_token(&c.c));
            true
        }
        (CS, "getctag", Target::Collection(c)) => {
            w.text_el(ns, name, &ctag(&c.c));
            true
        }
        (DAV, "getetag", Target::Collection(c)) => {
            w.text_el(ns, name, &format!("\"{}\"", ctag(&c.c)));
            true
        }
        (CALDAV, "calendar-description", Target::Collection(c)) if c.c.kind == Kind::Calendar => {
            w.text_el(ns, name, &c.c.description);
            true
        }
        (CARDDAV, "addressbook-description", Target::Collection(c))
            if c.c.kind == Kind::AddressBook =>
        {
            w.text_el(ns, name, &c.c.description);
            true
        }
        (ICAL, "calendar-color", Target::Collection(c)) if c.c.kind == Kind::Calendar => {
            if c.c.color.is_empty() {
                return false;
            }
            w.text_el(ns, name, &c.c.color);
            true
        }
        (ICAL, "calendar-order", Target::Collection(c)) if c.c.kind == Kind::Calendar => {
            w.text_el(ns, name, &c.c.order.to_string());
            true
        }
        (CALDAV, "calendar-timezone", Target::Collection(c)) if c.c.kind == Kind::Calendar => {
            if c.c.timezone.is_empty() {
                return false;
            }
            w.text_el(ns, name, &c.c.timezone);
            true
        }
        (CALDAV, "supported-calendar-component-set", Target::Collection(c))
            if c.c.kind != Kind::AddressBook =>
        {
            let comps: Vec<String> = if c.c.kind == Kind::Inbox || c.c.components.is_empty() {
                vec![
                    "VEVENT".into(),
                    "VTODO".into(),
                    "VJOURNAL".into(),
                    "VFREEBUSY".into(),
                ]
            } else {
                c.c.components.clone()
            };
            el(w, &|w| {
                for comp in &comps {
                    w.empty_attrs(CALDAV, "comp", &[("name", comp)]);
                }
            });
            true
        }
        (CALDAV, "supported-calendar-data", Target::Collection(c))
            if c.c.kind != Kind::AddressBook =>
        {
            el(w, &|w| {
                w.empty_attrs(
                    CALDAV,
                    "calendar-data",
                    &[("content-type", "text/calendar"), ("version", "2.0")],
                );
            });
            true
        }
        (CARDDAV, "supported-address-data", Target::Collection(c))
            if c.c.kind == Kind::AddressBook =>
        {
            el(w, &|w| {
                for v in ["3.0", "4.0"] {
                    w.empty_attrs(
                        CARDDAV,
                        "address-data-type",
                        &[("content-type", "text/vcard"), ("version", v)],
                    );
                }
            });
            true
        }
        (CALDAV | CARDDAV, "max-resource-size", Target::Collection(_)) => {
            w.text_el(ns, name, &MAX_RESOURCE.to_string());
            true
        }
        (CALDAV, "min-date-time", Target::Collection(c)) if c.c.kind == Kind::Calendar => {
            w.text_el(ns, name, &crate::time::format_utc(calendar::MIN_TIME));
            true
        }
        (CALDAV, "max-date-time", Target::Collection(c)) if c.c.kind == Kind::Calendar => {
            w.text_el(ns, name, &crate::time::format_utc(calendar::MAX_TIME));
            true
        }
        (CALDAV, "max-instances", Target::Collection(c)) if c.c.kind == Kind::Calendar => {
            w.text_el(ns, name, &calendar::MAX_INSTANCES.to_string());
            true
        }
        (CALDAV, "max-attendees-per-instance", Target::Collection(c))
            if c.c.kind == Kind::Calendar =>
        {
            w.text_el(ns, name, &crate::sched::MAX_ATTENDEES.to_string());
            true
        }
        (CALDAV, "schedule-calendar-transp", Target::Collection(c))
            if c.c.kind == Kind::Calendar =>
        {
            el(w, &|w| {
                w.empty(
                    CALDAV,
                    if c.c.transparent {
                        "transparent"
                    } else {
                        "opaque"
                    },
                );
            });
            true
        }
        (CALDAV, "schedule-default-calendar-URL", Target::Collection(c))
            if c.c.kind == Kind::Inbox =>
        {
            match ctx.default_calendar() {
                Some(cal) => {
                    href_el(w, &paths::collection(Kind::Calendar, me, &cal.slug));
                    true
                }
                None => false,
            }
        }
        // ---------------------------------------------------- objects
        (DAV, "getetag", Target::Object(_, o)) => {
            w.text_el(ns, name, &o.etag);
            true
        }
        (DAV, "getcontenttype", Target::Object(c, o)) => {
            w.text_el(ns, name, &content_type(&c.c, o));
            true
        }
        (DAV, "getcontentlength", Target::Object(_, o)) => {
            w.text_el(ns, name, &o.size.to_string());
            true
        }
        (DAV, "getlastmodified", Target::Object(_, o)) => {
            w.text_el(ns, name, &http_date(o.modified_at));
            true
        }
        (CALDAV, "schedule-tag", Target::Object(c, o)) if c.c.kind != Kind::AddressBook => {
            if o.schedule_tag.is_empty() {
                return false;
            }
            w.text_el(ns, name, &o.schedule_tag);
            true
        }
        (CALDAV, "calendar-data", Target::Object(c, o)) if c.c.kind != Kind::AddressBook => {
            match calendar_data(&c.c, o, req) {
                Some(data) => {
                    w.text_el(ns, name, &data);
                    true
                }
                None => false,
            }
        }
        (CARDDAV, "address-data", Target::Object(c, o)) if c.c.kind == Kind::AddressBook => {
            match address_data(o, req) {
                Some(data) => {
                    w.text_el(ns, name, &data);
                    true
                }
                None => false,
            }
        }
        _ => false,
    }
}

fn comp_select(el: &Element) -> CompSelect {
    let props = if el.child(CALDAV, "allprop").is_some() {
        None
    } else {
        let p: Vec<String> = el
            .children_named(CALDAV, "prop")
            .filter_map(|p| p.attr("name").map(str::to_owned))
            .collect();
        if p.is_empty()
            && el.child(CALDAV, "comp").is_none()
            && el.child(CALDAV, "allcomp").is_none()
        {
            None
        } else {
            Some(p)
        }
    };
    let comps = if el.child(CALDAV, "allcomp").is_some() {
        None
    } else {
        let c: Vec<CompSelect> = el.children_named(CALDAV, "comp").map(comp_select).collect();
        if c.is_empty() && props.is_none() {
            None
        } else {
            Some(c)
        }
    };
    CompSelect {
        name: el.attr("name").unwrap_or("").to_ascii_uppercase(),
        props,
        comps,
    }
}

/// The `calendar-data` of an object as the request asks for it:
/// whole, expanded, or only some components and properties.
pub(crate) fn calendar_data(coll: &Collection, o: &Object, req: &Element) -> Option<String> {
    let expand = req.child(CALDAV, "expand");
    let comp = req.child(CALDAV, "comp");
    if expand.is_none() && comp.is_none() {
        return Some(o.data.clone());
    }
    let obj = CalendarObject::parse_message(&o.data).ok()?;
    let mut cal = obj.cal.clone();
    if let Some(ex) = expand {
        let start = parse_utc(ex.attr("start")?)?;
        let end = parse_utc(ex.attr("end")?)?;
        let tz = crate::methods::collection_zone(coll);
        let mut zones = Zones::new(Some(&obj.cal), tz.as_ref());
        cal = calendar::expand(&obj, &mut zones, start, end);
    }
    if let Some(c) = comp {
        cal = comp_select(c).apply(&cal);
    }
    Some(cal.serialize())
}

/// The `address-data` of a vCard, in the version asked for and with only
/// the properties asked for.
pub(crate) fn address_data(o: &Object, req: &Element) -> Option<String> {
    let version = req.attr("version");
    let props: Vec<String> = req
        .children_named(CARDDAV, "prop")
        .filter_map(|p| p.attr("name").map(|n| n.to_ascii_uppercase()))
        .collect();
    let wants_other = version.is_some_and(|v| !o.data.contains(&format!("VERSION:{v}")));
    if !wants_other && props.is_empty() && req.child(CARDDAV, "allprop").is_none() {
        return Some(o.data.clone());
    }
    let card = Card::parse(&o.data).ok()?;
    let mut c = match version {
        Some(v @ ("3.0" | "4.0")) => card.as_version(v),
        _ => card.card.clone(),
    };
    if !props.is_empty() {
        // VERSION, UID and FN always stay, so the card stays valid.
        c.props.retain(|p| {
            matches!(p.name.as_str(), "VERSION" | "UID" | "FN") || props.contains(&p.name)
        });
    }
    Some(c.serialize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_tokens() {
        assert_eq!(http_date(1_797_076_800), "Sat, 12 Dec 2026 12:00:00 GMT");
        let c = Collection {
            id: 7,
            owner: db::Owner {
                id: 1,
                address: "a@example.com".into(),
            },
            kind: Kind::Calendar,
            slug: "x".into(),
            displayname: String::new(),
            description: String::new(),
            color: String::new(),
            order: 0,
            timezone: String::new(),
            components: vec![],
            transparent: false,
            revision: 42,
            min_revision: 0,
            created_at: 0,
        };
        assert_eq!(parse_sync_token(&c, &sync_token(&c)), Some(42));
        assert_eq!(parse_sync_token(&c, "urn:rexmail:sync:8:42"), None);
        assert_eq!(parse_sync_token(&c, "garbage"), None);
    }
}

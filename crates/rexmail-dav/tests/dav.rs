//! CalDAV and CardDAV through the router, the way calendar and contacts
//! apps use them.

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode},
};
use base64::Engine as _;
use http_body_util::BodyExt as _;
use rexmail_dav::{Dav, db::Owner};
use rexmail_store::Store;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tower::ServiceExt as _;

const PASSWORD: &str = "a long password 1";

struct T {
    app: Router,
    store: Store,
    dav: Arc<Dav>,
    _dir: tempfile::TempDir,
}

fn ip(_: &axum::http::Extensions) -> Option<IpAddr> {
    Some("192.0.2.10".parse().unwrap())
}

fn basic(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    )
}

struct Res {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl T {
    fn new() -> T {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.add_domain("example.com").unwrap();
        let hash = rexmail_auth::hash_password(PASSWORD).unwrap();
        for a in ["ana@example.com", "bob@example.com", "eve@example.com"] {
            store.create_account(a, &hash).unwrap();
        }
        let auth = Arc::new(rexmail_auth::Authenticator::new(
            store.clone(),
            50,
            Duration::from_secs(60),
        ));
        let dav = Arc::new(Dav::open(dir.path(), store.clone(), auth, None).unwrap());
        let app = rexmail_dav::routes(dav.clone(), ip);
        T {
            app,
            store,
            dav,
            _dir: dir,
        }
    }

    fn owner(&self, addr: &str) -> Owner {
        let a = self.store.account_by_address(addr).unwrap().unwrap();
        Owner {
            id: a.id,
            address: a.address,
        }
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        user: Option<&str>,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Res {
        let mut b = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).unwrap())
            .uri(path)
            .header("host", "mail.example.com");
        if let Some(u) = user {
            b = b.header("authorization", basic(u, PASSWORD));
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let res = self
            .app
            .clone()
            .oneshot(b.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        // Unfolded, so long iCalendar lines can be matched whole.
        let body = String::from_utf8_lossy(&bytes).replace("\r\n ", "");
        Res {
            status,
            headers,
            body,
        }
    }

    async fn ana(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Res {
        self.send(method, path, Some("ana@example.com"), headers, body)
            .await
    }
}

const ANA_CAL: &str = "/dav/calendars/ana@example.com/default/";
const ANA_BOOK: &str = "/dav/addressbooks/ana@example.com/default/";

fn event(uid: &str, start: &str, end: &str, extra: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:{start}\r\nDTEND:{end}\r\nSUMMARY:Event {uid}\r\n{extra}END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn vcard(uid: &str, name: &str, version: &str) -> String {
    format!(
        "BEGIN:VCARD\r\nVERSION:{version}\r\nUID:{uid}\r\nFN:{name}\r\nEMAIL:{uid}@example.org\r\nEND:VCARD\r\n"
    )
}

const PROPFIND_HOME: &str = r#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><d:current-user-principal/><c:calendar-home-set/><card:addressbook-home-set/><c:calendar-user-address-set/><c:schedule-inbox-URL/><c:schedule-outbox-URL/><d:displayname/></d:prop></d:propfind>"#;

#[tokio::test]
async fn discovery_and_auth() {
    let t = T::new();
    let r = t
        .send("PROPFIND", "/.well-known/caldav", None, &[], "")
        .await;
    assert_eq!(r.status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(r.headers["location"], "/dav/");
    let r = t.send("OPTIONS", "/dav/", None, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers["dav"]
            .to_str()
            .unwrap()
            .contains("calendar-access")
    );
    let r = t.send("PROPFIND", "/dav/", None, &[], PROPFIND_HOME).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(
        r.headers["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Basic")
    );
    let r = t
        .ana("PROPFIND", "/dav/", &[("depth", "0")], PROPFIND_HOME)
        .await;
    assert_eq!(r.status, StatusCode::MULTI_STATUS);
    assert!(
        r.body.contains(
            "<d:current-user-principal><d:href>/dav/principals/ana@example.com/</d:href>"
        ),
        "{}",
        r.body
    );
    let r = t
        .ana(
            "PROPFIND",
            "/dav/principals/ana@example.com/",
            &[("depth", "0")],
            PROPFIND_HOME,
        )
        .await;
    assert!(
        r.body
            .contains("<c:calendar-home-set><d:href>/dav/calendars/ana@example.com/</d:href>")
    );
    assert!(r.body.contains(
        "<card:addressbook-home-set><d:href>/dav/addressbooks/ana@example.com/</d:href>"
    ));
    assert!(r.body.contains("<d:href>mailto:ana@example.com</d:href>"));
    assert!(
        r.body.contains(
            "<c:schedule-inbox-URL><d:href>/dav/calendars/ana@example.com/inbox/</d:href>"
        )
    );

    // The default calendar, inbox, outbox and address book are there.
    let r = t
        .ana("PROPFIND", "/dav/calendars/ana@example.com/", &[("depth", "1")], r#"<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:displayname/><d:current-user-privilege-set/><d:sync-token/></d:prop></d:propfind>"#)
        .await;
    assert!(
        r.body
            .contains("<d:href>/dav/calendars/ana@example.com/default/</d:href>"),
        "{}",
        r.body
    );
    assert!(r.body.contains("<c:schedule-inbox/>"));
    assert!(r.body.contains("<c:schedule-outbox/>"));
    assert!(r.body.contains("<d:displayname>Calendar</d:displayname>"));
    assert!(r.body.contains("<d:privilege><d:write/></d:privilege>"));
    let r = t
        .ana(
            "PROPFIND",
            "/dav/addressbooks/ana@example.com/",
            &[("depth", "1")],
            "",
        )
        .await;
    assert!(r.body.contains("<card:addressbook/>"), "{}", r.body);
    // Depth infinity is refused.
    let r = t
        .ana(
            "PROPFIND",
            "/dav/calendars/ana@example.com/",
            &[("depth", "infinity")],
            "",
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("propfind-finite-depth"));
    // Cross-site browser requests are refused.
    let r = t
        .ana(
            "PROPFIND",
            "/dav/",
            &[("origin", "https://evil.example.net")],
            "",
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn app_passwords_and_second_factor() {
    let t = T::new();
    let ana = t.owner("ana@example.com");
    t.store
        .set_totp_secret(ana.id, Some(b"12345678901234567890"))
        .unwrap();
    let r = t.ana("PROPFIND", "/dav/", &[], "").await;
    assert_eq!(
        r.status,
        StatusCode::UNAUTHORIZED,
        "account password alone isn't enough now"
    );
    assert!(r.body.contains("app password"));
    t.store
        .add_app_password(
            ana.id,
            "Phone",
            "abcd-efgh-ijkl-mnop",
            &[rexmail_store::Protocol::Imap],
        )
        .unwrap();
    let with = |p: &str| vec![("authorization".to_owned(), basic("ana@example.com", p))];
    let h = with("abcd-efgh-ijkl-mnop");
    let r = t
        .send("PROPFIND", "/dav/", None, &[(&h[0].0, &h[0].1)], "")
        .await;
    assert_eq!(
        r.status,
        StatusCode::UNAUTHORIZED,
        "an IMAP app password doesn't open calendars"
    );
    t.store
        .add_app_password(
            ana.id,
            "Calendar",
            "qrst-uvwx-yzab-cdef",
            &[rexmail_store::Protocol::Dav],
        )
        .unwrap();
    let h = with("qrst uvwx yzab cdef");
    let r = t
        .send("PROPFIND", "/dav/", None, &[(&h[0].0, &h[0].1)], "")
        .await;
    assert_eq!(r.status, StatusCode::MULTI_STATUS);
}

#[tokio::test]
async fn events_crud_and_preconditions() {
    let t = T::new();
    let path = format!("{ANA_CAL}a.ics");
    let ev = event("a", "20261210T100000Z", "20261210T110000Z", "");
    let r = t
        .ana(
            "PUT",
            &path,
            &[("content-type", "text/calendar"), ("if-none-match", "*")],
            &ev,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let etag = r.headers["etag"].to_str().unwrap().to_owned();
    let r = t.ana("PUT", &path, &[("if-none-match", "*")], &ev).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    let r = t.ana("GET", &path, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, ev);
    assert_eq!(r.headers["etag"].to_str().unwrap(), etag);
    assert!(
        r.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/calendar")
    );
    let r = t.ana("GET", &path, &[("if-none-match", &etag)], "").await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    let r = t.ana("HEAD", &path, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.is_empty());

    let ev2 = event("a", "20261210T120000Z", "20261210T130000Z", "");
    let r = t
        .ana("PUT", &path, &[("if-match", "\"stale\"")], &ev2)
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    let r = t.ana("PUT", &path, &[("if-match", &etag)], &ev2).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let etag2 = r.headers["etag"].to_str().unwrap().to_owned();
    assert_ne!(etag, etag2);

    // The same UID under another name.
    let r = t
        .ana("PUT", &format!("{ANA_CAL}other.ics"), &[], &ev2)
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.body.contains("no-uid-conflict") && r.body.contains("/default/a.ics"),
        "{}",
        r.body
    );
    // Not iCalendar.
    let r = t
        .ana("PUT", &format!("{ANA_CAL}bad.ics"), &[], "hello")
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("valid-calendar-data"));
    let r = t
        .ana(
            "PUT",
            &format!("{ANA_CAL}bad.ics"),
            &[("content-type", "text/html")],
            &ev,
        )
        .await;
    assert!(r.body.contains("supported-calendar-data"));
    let mixed = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:x\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:y\r\nRECURRENCE-ID:20260101T000000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let r = t
        .ana("PUT", &format!("{ANA_CAL}mixed.ics"), &[], mixed)
        .await;
    assert!(r.body.contains("valid-calendar-object-resource"));

    let r = t
        .ana("DELETE", &path, &[("if-match", "\"stale\"")], "")
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    let r = t.ana("DELETE", &path, &[("if-match", &etag2)], "").await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = t.ana("GET", &path, &[], "").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // A PUT into a calendar that isn't there.
    let r = t
        .ana("PUT", "/dav/calendars/ana@example.com/nope/a.ics", &[], &ev)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn calendars_mkcalendar_proppatch_delete() {
    let t = T::new();
    let body = r#"<?xml version="1.0"?><c:mkcalendar xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:i="http://apple.com/ns/ical/"><d:set><d:prop><d:displayname>Tasks</d:displayname><i:calendar-color>#00FF00</i:calendar-color><c:supported-calendar-component-set><c:comp name="VTODO"/></c:supported-calendar-component-set></d:prop></d:set></c:mkcalendar>"#;
    let r = t
        .ana(
            "MKCALENDAR",
            "/dav/calendars/ana@example.com/tasks/",
            &[],
            body,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let r = t
        .ana(
            "MKCALENDAR",
            "/dav/calendars/ana@example.com/tasks/",
            &[],
            body,
        )
        .await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    let r = t
        .ana(
            "MKCALENDAR",
            "/dav/calendars/ana@example.com/bad%20name/",
            &[],
            body,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = t
        .ana(
            "MKCALENDAR",
            "/dav/calendars/ana@example.com/inbox/",
            &[],
            "",
        )
        .await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);

    // Events don't go in a task list.
    let r = t
        .ana(
            "PUT",
            "/dav/calendars/ana@example.com/tasks/e.ics",
            &[],
            &event("e", "20261201T100000Z", "20261201T110000Z", ""),
        )
        .await;
    assert!(
        r.body.contains("supported-calendar-component"),
        "{}",
        r.body
    );
    let todo = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:t1\r\nSUMMARY:Buy milk\r\nDUE:20261215T170000Z\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    let r = t
        .ana(
            "PUT",
            "/dav/calendars/ana@example.com/tasks/t1.ics",
            &[],
            todo,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);

    let patch = r#"<d:propertyupdate xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:i="http://apple.com/ns/ical/" xmlns:z="urn:example:z"><d:set><d:prop><d:displayname>To do</d:displayname><i:calendar-order>3</i:calendar-order><z:custom>hello</z:custom></d:prop></d:set></d:propertyupdate>"#;
    let r = t
        .ana(
            "PROPPATCH",
            "/dav/calendars/ana@example.com/tasks/",
            &[],
            patch,
        )
        .await;
    assert_eq!(r.status, StatusCode::MULTI_STATUS);
    assert!(
        r.body.contains("200 OK") && !r.body.contains("424"),
        "{}",
        r.body
    );
    let r = t
        .ana("PROPFIND", "/dav/calendars/ana@example.com/tasks/", &[("depth", "0")], r#"<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:i="http://apple.com/ns/ical/" xmlns:z="urn:example:z"><d:prop><d:displayname/><i:calendar-color/><i:calendar-order/><z:custom/><z:missing/><c:supported-calendar-component-set/></d:prop></d:propfind>"#)
        .await;
    assert!(
        r.body.contains("<d:displayname>To do</d:displayname>"),
        "{}",
        r.body
    );
    assert!(
        r.body
            .contains("<ical:calendar-color>#00FF00</ical:calendar-color>")
    );
    assert!(
        r.body
            .contains("<ical:calendar-order>3</ical:calendar-order>")
    );
    assert!(r.body.contains(">hello</x0:custom>"), "{}", r.body);
    assert!(r.body.contains("<c:comp name=\"VTODO\"/>"));
    assert!(r.body.contains("404 Not Found"));
    // One bad property spoils the batch.
    let bad = r#"<d:propertyupdate xmlns:d="DAV:" xmlns:i="http://apple.com/ns/ical/"><d:set><d:prop><d:displayname>X</d:displayname><d:getetag>"x"</d:getetag></d:prop></d:set></d:propertyupdate>"#;
    let r = t
        .ana(
            "PROPPATCH",
            "/dav/calendars/ana@example.com/tasks/",
            &[],
            bad,
        )
        .await;
    assert!(
        r.body.contains("403 Forbidden") && r.body.contains("424 Failed Dependency"),
        "{}",
        r.body
    );
    let r = t
        .ana(
            "PROPFIND",
            "/dav/calendars/ana@example.com/tasks/",
            &[("depth", "0")],
            "",
        )
        .await;
    assert!(r.body.contains("<d:displayname>To do</d:displayname>"));

    // A plain MKCOL makes an address book in the contacts home only.
    let r = t
        .ana("MKCOL", "/dav/addressbooks/ana@example.com/work/", &[], "")
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let r = t
        .ana("MKCOL", "/dav/calendars/ana@example.com/plain/", &[], "")
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let ext = r#"<d:mkcol xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:set><d:prop><d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Ext</d:displayname></d:prop></d:set></d:mkcol>"#;
    let r = t
        .ana("MKCOL", "/dav/calendars/ana@example.com/ext/", &[], ext)
        .await;
    assert_eq!(r.status, StatusCode::CREATED);

    let r = t
        .ana("DELETE", "/dav/calendars/ana@example.com/tasks/", &[], "")
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = t
        .ana(
            "GET",
            "/dav/calendars/ana@example.com/tasks/t1.ics",
            &[],
            "",
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = t
        .ana("DELETE", "/dav/calendars/ana@example.com/inbox/", &[], "")
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn queries_multiget_and_expand() {
    let t = T::new();
    let weekly = event(
        "w",
        "20261201T090000Z",
        "20261201T100000Z",
        "RRULE:FREQ=WEEKLY;COUNT=10\r\n",
    );
    for (name, data) in [
        ("w.ics", weekly),
        (
            "x.ics",
            event("x", "20261205T090000Z", "20261205T100000Z", ""),
        ),
        (
            "y.ics",
            event("y", "20270301T090000Z", "20270301T100000Z", ""),
        ),
    ] {
        let r = t.ana("PUT", &format!("{ANA_CAL}{name}"), &[], &data).await;
        assert_eq!(r.status, StatusCode::CREATED);
    }
    let todo = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:t\r\nSUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    t.ana("PUT", &format!("{ANA_CAL}t.ics"), &[], todo).await;

    let q = |start: &str, end: &str| {
        format!(
            r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range start="{start}" end="{end}"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"#
        )
    };
    let r = t
        .ana(
            "REPORT",
            ANA_CAL,
            &[("depth", "1")],
            &q("20261222T000000Z", "20261223T000000Z"),
        )
        .await;
    assert_eq!(r.status, StatusCode::MULTI_STATUS);
    assert!(
        r.body.contains("/default/w.ics"),
        "the 4th week: {}",
        r.body
    );
    assert!(!r.body.contains("/default/x.ics"));
    assert!(!r.body.contains("/default/t.ics"));
    let r = t
        .ana(
            "REPORT",
            ANA_CAL,
            &[("depth", "1")],
            &q("20270101T000000Z", "20280101T000000Z"),
        )
        .await;
    assert!(
        r.body.contains("/default/y.ics") && r.body.contains("/default/w.ics"),
        "{}",
        r.body
    );
    assert!(!r.body.contains("/default/x.ics"));

    let tasks = r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VTODO"/></c:comp-filter></c:filter></c:calendar-query>"#;
    let r = t.ana("REPORT", ANA_CAL, &[("depth", "1")], tasks).await;
    assert!(r.body.contains("/default/t.ics") && r.body.contains("SUMMARY:Task"));
    assert!(!r.body.contains("/default/w.ics"));

    let bad = r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="SUMMARY"><c:text-match collation="i;nope">x</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"#;
    let r = t.ana("REPORT", ANA_CAL, &[("depth", "1")], bad).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("supported-collation"));

    let expand = r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><c:calendar-data><c:expand start="20261201T000000Z" end="20261216T000000Z"/></c:calendar-data></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="UID"><c:text-match collation="i;octet" match-type="equals">w</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"#;
    let r = t.ana("REPORT", ANA_CAL, &[("depth", "1")], expand).await;
    assert_eq!(r.body.matches("RECURRENCE-ID:").count(), 3, "{}", r.body);
    assert!(!r.body.contains("RRULE"));

    let mg = format!(
        r#"<c:calendar-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data/></d:prop><d:href>{ANA_CAL}x.ics</d:href><d:href>https://mail.example.com{ANA_CAL}y.ics</d:href><d:href>{ANA_CAL}missing.ics</d:href><d:href>/dav/calendars/bob@example.com/default/x.ics</d:href></c:calendar-multiget>"#
    );
    let r = t.ana("REPORT", ANA_CAL, &[], &mg).await;
    assert!(
        r.body.contains("UID:x") && r.body.contains("UID:y"),
        "{}",
        r.body
    );
    assert_eq!(r.body.matches("404 Not Found").count(), 2);

    let fb = r#"<c:free-busy-query xmlns:c="urn:ietf:params:xml:ns:caldav"><c:time-range start="20261201T000000Z" end="20261209T000000Z"/></c:free-busy-query>"#;
    let r = t.ana("REPORT", ANA_CAL, &[], fb).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.body
            .contains("FREEBUSY:20261201T090000Z/20261201T100000Z"),
        "{}",
        r.body
    );
    assert!(
        r.body
            .contains("FREEBUSY:20261205T090000Z/20261205T100000Z")
    );
    assert!(
        r.body
            .contains("FREEBUSY:20261208T090000Z/20261208T100000Z")
    );

    // The whole calendar as one file.
    let r = t.ana("GET", ANA_CAL, &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body.matches("BEGIN:VEVENT").count(), 3);
    assert_eq!(r.body.matches("BEGIN:VCALENDAR").count(), 1);
}

#[tokio::test]
async fn sync_collection_and_ctag() {
    let t = T::new();
    let sync = |token: &str| {
        format!(
            r#"<d:sync-collection xmlns:d="DAV:"><d:sync-token>{token}</d:sync-token><d:sync-level>1</d:sync-level><d:prop><d:getetag/></d:prop></d:sync-collection>"#
        )
    };
    let token_of = |body: &str| {
        let s = body.split("<d:sync-token>").nth(1).unwrap();
        s.split("</d:sync-token>").next().unwrap().to_owned()
    };
    t.ana(
        "PUT",
        &format!("{ANA_BOOK}a.vcf"),
        &[],
        &vcard("a", "Ana", "3.0"),
    )
    .await;
    t.ana(
        "PUT",
        &format!("{ANA_BOOK}b.vcf"),
        &[],
        &vcard("b", "Bob", "4.0"),
    )
    .await;
    let r = t.ana("REPORT", ANA_BOOK, &[], &sync("")).await;
    assert_eq!(r.status, StatusCode::MULTI_STATUS);
    assert!(r.body.contains("a.vcf") && r.body.contains("b.vcf"));
    let t1 = token_of(&r.body);
    let r = t.ana("REPORT", ANA_BOOK, &[], &sync(&t1)).await;
    assert!(!r.body.contains(".vcf"), "nothing changed: {}", r.body);
    assert_eq!(token_of(&r.body), t1);

    t.ana(
        "PUT",
        &format!("{ANA_BOOK}c.vcf"),
        &[],
        &vcard("c", "Cat", "3.0"),
    )
    .await;
    t.ana("DELETE", &format!("{ANA_BOOK}a.vcf"), &[], "").await;
    let r = t.ana("REPORT", ANA_BOOK, &[], &sync(&t1)).await;
    assert!(
        r.body.contains("c.vcf") && !r.body.contains("b.vcf"),
        "{}",
        r.body
    );
    assert!(r.body.contains("<d:href>/dav/addressbooks/ana@example.com/default/a.vcf</d:href><d:status>HTTP/1.1 404 Not Found</d:status>"));
    let t2 = token_of(&r.body);
    assert_ne!(t1, t2);

    let r = t
        .ana("REPORT", ANA_BOOK, &[], &sync("urn:rexmail:sync:999:1"))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("valid-sync-token"));
    let r = t
        .ana("PROPFIND", ANA_BOOK, &[("depth", "0")], r#"<d:propfind xmlns:d="DAV:" xmlns:cs="http://calendarserver.org/ns/"><d:prop><cs:getctag/><d:sync-token/></d:prop></d:propfind>"#)
        .await;
    assert!(
        r.body
            .contains(&format!("<d:sync-token>{t2}</d:sync-token>"))
    );
    assert!(r.body.contains("<cs:getctag>"));
}

#[tokio::test]
async fn contacts() {
    let t = T::new();
    let r = t
        .ana(
            "PUT",
            &format!("{ANA_BOOK}ana.vcf"),
            &[("content-type", "text/vcard; charset=utf-8")],
            &vcard("ana", "Ana Pop", "3.0"),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    t.ana(
        "PUT",
        &format!("{ANA_BOOK}bob.vcf"),
        &[],
        &vcard("bob", "Bob Ionescu", "4.0"),
    )
    .await;
    let r = t
        .ana(
            "PUT",
            &format!("{ANA_BOOK}bad.vcf"),
            &[],
            "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:x\r\nEND:VCARD\r\n",
        )
        .await;
    assert!(r.body.contains("valid-address-data"));
    let r = t
        .ana(
            "PUT",
            &format!("{ANA_BOOK}dup.vcf"),
            &[],
            &vcard("ana", "Again", "3.0"),
        )
        .await;
    assert!(r.body.contains("no-uid-conflict"));

    let q = r#"<card:addressbook-query xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/><card:address-data/></d:prop><card:filter><card:prop-filter name="FN"><card:text-match match-type="starts-with">bob</card:text-match></card:prop-filter></card:filter></card:addressbook-query>"#;
    let r = t.ana("REPORT", ANA_BOOK, &[("depth", "1")], q).await;
    assert!(
        r.body.contains("bob.vcf") && !r.body.contains("ana.vcf"),
        "{}",
        r.body
    );
    assert!(r.body.contains("FN:Bob Ionescu"));

    let limited = r#"<card:addressbook-query xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><d:getetag/></d:prop><card:filter/><card:limit><card:nresults>1</card:nresults></card:limit></card:addressbook-query>"#;
    let r = t.ana("REPORT", ANA_BOOK, &[("depth", "1")], limited).await;
    assert!(r.body.contains("507 Insufficient Storage"), "{}", r.body);

    let mg = format!(
        r#"<card:addressbook-multiget xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><card:address-data content-type="text/vcard" version="4.0"/></d:prop><d:href>{ANA_BOOK}ana.vcf</d:href></card:addressbook-multiget>"#
    );
    let r = t.ana("REPORT", ANA_BOOK, &[], &mg).await;
    assert!(
        r.body.contains("VERSION:4.0") && r.body.contains("UID:ana"),
        "{}",
        r.body
    );

    let r = t
        .ana("PROPFIND", ANA_BOOK, &[("depth", "0")], r#"<d:propfind xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:prop><card:supported-address-data/><card:max-resource-size/><d:supported-report-set/></d:prop></d:propfind>"#)
        .await;
    assert!(r.body.contains("version=\"3.0\"") && r.body.contains("version=\"4.0\""));
    assert!(r.body.contains("<card:addressbook-multiget/>"));
    // Calendar reports don't run on address books.
    let r = t
        .ana("REPORT", ANA_BOOK, &[], r#"<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav"><c:filter/></c:calendar-query>"#)
        .await;
    assert!(r.body.contains("supported-report"));

    // Moving a contact to another address book.
    t.ana("MKCOL", "/dav/addressbooks/ana@example.com/work/", &[], "")
        .await;
    let r = t
        .ana(
            "MOVE",
            &format!("{ANA_BOOK}bob.vcf"),
            &[(
                "destination",
                "https://mail.example.com/dav/addressbooks/ana@example.com/work/bob.vcf",
            )],
            "",
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(
        t.ana("GET", &format!("{ANA_BOOK}bob.vcf"), &[], "")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.ana(
            "GET",
            "/dav/addressbooks/ana@example.com/work/bob.vcf",
            &[],
            ""
        )
        .await
        .status,
        StatusCode::OK
    );
    let r = t
        .ana(
            "COPY",
            "/dav/addressbooks/ana@example.com/work/bob.vcf",
            &[(
                "destination",
                "/dav/calendars/ana@example.com/default/bob.ics",
            )],
            "",
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "contacts don't go in calendars"
    );
}

#[tokio::test]
async fn other_accounts_stay_out() {
    let t = T::new();
    t.ana(
        "PUT",
        &format!("{ANA_CAL}secret.ics"),
        &[],
        &event("s", "20261201T100000Z", "20261201T110000Z", ""),
    )
    .await;
    let bob = |m: &'static str, p: String| {
        let t = &t;
        async move { t.send(m, &p, Some("bob@example.com"), &[], "").await }
    };
    for p in [
        format!("{ANA_CAL}secret.ics"),
        ANA_CAL.to_owned(),
        "/dav/calendars/ana@example.com/".to_owned(),
        "/dav/principals/ana@example.com/".to_owned(),
        "/dav/calendars/bob@example.com/../ana@example.com/default/secret.ics".to_owned(),
        "/dav/calendars/bob@example.com/%2e%2e/ana@example.com/".to_owned(),
        "/dav/calendars/bob@example.com/default/..%2Fsecret.ics".to_owned(),
    ] {
        for m in ["GET", "PROPFIND", "DELETE"] {
            let r = bob(m, p.clone()).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{m} {p}");
        }
    }
    let r = t
        .send(
            "PUT",
            &format!("{ANA_CAL}evil.ics"),
            Some("bob@example.com"),
            &[],
            &event("e", "20261201T100000Z", "20261201T110000Z", ""),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Ana's own data is untouched.
    assert_eq!(
        t.ana("GET", &format!("{ANA_CAL}secret.ics"), &[], "")
            .await
            .status,
        StatusCode::OK
    );
    // Shared collections can't be reached by guessing their id.
    let id = t.dav.panel_list(&t.owner("ana@example.com")).unwrap()[0].id;
    let r = t
        .send(
            "PROPFIND",
            &format!("/dav/calendars/bob@example.com/shared-{id}/"),
            Some("bob@example.com"),
            &[],
            "",
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // A principal search finds only oneself.
    let r = t
        .send("REPORT", "/dav/principals/bob@example.com/", Some("bob@example.com"), &[], r#"<d:principal-property-search xmlns:d="DAV:"><d:property-search><d:prop><d:displayname/></d:prop><d:match>ana</d:match></d:property-search><d:prop><d:displayname/></d:prop></d:principal-property-search>"#)
        .await;
    assert!(!r.body.contains("ana@example.com"), "{}", r.body);
}

#[tokio::test]
async fn sharing() {
    let t = T::new();
    let ana = t.owner("ana@example.com");
    let bob = t.owner("bob@example.com");
    t.ana(
        "PUT",
        &format!("{ANA_CAL}e.ics"),
        &[],
        &event("e", "20261201T100000Z", "20261201T110000Z", ""),
    )
    .await;
    let cal = t
        .dav
        .panel_list(&ana)
        .unwrap()
        .into_iter()
        .find(|c| c.kind == "calendar")
        .unwrap();
    assert!(
        t.dav
            .panel_share(&ana, cal.id, "ana@example.com", false)
            .is_err(),
        "not with oneself"
    );
    assert!(
        t.dav
            .panel_share(&ana, cal.id, "nobody@example.com", false)
            .is_err()
    );
    assert!(
        t.dav
            .panel_share(&bob, cal.id, "eve@example.com", false)
            .is_err(),
        "only the owner shares"
    );
    let info = t
        .dav
        .panel_share(&ana, cal.id, "bob@example.com", false)
        .unwrap();
    assert_eq!(info.shares.len(), 1);

    let shared = format!("/dav/calendars/bob@example.com/shared-{}/", cal.id);
    let as_bob = |m: &'static str, p: String, body: String| {
        let t = &t;
        async move {
            t.send(m, &p, Some("bob@example.com"), &[("depth", "1")], &body)
                .await
        }
    };
    let r = as_bob(
        "PROPFIND",
        "/dav/calendars/bob@example.com/".into(),
        String::new(),
    )
    .await;
    assert!(r.body.contains(&shared), "{}", r.body);
    let r = as_bob("GET", format!("{shared}e.ics"), String::new()).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = as_bob(
        "PUT",
        format!("{shared}x.ics"),
        event("x", "20261201T100000Z", "20261201T110000Z", ""),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "read only");
    let r = as_bob("DELETE", format!("{shared}e.ics"), String::new()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = as_bob("PROPPATCH", shared.clone(), r#"<d:propertyupdate xmlns:d="DAV:"><d:set><d:prop><d:displayname>Mine</d:displayname></d:prop></d:set></d:propertyupdate>"#.into()).await;
    assert!(r.body.contains("403 Forbidden"));

    t.dav
        .panel_share(&ana, cal.id, "bob@example.com", true)
        .unwrap();
    let r = as_bob(
        "PUT",
        format!("{shared}x.ics"),
        event("x", "20261201T100000Z", "20261201T110000Z", ""),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(
        t.ana("GET", &format!("{ANA_CAL}x.ics"), &[], "")
            .await
            .status,
        StatusCode::OK
    );
    let list = t.dav.panel_list(&bob).unwrap();
    assert!(
        list.iter()
            .any(|c| c.shared_by.as_deref() == Some("ana@example.com") && c.writable)
    );

    // Bob removes it from his list; Ana's calendar stays.
    let r = as_bob("DELETE", shared.clone(), String::new()).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        as_bob("GET", format!("{shared}e.ics"), String::new())
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        t.ana("GET", &format!("{ANA_CAL}e.ics"), &[], "")
            .await
            .status,
        StatusCode::OK
    );

    // Ana's account goes away: so do her calendars.
    t.store.delete_account("ana@example.com").unwrap();
    t.dav.sweep().unwrap();
    assert!(t.dav.db.collection_by_id(cal.id).unwrap().is_none());
}

#[tokio::test]
async fn scheduling_between_local_accounts() {
    let t = T::new();
    let invite = event(
        "meet",
        "20261210T100000Z",
        "20261210T110000Z",
        "ORGANIZER;CN=Ana:mailto:ana@example.com\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:ana@example.com\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bob@example.com\r\nATTENDEE:mailto:ghost@example.com\r\n",
    );
    let r = t
        .ana("PUT", &format!("{ANA_CAL}meet.ics"), &[], &invite)
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert!(
        r.headers.get("etag").is_none(),
        "the server changed the data"
    );
    assert!(r.headers.get("schedule-tag").is_some());
    let r = t.ana("GET", &format!("{ANA_CAL}meet.ics"), &[], "").await;
    assert!(
        r.body
            .contains("SCHEDULE-STATUS=1.2:mailto:bob@example.com"),
        "{}",
        r.body
    );
    assert!(
        r.body
            .contains("SCHEDULE-STATUS=3.7:mailto:ghost@example.com")
    );
    let ana_tag = r.headers["schedule-tag"].to_str().unwrap().to_owned();

    // Bob has it in his calendar and his inbox.
    let bob = |m: &str, p: &str, h: &[(&str, &str)], body: &str| {
        let (m, p, h, body) = (
            m.to_owned(),
            p.to_owned(),
            h.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect::<Vec<_>>(),
            body.to_owned(),
        );
        let t = &t;
        async move {
            let h: Vec<(&str, &str)> = h.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
            t.send(&m, &p, Some("bob@example.com"), &h, &body).await
        }
    };
    let q = r#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"/></c:filter></c:calendar-query>"#;
    let r = bob(
        "REPORT",
        "/dav/calendars/bob@example.com/default/",
        &[("depth", "1")],
        q,
    )
    .await;
    assert!(r.body.contains("UID:meet"), "{}", r.body);
    let href = r
        .body
        .split("<d:href>")
        .nth(1)
        .unwrap()
        .split("</d:href>")
        .next()
        .unwrap()
        .to_owned();
    let r = bob(
        "REPORT",
        "/dav/calendars/bob@example.com/inbox/",
        &[("depth", "1")],
        q,
    )
    .await;
    assert!(r.body.contains("METHOD:REQUEST"), "{}", r.body);

    // Bob accepts.
    let mine = bob("GET", &href, &[], "").await.body;
    let accepted = mine.replace(
        "PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bob",
        "PARTSTAT=ACCEPTED:mailto:bob",
    );
    assert_ne!(mine, accepted);
    let r = bob("PUT", &href, &[], &accepted).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = t.ana("GET", &format!("{ANA_CAL}meet.ics"), &[], "").await;
    assert!(
        r.body
            .contains("PARTSTAT=ACCEPTED;SCHEDULE-STATUS=2.0:mailto:bob@example.com"),
        "{}",
        r.body
    );
    assert_eq!(
        r.headers["schedule-tag"].to_str().unwrap(),
        ana_tag,
        "a reply doesn't change the schedule tag"
    );
    let r = t
        .ana(
            "REPORT",
            "/dav/calendars/ana@example.com/inbox/",
            &[("depth", "1")],
            q,
        )
        .await;
    assert!(r.body.contains("METHOD:REPLY"));

    // Ana moves the meeting; Bob's answer stays only if the time didn't change.
    let current = t.ana("GET", &format!("{ANA_CAL}meet.ics"), &[], "").await;
    let moved = current
        .body
        .replace("SUMMARY:Event meet", "SUMMARY:Moved meeting");
    let r = t
        .ana(
            "PUT",
            &format!("{ANA_CAL}meet.ics"),
            &[("if-schedule-tag-match", &ana_tag)],
            &moved,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    let r = bob("GET", &href, &[], "").await;
    assert!(r.body.contains("SUMMARY:Moved meeting"));
    assert!(
        r.body.contains("PARTSTAT=ACCEPTED:mailto:bob@example.com"),
        "{}",
        r.body
    );
    let r = t
        .ana(
            "PUT",
            &format!("{ANA_CAL}meet.ics"),
            &[("if-schedule-tag-match", "\"old\"")],
            &moved,
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);

    // Ana cancels.
    let r = t
        .ana("DELETE", &format!("{ANA_CAL}meet.ics"), &[], "")
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = bob("GET", &href, &[], "").await;
    assert!(r.body.contains("STATUS:CANCELLED"), "{}", r.body);

    // Free-busy through the outbox.
    t.ana(
        "PUT",
        &format!("{ANA_CAL}busy.ics"),
        &[],
        &event("busy", "20261211T090000Z", "20261211T093000Z", ""),
    )
    .await;
    let fb = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb1\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261211T000000Z\r\nDTEND:20261212T000000Z\r\nORGANIZER:mailto:bob@example.com\r\nATTENDEE:mailto:ana@example.com\r\nATTENDEE:mailto:someone@example.net\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let r = bob(
        "POST",
        "/dav/calendars/bob@example.com/outbox/",
        &[("content-type", "text/calendar")],
        fb,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body
            .contains("FREEBUSY:20261211T090000Z/20261211T093000Z"),
        "{}",
        r.body
    );
    assert!(r.body.contains("3.7;Invalid calendar user"));
    let spoof = fb.replace("ORGANIZER:mailto:bob", "ORGANIZER:mailto:ana");
    let r = bob(
        "POST",
        "/dav/calendars/bob@example.com/outbox/",
        &[("content-type", "text/calendar")],
        &spoof,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn limits() {
    let t = T::new();
    let big = "x".repeat(rexmail_dav::MAX_BODY + 1);
    let r = t.ana("PUT", &format!("{ANA_CAL}big.ics"), &[], &big).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    let big = "x".repeat(rexmail_dav::MAX_RESOURCE + 1);
    let r = t.ana("PUT", &format!("{ANA_CAL}big.ics"), &[], &big).await;
    assert!(r.body.contains("max-resource-size"));
    let hrefs: String = (0..1001)
        .map(|i| format!("<d:href>{ANA_CAL}{i}.ics</d:href>"))
        .collect();
    let mg = format!(
        r#"<c:calendar-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/></d:prop>{hrefs}</c:calendar-multiget>"#
    );
    let r = t.ana("REPORT", ANA_CAL, &[], &mg).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = t
        .ana(
            "PROPFIND",
            "/dav/",
            &[],
            "<!DOCTYPE x [<!ENTITY a \"b\">]><x/>",
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = t.ana("LOCK", ANA_CAL, &[], "").await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    // Too many requests at once from one account get 429.
    let mut statuses = Vec::new();
    for _ in 0..700 {
        statuses.push(t.ana("OPTIONS", "/dav/", &[], "").await.status);
    }
    assert!(
        statuses.iter().all(|s| *s == StatusCode::OK),
        "OPTIONS isn't counted"
    );
    let mut limited = false;
    for _ in 0..700 {
        if t.ana("HEAD", "/dav/", &[], "").await.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited);
}

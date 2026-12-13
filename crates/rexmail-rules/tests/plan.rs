use rexmail_rules::{Filing, Incoming, Outgoing, Rules, check};
use rexmail_store::{MailRules, Store};

fn setup() -> (tempfile::TempDir, Store, i64) {
    let d = tempfile::tempdir().unwrap();
    let st = Store::open(d.path()).unwrap();
    st.add_domain("example.com").unwrap();
    let a = st.create_account("ana@example.com", "x").unwrap().id;
    (d, st, a)
}

const MSG: &[u8] = b"From: Bob <bob@example.org>\r\nTo: ana@example.com\r\nSubject: Lunch\r\nMessage-ID: <m1@example.org>\r\n\r\nLunch on Friday?\r\n";

fn incoming<'a>(addresses: &'a [String], message: &'a [u8], spammy: bool) -> Incoming<'a> {
    Incoming {
        account_id: 0,
        address: "ana@example.com",
        display_name: "Ana",
        addresses,
        detail: None,
        mail_from: "bob@example.org",
        message,
        spam_score: Some(if spammy { 9.0 } else { 0.5 }),
        spammy,
    }
}

fn inbox() -> Filing {
    Filing {
        folder: None,
        flags: vec![],
        create: false,
    }
}

#[test]
fn nothing_set_keeps_the_message() {
    let (_d, st, a) = setup();
    let addrs = vec!["ana@example.com".to_string()];
    let mut m = incoming(&addrs, MSG, false);
    m.account_id = a;
    let p = Rules::new("mx.example.com").plan(&st, &m);
    assert_eq!(p.keep, vec![inbox()]);
    assert!(p.send.is_empty());
}

#[test]
fn forwards_and_replies_while_away() {
    let (_d, st, a) = setup();
    let r = MailRules {
        forward_to: vec!["ana.home@example.net".into()],
        forward_keep: true,
        vacation: true,
        vacation_subject: "Away \"until\" Monday".into(),
        vacation_body: "I'm away until Monday.\nAna".into(),
        ..MailRules::default()
    };
    st.set_mail_rules(a, &r).unwrap();
    let addrs = vec!["ana@example.com".to_string()];
    let mut m = incoming(&addrs, MSG, false);
    m.account_id = a;
    let rules = Rules::new("mx.example.com");
    let p = rules.plan(&st, &m);
    assert_eq!(p.keep, vec![inbox()]);
    assert!(p.send.contains(&Outgoing::Forward {
        to: "ana.home@example.net".into()
    }));
    let reply = p
        .send
        .iter()
        .find_map(|o| match o {
            Outgoing::Reply { to, message } => Some((to.clone(), message.clone())),
            _ => None,
        })
        .expect("an automatic reply");
    assert_eq!(reply.0, "bob@example.org");
    let text = String::from_utf8_lossy(&reply.1);
    assert!(text.contains("Auto-Submitted: auto-replied"), "{text}");
    assert!(text.contains("In-Reply-To: <m1@example.org>"), "{text}");
    assert!(text.contains("MIME-Version: 1.0"), "{text}");
    assert!(text.contains("I'm away until Monday."), "{text}");

    // The second message from the same sender within the days gets none.
    let p = rules.plan(&st, &m);
    assert!(!p.send.iter().any(|o| matches!(o, Outgoing::Reply { .. })));
    assert!(p.send.iter().any(|o| matches!(o, Outgoing::Forward { .. })));
}

#[test]
fn forwarding_without_a_copy_skips_the_inbox() {
    let (_d, st, a) = setup();
    let r = MailRules {
        forward_to: vec!["ana.home@example.net".into()],
        forward_keep: false,
        ..MailRules::default()
    };
    st.set_mail_rules(a, &r).unwrap();
    let addrs = vec!["ana@example.com".to_string()];
    let mut m = incoming(&addrs, MSG, false);
    m.account_id = a;
    let p = Rules::new("mx.example.com").plan(&st, &m);
    assert!(p.keep.is_empty(), "{p:?}");
    assert_eq!(p.send.len(), 1);
}

#[test]
fn no_forward_or_reply_for_spam_lists_or_loops() {
    let (_d, st, a) = setup();
    let r = MailRules {
        forward_to: vec!["ana.home@example.net".into()],
        forward_keep: false,
        vacation: true,
        vacation_body: "Away".into(),
        ..MailRules::default()
    };
    st.set_mail_rules(a, &r).unwrap();
    let addrs = vec!["ana@example.com".to_string()];
    let rules = Rules::new("mx.example.com");

    let mut m = incoming(&addrs, MSG, true);
    m.account_id = a;
    let p = rules.plan(&st, &m);
    assert_eq!(p.keep, vec![inbox()]);
    assert!(p.send.is_empty());

    let looped = [b"Delivered-To: ana@example.com\r\n".as_slice(), MSG].concat();
    let mut m = incoming(&addrs, &looped, false);
    m.account_id = a;
    let p = rules.plan(&st, &m);
    assert!(!p.send.iter().any(|o| matches!(o, Outgoing::Forward { .. })));
    assert!(!p.keep.is_empty());

    let list = [b"List-Id: <news.example.org>\r\n".as_slice(), MSG].concat();
    let mut m = incoming(&addrs, &list, false);
    m.account_id = a;
    let p = rules.plan(&st, &m);
    assert!(!p.send.iter().any(|o| matches!(o, Outgoing::Reply { .. })));
}

#[test]
fn runs_the_active_script() {
    let (_d, st, a) = setup();
    let script = r#"require ["fileinto", "imap4flags", "reject"];
if header :contains "subject" "lunch" { fileinto :flags "\\Flagged" "Food"; stop; }
if address :is "from" "spam@example.org" { reject "No thanks"; }
"#;
    check(script).unwrap();
    st.put_sieve_script(a, "main", script).unwrap();
    st.set_active_sieve(a, Some("main")).unwrap();
    let addrs = vec!["ana@example.com".to_string()];
    let mut m = incoming(&addrs, MSG, false);
    m.account_id = a;
    let rules = Rules::new("mx.example.com");
    let p = rules.plan(&st, &m);
    assert_eq!(
        p.keep,
        vec![Filing {
            folder: Some("Food".into()),
            flags: vec!["\\Flagged".into()],
            create: false
        }]
    );

    let other = b"From: spam@example.org\r\nSubject: hi\r\n\r\nx\r\n";
    let mut m = incoming(&addrs, other, false);
    m.account_id = a;
    let p = rules.plan(&st, &m);
    assert!(p.keep.is_empty());
    assert_eq!(
        p.send,
        vec![Outgoing::Reject {
            to: "bob@example.org".into(),
            reason: "No thanks".into()
        }]
    );
}

#[test]
fn a_broken_or_greedy_script_keeps_the_message() {
    let (_d, st, a) = setup();
    // Allowed when saved through the store directly, refused by check().
    let script = "require \"enotify\"; discard;";
    assert!(check(script).is_err());
    st.put_sieve_script(a, "bad", script).unwrap();
    st.set_active_sieve(a, Some("bad")).unwrap();
    let addrs = vec!["ana@example.com".to_string()];
    let mut m = incoming(&addrs, MSG, false);
    m.account_id = a;
    let p = Rules::new("mx.example.com").plan(&st, &m);
    assert_eq!(p.keep, vec![inbox()]);

    let spin = "require \"variables\"; set \"a\" \"x\"; \
        if string :matches \"${a}\" \"*\" { set \"a\" \"${a}${a}\"; } \
        redirect \"one@example.net\"; redirect \"two@example.net\"; redirect \"three@example.net\"; \
        redirect \"four@example.net\"; redirect \"five@example.net\"; redirect \"six@example.net\";";
    st.put_sieve_script(a, "many", spin).unwrap();
    st.set_active_sieve(a, Some("many")).unwrap();
    let p = Rules::new("mx.example.com").plan(&st, &m);
    assert!(
        p.send.len() <= rexmail_store::MAX_FORWARDS,
        "{} sends",
        p.send.len()
    );
}

#[test]
fn scripts_see_the_tag_of_the_address() {
    let (_d, st, a) = setup();
    let script = r#"require ["envelope", "subaddress", "fileinto", "mailbox", "variables"];
if envelope :user "to" "ana" {
    if envelope :detail :matches "to" "?*" { fileinto :create "Lists/${0}"; }
}
"#;
    check(script).unwrap();
    st.put_sieve_script(a, "main", script).unwrap();
    st.set_active_sieve(a, Some("main")).unwrap();
    let addrs = vec!["ana@example.com".to_string()];
    let rules = Rules::new("mx.example.com");

    let mut m = incoming(&addrs, MSG, false);
    m.account_id = a;
    assert_eq!(rules.plan(&st, &m).keep, vec![inbox()]);

    m.detail = Some("news");
    assert_eq!(
        rules.plan(&st, &m).keep,
        vec![Filing {
            folder: Some("Lists/news".into()),
            flags: vec![],
            create: true
        }]
    );
}

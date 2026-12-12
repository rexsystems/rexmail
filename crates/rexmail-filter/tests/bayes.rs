//! Bayes learns from what people put in Junk and what they read.

use rexmail_filter::{bayes, content};
use rexmail_store::{Store, now};

#[test]
fn learns_from_junk_and_read_mail() {
    let dir = tempfile::tempdir().unwrap();
    let st = Store::open(dir.path()).unwrap();
    st.add_domain("example.com").unwrap();
    let ana = st.create_account("ana@example.com", "x").unwrap().id;
    let inbox = st.mailbox(ana, "INBOX").unwrap().unwrap();

    let old = now() - 3 * 86_400;
    for i in 0..60 {
        let spam = format!(
            "From: oferte{i}@example.net\r\nSubject: Credit rapid fara acte {i}\r\n\r\n\
             Aprobare instant, bani in cont azi, dobanda zero, click acum {i}\r\n"
        );
        let blob = st.put_blob(spam.as_bytes()).unwrap();
        st.deliver_to_junk(ana, &blob, spam.len() as u32).unwrap();

        let ham = format!(
            "From: echipa@example.com\r\nSubject: Raport saptamanal {i}\r\n\r\n\
             Atasez raportul, ne vedem joi la sedinta de planificare {i}\r\n"
        );
        let blob = st.put_blob(ham.as_bytes()).unwrap();
        st.append(inbox.id, &blob, ham.len() as u32, old, &["\\Seen".into()])
            .unwrap();
    }
    assert_eq!(bayes::train(&st, 1000).unwrap(), 120);
    assert_eq!(st.bayes_totals().unwrap(), (60, 60));
    assert_eq!(bayes::train(&st, 1000).unwrap(), 0, "each message once");

    let probe = |text: &str| {
        let tokens = content::read(text.as_bytes(), now()).tokens;
        let counts = st.bayes_lookup(&tokens).unwrap();
        bayes::classify(&tokens, &counts, st.bayes_totals().unwrap()).unwrap()
    };
    let p = probe("Subject: Credit rapid\r\n\r\nBani in cont azi, click acum\r\n");
    assert!(p > 0.95, "{p}");
    let p = probe("Subject: Raport\r\n\r\nNe vedem joi la sedinta\r\n");
    assert!(p < 0.05, "{p}");
}

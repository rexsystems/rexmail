use super::*;
use flate2::{Compression, write::DeflateEncoder, write::GzEncoder};
use rexmail_store::DmarcFilter;
use std::io::Write;

const GOOGLE: &[u8] = include_bytes!("../../tests/fixtures/dmarc/google.xml");
const OUTLOOK: &[u8] = include_bytes!("../../tests/fixtures/dmarc/outlook.xml");

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A zip archive of `(name, data, deflated, flags)` files, as zip tools
/// write them.
fn zip(files: &[(&str, &[u8], bool, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data, deflated, flags) in files {
        let body = if *deflated {
            deflate(data)
        } else {
            data.to_vec()
        };
        let method: u16 = if *deflated { 8 } else { 0 };
        let offset = out.len() as u32;
        let crc = crc32(data);
        let mut common = Vec::new();
        common.extend_from_slice(&20u16.to_le_bytes()); // version needed
        common.extend_from_slice(&flags.to_le_bytes());
        common.extend_from_slice(&method.to_le_bytes());
        common.extend_from_slice(&[0, 0, 0x21, 0]); // time and date
        common.extend_from_slice(&crc.to_le_bytes());
        common.extend_from_slice(&(body.len() as u32).to_le_bytes());
        common.extend_from_slice(&(data.len() as u32).to_le_bytes());
        common.extend_from_slice(&(name.len() as u16).to_le_bytes());
        common.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&common);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&body);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // made by
        central.extend_from_slice(&common);
        central.extend_from_slice(&[0; 6]); // comment, disk, internal attributes
        central.extend_from_slice(&0u32.to_le_bytes()); // external attributes
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let start = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn base64(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s.as_bytes()
        .chunks(76)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// A report mail the way Gmail sends them: the archive is the whole body.
fn gmail_style(name: &str, content_type: &str, data: &[u8]) -> Vec<u8> {
    format!(
        "From: noreply-dmarc-support@google.com\r\nTo: dmarc@example.com\r\n\
Subject: Report domain: example.com Submitter: google.com\r\nMIME-Version: 1.0\r\n\
Content-Type: {content_type}; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        base64(data)
    )
    .into_bytes()
}

/// A report mail with a text part and the report attached.
fn multipart(name: &str, content_type: &str, data: &[u8]) -> Vec<u8> {
    format!(
        "From: dmarcreport@microsoft.com\r\nTo: dmarc@example.com\r\nSubject: Report\r\n\
MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\n\
Content-Type: text/plain\r\n\r\nThis is a DMARC aggregate report.\r\n--b1\r\n\
Content-Type: {content_type}\r\nContent-Disposition: attachment; filename={name}\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b1--\r\n",
        base64(data)
    )
    .into_bytes()
}

#[test]
fn reads_a_google_report() {
    let r = parse_report(GOOGLE).unwrap();
    assert_eq!(r.org_name, "google.com");
    assert_eq!(r.email, "noreply-dmarc-support@google.com");
    assert_eq!(r.report_id, "13849204857102938475");
    assert_eq!((r.date_begin, r.date_end), (1765670400, 1765756799));
    assert_eq!(r.policy_domain, "example.com");
    assert_eq!(
        (
            r.adkim.as_str(),
            r.aspf.as_str(),
            r.p.as_str(),
            r.sp.as_str()
        ),
        ("r", "r", "quarantine", "quarantine")
    );
    assert_eq!(r.pct, Some(100));
    assert_eq!(r.rows.len(), 3);
    assert_eq!(r.messages(), 50);
    let first = &r.rows[0];
    assert_eq!(
        (first.source_ip.as_str(), first.count),
        ("203.0.113.25", 42)
    );
    assert_eq!((first.dkim.as_str(), first.spf.as_str()), ("pass", "pass"));
    assert_eq!(first.header_from, "example.com");
    assert_eq!(
        first.auth,
        vec![
            DmarcAuth {
                method: "dkim".into(),
                domain: "example.com".into(),
                detail: "rx2025a".into(),
                result: "pass".into(),
            },
            DmarcAuth {
                method: "spf".into(),
                domain: "example.com".into(),
                detail: String::new(),
                result: "pass".into(),
            },
        ]
    );
    assert_eq!(r.rows[1].source_ip, "2001:db8::25");
    let bad = &r.rows[2];
    assert!(!bad.passes());
    assert_eq!(bad.disposition, "quarantine");
    assert_eq!(bad.auth[0].result, "softfail");
}

#[test]
fn reads_an_outlook_report_with_namespaces() {
    let r = parse_report(OUTLOOK).unwrap();
    assert_eq!(r.org_name, "Enterprise Outlook");
    assert_eq!(r.policy_domain, "news.example.com");
    assert_eq!((r.adkim.as_str(), r.p.as_str()), ("s", "reject"));
    let row = &r.rows[0];
    assert_eq!(row.reasons, vec!["forwarded: Mailing list & relay"]);
    assert_eq!(row.envelope_from, "news.example.com");
    assert_eq!(row.auth[1].detail, "mfrom");
    assert!(row.passes());
}

#[test]
fn reports_unpack_from_gzip_and_zip() {
    assert_eq!(
        unpack(Packing::Gzip, &gzip(GOOGLE)).unwrap(),
        GOOGLE.to_vec()
    );
    for deflated in [true, false] {
        let z = zip(&[(
            "google.com!example.com!1765670400!1765756799.xml",
            GOOGLE,
            deflated,
            0,
        )]);
        assert_eq!(unpack(Packing::Zip, &z).unwrap(), GOOGLE.to_vec());
    }
    // A folder and a readme before the report.
    let z = zip(&[
        ("reports/", b"", false, 0),
        ("README.txt", b"hello", true, 0),
        ("reports/r.XML", OUTLOOK, true, 0),
    ]);
    assert_eq!(unpack(Packing::Zip, &z).unwrap(), OUTLOOK.to_vec());
    // A single file with another name.
    let z = zip(&[("report", GOOGLE, true, 0)]);
    assert_eq!(unpack(Packing::Zip, &z).unwrap(), GOOGLE.to_vec());
}

/// A zip written by Python's zipfile to a stream, so the sizes come in a
/// data descriptor after the file and the local header has zeros.
const PYTHON_ZIP: &[&str] = &[
    "504b030414000800080034728e5d00000000000000000000000022000000707974686f6e2e6578616d706c6521657861",
    "6d706c652e636f6d213121322e786d6c6551cb8ec2300cfc9515f76d68b51724aff9942a6d5cb068e2284979fcfdba0b",
    "85224e9e8cedf13886fdd58f5f674a9925fc6eea6abbd9230c44aeb3fd09215194545a4fc53a5b2c82a4431bac278cb7",
    "729450d1d5fa3812986762e961a735df3598d71b5483da64c341cb3a3a7040cddf015070d88099039875a1f9301165e4",
    "fed6c6a91b391f6916166f55e4e1a6eac5abc69d838841823a8c2af5d999a8973447b9206499524f2d47ac774db5ad9a",
    "6a07e645422f5328f803e60e162374b6e3a48e67239ca3642efa9d8fb16b06dc893d469bb3f233841c071c2c8f3a46d1",
    "d3e04ad1fc3b6347a1f0c07a2984235947a91d92f8f795d709306f3d6659d43caffb07504b0708ddad640603010000fd",
    "010000504b0102140314000800080034728e5dddad640603010000fd0100002200000000000000000000008001000000",
    "00707974686f6e2e6578616d706c65216578616d706c652e636f6d213121322e786d6c504b0506000000000100010050",
    "000000530100000000",
];

#[test]
fn reads_a_zip_with_a_data_descriptor() {
    let hex: String = PYTHON_ZIP.concat();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let r = parse_report(&unpack(Packing::Zip, &bytes).unwrap()).unwrap();
    assert_eq!(r.org_name, "python.example");
    assert_eq!(r.rows[0].count, 4);
}

#[test]
fn broken_and_hostile_archives_are_refused() {
    // Encrypted.
    let z = zip(&[("r.xml", GOOGLE, true, 1)]);
    assert!(matches!(
        unpack(Packing::Zip, &z),
        Err(ReportError::Archive(_))
    ));
    // Not a zip, cut short, or no report in it.
    assert!(unpack(Packing::Zip, b"PK\x03\x04 nope").is_err());
    let z = zip(&[("r.xml", GOOGLE, true, 0)]);
    assert!(unpack(Packing::Zip, &z[..z.len() / 2]).is_err());
    assert!(unpack(Packing::Zip, &z[z.len() - 30..]).is_err());
    let z = zip(&[("a.txt", b"a", false, 0), ("b.txt", b"b", false, 0)]);
    assert!(unpack(Packing::Zip, &z).is_err());
    assert!(unpack(Packing::Gzip, b"\x1f\x8b not really").is_err());

    // Bombs: small packed, huge unpacked.
    let zeros = vec![b' '; MAX_XML + 1024];
    let gz = gzip(&zeros);
    assert!(gz.len() < 100_000);
    assert_eq!(unpack(Packing::Gzip, &gz), Err(ReportError::TooBig));
    let z = zip(&[("r.xml", &zeros, true, 0)]);
    assert_eq!(unpack(Packing::Zip, &z), Err(ReportError::TooBig));
    // Too big even packed.
    let big = vec![b'x'; MAX_PACKED + 1];
    assert_eq!(unpack(Packing::Xml, &big), Err(ReportError::TooBig));
    assert_eq!(parse_report(&zeros), Err(ReportError::TooBig));
}

#[test]
fn hostile_xml_is_refused() {
    let doctype = br#"<?xml version="1.0"?><!DOCTYPE feedback [<!ENTITY a "aaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]><feedback><report_metadata><org_name>&b;</org_name></report_metadata></feedback>"#;
    assert!(matches!(parse_report(doctype), Err(ReportError::Xml(_))));

    let deep = format!(
        "<feedback>{}{}</feedback>",
        "<a>".repeat(MAX_DEPTH),
        "</a>".repeat(MAX_DEPTH)
    );
    assert_eq!(parse_report(deep.as_bytes()), Err(ReportError::TooBig));

    let record = "<record><row><source_ip>192.0.2.1</source_ip><count>1</count></row></record>";
    let many = String::from_utf8_lossy(GOOGLE).replace(
        "<record>",
        &format!("{}<record>", record.repeat(MAX_DMARC_ROWS / 3 + 1)),
    );
    assert_eq!(parse_report(many.as_bytes()), Err(ReportError::TooBig));

    for bad in [
        &b"<html><body>hi</body></html>"[..],
        b"<feedback></feedback>",
        b"<feedback><report_metadata><org_name>x</org_name>",
        b"<feedback><a></b></feedback>",
        b"not xml at all",
        b"",
    ] {
        assert!(
            parse_report(bad).is_err(),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    // Dates that run backwards.
    let backwards =
        String::from_utf8_lossy(GOOGLE).replace("<begin>1765670400", "<begin>1865670400");
    assert!(matches!(
        parse_report(backwards.as_bytes()),
        Err(ReportError::NotAReport(_))
    ));
    // Long text is cut, and rows without an address or count are left out.
    let long = String::from_utf8_lossy(GOOGLE)
        .replace(
            "google.com</org_name>",
            &format!("{}</org_name>", "g".repeat(5000)),
        )
        .replace("<source_ip>198.51.100.77", "<source_ip>not an address")
        .replace("<count>3</count>", "<count>lots</count>");
    let r = parse_report(long.as_bytes()).unwrap();
    assert_eq!(r.org_name.len(), MAX_TEXT);
    assert_eq!(r.rows.len(), 1);
}

#[test]
fn reports_are_found_in_mail() {
    let found = reports_in(&gmail_style(
        "google.com!example.com!1765670400!1765756799.zip",
        "application/zip",
        &zip(&[(
            "google.com!example.com!1765670400!1765756799.xml",
            GOOGLE,
            true,
            0,
        )]),
    ));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].as_ref().unwrap().org_name, "google.com");

    let found = reports_in(&multipart(
        "enterprise.protection.outlook.com!example.com!1765670400!1765756800.xml.gz",
        "application/gzip",
        &gzip(OUTLOOK),
    ));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].as_ref().unwrap().org_name, "Enterprise Outlook");

    // By type alone, and plain XML.
    let found = reports_in(&multipart("report", "application/x-gzip", &gzip(GOOGLE)));
    assert!(found[0].is_ok());
    let found = reports_in(&multipart("r.xml", "text/xml", GOOGLE));
    assert!(found[0].is_ok());

    // Ordinary mail has none, and a broken one says so.
    assert!(reports_in(b"From: a@b.c\r\nSubject: hi\r\n\r\nhello\r\n").is_empty());
    let found = reports_in(&multipart("r.zip", "application/zip", b"garbage"));
    assert!(found[0].is_err());
}

#[test]
fn reports_belong_to_their_domain() {
    let d = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let both = d(&["example.com", "mail.example.com"]);
    assert_eq!(owner(&both, "example.com"), Some("example.com"));
    assert_eq!(owner(&both, "news.example.com"), Some("example.com"));
    assert_eq!(owner(&both, "a.mail.example.com"), Some("mail.example.com"));
    assert_eq!(owner(&both, "badexample.com"), None);
    assert_eq!(owner(&both, "example.org"), None);
}

fn store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let st = Store::open(dir.path()).unwrap();
    st.add_domain("example.com").unwrap();
    st.add_domain("example.org").unwrap();
    st.create_account("postmaster@example.com", "x").unwrap();
    st.add_alias("dmarc@example.com", "postmaster@example.com")
        .unwrap();
    (dir, st)
}

#[test]
fn reports_are_collected_at_the_address() {
    let (_d, st) = store();
    let google = gmail_style(
        "r.zip",
        "application/zip",
        &zip(&[("r.xml", GOOGLE, true, 0)]),
    );
    let rcpt = |a: &str| vec![a.to_owned()];
    // Nothing set: nothing kept.
    assert_eq!(collect(&st, &rcpt("dmarc@example.com"), &google), 0);

    st.set_dmarc_report_address("example.com", Some("dmarc@example.com"))
        .unwrap();
    // Not the address that collects them.
    assert_eq!(collect(&st, &rcpt("postmaster@example.com"), &google), 0);
    assert_eq!(
        collect(&st, &rcpt("Dmarc@Example.com"), &google),
        1,
        "addresses match without case"
    );
    // The same report again is ignored.
    assert_eq!(collect(&st, &rcpt("dmarc@example.com"), &google), 0);
    // A subdomain's report goes under its domain.
    let outlook = multipart("r.xml.gz", "application/gzip", &gzip(OUTLOOK));
    assert_eq!(collect(&st, &rcpt("dmarc@example.com"), &outlook), 1);

    // A report about a domain that doesn't collect here is dropped,
    // even at an address another domain uses.
    let other = String::from_utf8_lossy(GOOGLE)
        .replace(
            "<domain>example.com</domain>\n    <adkim>",
            "<domain>example.org</domain>\n    <adkim>",
        )
        .replace("13849204857102938475", "other");
    let other = gmail_style("r.xml", "text/xml", other.as_bytes());
    assert_eq!(collect(&st, &rcpt("dmarc@example.com"), &other), 0);
    st.set_dmarc_report_address("example.org", Some("dmarc@example.com"))
        .unwrap();
    assert_eq!(collect(&st, &rcpt("dmarc@example.com"), &other), 1);

    let com = DmarcFilter {
        domains: Some(vec!["example.com".into()]),
        ..Default::default()
    };
    let kept = st.dmarc_reports(&com, 10).unwrap();
    assert_eq!(kept.len(), 2);
    assert!(kept.iter().any(|r| r.policy_domain == "news.example.com"));
    let s = st.dmarc_summary(&com).unwrap();
    assert_eq!(s.messages, 57);
    assert_eq!(s.sources[0].source_ip, "203.0.113.25");
    assert_eq!(s.sources[0].messages, 49);
}

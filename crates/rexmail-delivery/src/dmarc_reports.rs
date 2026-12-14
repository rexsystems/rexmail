//! DMARC aggregate reports (RFC 7489 section 7.2 and appendix C) that
//! other providers mail to a domain's `rua` address.
//!
//! Each domain may name a local address that collects its reports. A
//! message delivered there is still filed as usual; on top of that, every
//! report attached to it (`.xml`, `.xml.gz` or `.zip`) is read and kept
//! under the domain it is about, as long as that is the domain (or a
//! subdomain of one) that named the address.
//!
//! Anyone can mail that address, so everything in a report is treated as
//! hostile: compressed and unpacked sizes, rows, nesting and text lengths
//! all have limits, DTDs are refused, and a report already kept (the same
//! reporter and id) is ignored.

use flate2::read::{DeflateDecoder, GzDecoder};
use mail_parser::{MessageParser, MessagePart};
use quick_xml::{Reader, events::Event};
use rexmail_store::{DmarcAuth, DmarcReport, DmarcRow, MAX_DMARC_ROWS, Store};
use std::{io::Read, net::IpAddr};
use tracing::{debug, info, warn};

/// Largest attachment read, before unpacking.
pub const MAX_PACKED: usize = 5 * 1024 * 1024;
/// Largest report once unpacked.
pub const MAX_XML: usize = 16 * 1024 * 1024;
/// Most attachments looked at in one message.
const MAX_PARTS: usize = 5;
/// Most files looked at in one zip archive.
const MAX_ZIP_ENTRIES: usize = 16;
/// Deepest nesting of elements; real reports go five deep.
const MAX_DEPTH: usize = 12;
/// Longest text kept from one element, in characters.
const MAX_TEXT: usize = 255;
/// Most results and reasons kept for one row.
const MAX_PER_ROW: usize = 20;

/// Why a report couldn't be read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReportError {
    #[error("too big")]
    TooBig,
    #[error("not a valid archive: {0}")]
    Archive(String),
    #[error("not valid XML: {0}")]
    Xml(String),
    #[error("not an aggregate report: {0}")]
    NotAReport(String),
}

/// How an attachment is packed, from its type and name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Packing {
    Xml,
    Gzip,
    Zip,
}

fn packing(content_type: &str, name: &str) -> Option<Packing> {
    let name = name.to_ascii_lowercase();
    if name.ends_with(".zip") {
        return Some(Packing::Zip);
    }
    if name.ends_with(".gz") || name.ends_with(".gzip") {
        return Some(Packing::Gzip);
    }
    if name.ends_with(".xml") {
        return Some(Packing::Xml);
    }
    match content_type {
        "application/zip" | "application/x-zip-compressed" | "application/x-zip" => {
            Some(Packing::Zip)
        }
        "application/gzip" | "application/x-gzip" | "application/gzip-compressed" => {
            Some(Packing::Gzip)
        }
        "text/xml" | "application/xml" => Some(Packing::Xml),
        _ => None,
    }
}

/// Reads at most `MAX_XML` bytes from `r`; more is an error.
fn read_limited(r: impl Read) -> Result<Vec<u8>, ReportError> {
    let mut out = Vec::new();
    r.take(MAX_XML as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| ReportError::Archive(e.to_string()))?;
    if out.len() > MAX_XML {
        return Err(ReportError::TooBig);
    }
    Ok(out)
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, ReportError> {
    read_limited(GzDecoder::new(data))
}

fn le16(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn le32(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// The first XML file in a zip archive. Only what reports use is read:
/// stored or deflated files, no encryption, no Zip64. The central
/// directory is trusted for where a file is, never for how big it gets.
fn unzip(data: &[u8]) -> Result<Vec<u8>, ReportError> {
    let bad = |why: &str| ReportError::Archive(why.to_owned());
    // The end record is in the last 22 bytes, or before a comment of at
    // most 64 KB.
    let floor = data.len().saturating_sub(22 + 0xffff);
    let end = (floor..=data.len().saturating_sub(22))
        .rev()
        .find(|&i| data[i..].starts_with(b"PK\x05\x06"))
        .ok_or_else(|| bad("no end of central directory"))?;
    let entries = le16(data, end + 10).ok_or_else(|| bad("cut short"))?;
    let mut at = le32(data, end + 16).ok_or_else(|| bad("cut short"))?;
    let mut fallback = None;
    for _ in 0..entries.min(MAX_ZIP_ENTRIES) {
        if !data.get(at..).is_some_and(|d| d.starts_with(b"PK\x01\x02")) {
            return Err(bad("broken central directory"));
        }
        let field = |off| le16(data, at + off).ok_or_else(|| bad("cut short"));
        let flags = field(8)?;
        let method = field(10)?;
        let packed = le32(data, at + 20).ok_or_else(|| bad("cut short"))?;
        let (name_len, extra_len, comment_len) = (field(28)?, field(30)?, field(32)?);
        let local = le32(data, at + 42).ok_or_else(|| bad("cut short"))?;
        let name = data
            .get(at + 46..at + 46 + name_len)
            .ok_or_else(|| bad("cut short"))?;
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        at += 46 + name_len + extra_len + comment_len;
        if name.ends_with('/') {
            continue;
        }
        let entry = (flags, method, packed, local);
        if name.ends_with(".xml") {
            return unzip_entry(data, entry);
        }
        fallback.get_or_insert(entry);
    }
    // A single file with an odd name is taken too.
    match fallback {
        Some(entry) if entries == 1 => unzip_entry(data, entry),
        _ => Err(bad("no XML file in it")),
    }
}

fn unzip_entry(
    data: &[u8],
    (flags, method, packed, local): (usize, usize, usize, usize),
) -> Result<Vec<u8>, ReportError> {
    let bad = |why: &str| ReportError::Archive(why.to_owned());
    if flags & 1 != 0 {
        return Err(bad("encrypted"));
    }
    if packed > MAX_PACKED {
        return Err(ReportError::TooBig);
    }
    if !data
        .get(local..)
        .is_some_and(|d| d.starts_with(b"PK\x03\x04"))
    {
        return Err(bad("broken file header"));
    }
    let name_len = le16(data, local + 26).ok_or_else(|| bad("cut short"))?;
    let extra_len = le16(data, local + 28).ok_or_else(|| bad("cut short"))?;
    let start = local + 30 + name_len + extra_len;
    let body = data
        .get(start..start + packed)
        .ok_or_else(|| bad("cut short"))?;
    match method {
        0 if body.len() > MAX_XML => Err(ReportError::TooBig),
        0 => Ok(body.to_vec()),
        8 => read_limited(DeflateDecoder::new(body)),
        m => Err(ReportError::Archive(format!("packed with method {m}"))),
    }
}

/// Unpacks one attachment into the report's XML.
fn unpack(packing: Packing, data: &[u8]) -> Result<Vec<u8>, ReportError> {
    if data.len() > MAX_PACKED {
        return Err(ReportError::TooBig);
    }
    match packing {
        Packing::Xml => Ok(data.to_vec()),
        Packing::Gzip => gunzip(data),
        Packing::Zip => unzip(data),
    }
}

fn clip(s: &str) -> String {
    s.trim().chars().take(MAX_TEXT).collect()
}

/// Reads one aggregate report.
pub fn parse_report(xml: &[u8]) -> Result<DmarcReport, ReportError> {
    if xml.len() > MAX_XML {
        return Err(ReportError::TooBig);
    }
    let text = String::from_utf8_lossy(xml);
    let mut reader = Reader::from_str(&text);
    reader.config_mut().check_end_names = true;
    let xml_err = |e: quick_xml::Error| ReportError::Xml(e.to_string());

    let mut report = DmarcReport::default();
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut row = DmarcRow::default();
    let mut reason = (String::new(), String::new());
    let mut auth = DmarcAuth::default();
    let mut begin = None;
    let mut end = None;
    let mut rows_seen = 0usize;
    let mut root_seen = false;
    loop {
        match reader.read_event().map_err(xml_err)? {
            Event::Start(e) => {
                if path.len() >= MAX_DEPTH {
                    return Err(ReportError::TooBig);
                }
                let name = e.local_name().as_ref().to_ascii_lowercase();
                if path.is_empty() {
                    if root_seen || name != "feedback" {
                        return Err(ReportError::NotAReport(format!("the root is <{name}>")));
                    }
                    root_seen = true;
                }
                match (path.last().map(String::as_str), name.as_str()) {
                    (Some("feedback"), "record") => {
                        rows_seen += 1;
                        if rows_seen > MAX_DMARC_ROWS {
                            return Err(ReportError::TooBig);
                        }
                        row = DmarcRow::default();
                    }
                    (Some("policy_evaluated"), "reason") => reason = Default::default(),
                    (Some("auth_results"), "dkim" | "spf") => {
                        auth = DmarcAuth {
                            method: name.clone(),
                            ..Default::default()
                        }
                    }
                    _ => {}
                }
                path.push(name);
                text.clear();
            }
            Event::Empty(e) => {
                if path.is_empty() {
                    return Err(ReportError::NotAReport("the report is empty".into()));
                }
                let _ = e;
            }
            Event::Text(t) => {
                if text.len() < MAX_TEXT * 4 {
                    text.push_str(&t.xml10_content());
                }
            }
            Event::CData(t) => {
                if text.len() < MAX_TEXT * 4 {
                    text.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                let c = if r.is_char_ref() {
                    r.resolve_char_ref()
                        .map_err(|e| ReportError::Xml(e.to_string()))?
                } else {
                    match r.xml10_content().as_ref() {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        _ => None,
                    }
                };
                let c = c.ok_or_else(|| ReportError::Xml("unknown entity".into()))?;
                if text.len() < MAX_TEXT * 4 {
                    text.push(c);
                }
            }
            Event::End(_) => {
                let Some(name) = path.pop() else {
                    return Err(ReportError::Xml("unexpected end tag".into()));
                };
                let parent = path.last().map(String::as_str).unwrap_or("");
                let value = clip(&text);
                text.clear();
                match (parent, name.as_str()) {
                    ("report_metadata", "org_name") => report.org_name = value,
                    ("report_metadata", "email") => report.email = value,
                    ("report_metadata", "report_id") => report.report_id = value,
                    ("date_range", "begin") => begin = value.parse::<i64>().ok(),
                    ("date_range", "end") => end = value.parse::<i64>().ok(),
                    ("policy_published", "domain") => {
                        report.policy_domain = value.trim_end_matches('.').to_ascii_lowercase()
                    }
                    ("policy_published", "adkim") => report.adkim = value.to_ascii_lowercase(),
                    ("policy_published", "aspf") => report.aspf = value.to_ascii_lowercase(),
                    ("policy_published", "p") => report.p = value.to_ascii_lowercase(),
                    ("policy_published", "sp") => report.sp = value.to_ascii_lowercase(),
                    ("policy_published", "pct") => report.pct = value.parse().ok(),
                    ("row", "source_ip") => row.source_ip = value,
                    ("row", "count") => row.count = value.parse().unwrap_or(0),
                    ("policy_evaluated", "disposition") => {
                        row.disposition = value.to_ascii_lowercase()
                    }
                    ("policy_evaluated", "dkim") => row.dkim = value.to_ascii_lowercase(),
                    ("policy_evaluated", "spf") => row.spf = value.to_ascii_lowercase(),
                    ("reason", "type") => reason.0 = value,
                    ("reason", "comment") => reason.1 = value,
                    ("policy_evaluated", "reason") => {
                        if row.reasons.len() < MAX_PER_ROW && !reason.0.is_empty() {
                            row.reasons.push(if reason.1.is_empty() {
                                reason.0.clone()
                            } else {
                                format!("{}: {}", reason.0, reason.1)
                            });
                        }
                    }
                    ("identifiers", "header_from") => row.header_from = value.to_ascii_lowercase(),
                    ("identifiers", "envelope_from") => {
                        row.envelope_from = value.to_ascii_lowercase()
                    }
                    ("dkim", "domain") | ("spf", "domain") => {
                        auth.domain = value.to_ascii_lowercase()
                    }
                    ("dkim", "selector") | ("spf", "scope") => auth.detail = value,
                    ("dkim", "result") | ("spf", "result") => {
                        auth.result = value.to_ascii_lowercase()
                    }
                    ("auth_results", "dkim" | "spf") => {
                        if row.auth.len() < MAX_PER_ROW {
                            row.auth.push(std::mem::take(&mut auth));
                        }
                    }
                    ("feedback", "record") => {
                        // A row without a usable address or count says
                        // nothing; it is left out.
                        if let Ok(ip) = row.source_ip.parse::<IpAddr>()
                            && row.count > 0
                        {
                            row.source_ip = ip.to_string();
                            report.rows.push(std::mem::take(&mut row));
                        }
                    }
                    _ => {}
                }
            }
            Event::DocType(_) => {
                return Err(ReportError::Xml("a DTD isn't allowed".into()));
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !path.is_empty() {
        return Err(ReportError::Xml("unclosed element".into()));
    }
    let missing = |what: &str| Err(ReportError::NotAReport(format!("no {what}")));
    if !root_seen {
        return missing("<feedback>");
    }
    if report.org_name.is_empty() {
        return missing("reporter");
    }
    if report.report_id.is_empty() {
        return missing("report id");
    }
    if report.policy_domain.is_empty() {
        return missing("domain");
    }
    match (begin, end) {
        (Some(b), Some(e)) if 0 <= b && b <= e => {
            report.date_begin = b;
            report.date_end = e;
        }
        _ => return missing("valid date range"),
    }
    Ok(report)
}

fn part_type(p: &MessagePart<'_>) -> String {
    p.content_type()
        .map(|c| match c.subtype() {
            Some(s) => format!("{}/{}", c.ctype(), s),
            None => c.ctype().to_owned(),
        })
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// The aggregate reports attached to a message, or why each attachment
/// that looked like one couldn't be read.
pub fn reports_in(message: &[u8]) -> Vec<Result<DmarcReport, ReportError>> {
    let Some(msg) = MessageParser::default().parse(message) else {
        return Vec::new();
    };
    msg.parts()
        .filter(|p| !p.is_multipart() && !p.is_message())
        .filter_map(|p| {
            let how = packing(&part_type(&p), p.attachment_name().unwrap_or_default())?;
            // Checked before decoding, so a huge part is never copied.
            if p.decoded_len() > MAX_PACKED {
                return Some(Err(ReportError::TooBig));
            }
            Some(unpack(how, &p.decoded()).and_then(|xml| parse_report(&xml)))
        })
        .take(MAX_PARTS)
        .collect()
}

/// Which of `domains` a report about `policy_domain` belongs to: the
/// same domain, or the closest parent of a subdomain.
fn owner<'a>(domains: &'a [String], policy_domain: &str) -> Option<&'a str> {
    domains
        .iter()
        .filter(|d| {
            policy_domain == d.as_str()
                || policy_domain
                    .strip_suffix(d.as_str())
                    .is_some_and(|rest| rest.ends_with('.'))
        })
        .max_by_key(|d| d.len())
        .map(String::as_str)
}

/// Keeps the reports in a message delivered to `rcpts`, for each domain
/// that collects its reports at one of them. Returns how many were kept.
/// The message itself is filed as usual whatever happens here.
pub fn collect(st: &Store, rcpts: &[String], message: &[u8]) -> usize {
    let mut domains: Vec<String> = Vec::new();
    for r in rcpts {
        match st.dmarc_domains_for(r) {
            Ok(found) => domains.extend(found),
            Err(e) => {
                warn!("can't read DMARC report addresses: {e}");
                return 0;
            }
        }
    }
    if domains.is_empty() {
        return 0;
    }
    domains.sort();
    domains.dedup();
    let mut kept = 0;
    for found in reports_in(message) {
        let report = match found {
            Ok(r) => r,
            Err(e) => {
                info!("a DMARC report couldn't be read: {e}");
                continue;
            }
        };
        let Some(domain) = owner(&domains, &report.policy_domain) else {
            info!(
                reporter = %report.org_name,
                "a DMARC report about {} came to an address that doesn't collect them for it",
                report.policy_domain
            );
            continue;
        };
        match st.add_dmarc_report(domain, &report) {
            Ok(true) => {
                kept += 1;
                info!(
                    domain,
                    reporter = %report.org_name,
                    rows = report.rows.len(),
                    "kept a DMARC report"
                );
            }
            Ok(false) => debug!(
                domain,
                reporter = %report.org_name,
                "a DMARC report was already kept, or too many came today"
            ),
            Err(e) => warn!(domain, "can't keep a DMARC report: {e}"),
        }
    }
    kept
}

#[cfg(test)]
mod tests;

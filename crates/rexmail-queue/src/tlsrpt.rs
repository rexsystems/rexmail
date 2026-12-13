//! TLS reports (RFC 8460): once a day, domains that publish a
//! `_smtp._tls` record hear how TLS went with their mail servers the day
//! before, by mail or HTTPS POST to the addresses that record names.
//! Nothing is counted or sent unless the admin turns reports on.

use crate::{QueueContext, TlsNeed, TlsPlan, resolve::is_public};
use hickory_resolver::{TokioResolver, proto::rr::RData};
use rexmail_store::{TlsRptCount, now, time::rfc5322, time::utc_date};
use rustls::{
    CertificateError, Error,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tracing::{debug, info, warn};

/// How a session's TLS went, for the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// No TLS was tried, and none was required.
    Nothing,
    Ok,
    /// The RFC 8460 result type.
    Failed(&'static str),
}

/// The RFC 8460 result type for a TLS handshake that failed.
pub fn failure_kind(e: &std::io::Error) -> &'static str {
    match e.get_ref().and_then(|inner| inner.downcast_ref::<Error>()) {
        Some(Error::InvalidCertificate(c)) => cert_kind(c),
        _ => "validation-failure",
    }
}

fn cert_kind(c: &CertificateError) -> &'static str {
    match c {
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            "certificate-host-mismatch"
        }
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            "certificate-expired"
        }
        CertificateError::UnknownIssuer => "certificate-not-trusted",
        _ => "validation-failure",
    }
}

/// For an MTA-STS policy in testing mode: what checking the certificate
/// would have found, without refusing it.
pub fn audit_certificate(
    verifier: &WebPkiServerVerifier,
    certs: &[CertificateDer<'_>],
    host: &str,
) -> Seen {
    let Some((leaf, rest)) = certs.split_first() else {
        return Seen::Failed("validation-failure");
    };
    let Ok(name) = ServerName::try_from(host.to_owned()) else {
        return Seen::Failed("certificate-host-mismatch");
    };
    match verifier.verify_server_cert(leaf, rest, &name, &[], UnixTime::now()) {
        Ok(_) => Seen::Ok,
        Err(Error::InvalidCertificate(c)) => Seen::Failed(cert_kind(&c)),
        Err(_) => Seen::Failed("validation-failure"),
    }
}

/// Checks certificates against the public roots.
pub fn public_verifier() -> Arc<WebPkiServerVerifier> {
    static V: std::sync::OnceLock<Arc<WebPkiServerVerifier>> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
        WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .expect("public roots")
    })
    .clone()
}

/// The policy a session ran under: its type and its text.
pub fn policy_of(plan: &TlsPlan) -> (&'static str, Vec<String>) {
    if plan.need == TlsNeed::Dane {
        let records = plan
            .dane
            .iter()
            .flatten()
            .map(|t| {
                let hex: String = t.data.iter().map(|b| format!("{b:02x}")).collect();
                format!("{} {} {} {hex}", t.usage, t.selector, t.matching)
            })
            .collect();
        return ("tlsa", records);
    }
    match &plan.sts {
        Some(lines) if !plan.from_rule => ("sts", lines.clone()),
        _ => ("no-policy-found", Vec::new()),
    }
}

/// UTC day number of a Unix time.
pub fn day_of(t: i64) -> i64 {
    t.div_euclid(86_400)
}

/// Counts one session, when reports are on and something about TLS
/// happened.
pub async fn count(ctx: &QueueContext, domain: &str, plan: &TlsPlan, mx: &str, seen: Seen) {
    if !ctx.tls_reports || seen == Seen::Nothing {
        return;
    }
    let (policy, detail) = policy_of(plan);
    let detail = serde_json::to_string(&detail).unwrap_or_else(|_| "[]".into());
    let result = match seen {
        Seen::Failed(kind) => kind,
        _ => "",
    };
    let (domain, mx) = (domain.to_ascii_lowercase(), mx.to_ascii_lowercase());
    let day = day_of(now());
    let res = ctx
        .store
        .run(move |s| s.tlsrpt_count(day, &domain, policy, &detail, &mx, result))
        .await;
    if let Err(e) = res {
        debug!("cannot count TLS session: {e}");
    }
}

/// The report addresses in a `_smtp._tls` record: `mailto:` and
/// `https:` URIs only, at most two of each.
pub fn parse_txt(record: &str) -> Option<Vec<String>> {
    let mut parts = record.split(';').map(str::trim);
    if !parts.next()?.eq_ignore_ascii_case("v=TLSRPTv1") {
        return None;
    }
    let rua = parts.find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim().eq_ignore_ascii_case("rua").then(|| v.trim())
    })?;
    let mut out = Vec::new();
    let (mut mails, mut posts) = (0, 0);
    for uri in rua.split(',').map(str::trim) {
        let lower = uri.to_ascii_lowercase();
        if let Some(addr) = lower.strip_prefix("mailto:") {
            let addr = addr.split('?').next().unwrap_or_default();
            let ok = addr.contains('@')
                && !addr
                    .chars()
                    .any(|c| c.is_whitespace() || "<>\"(),;".contains(c));
            if ok && mails < 2 {
                mails += 1;
                out.push(format!("mailto:{addr}"));
            }
        } else if lower.starts_with("https://") && posts < 2 {
            posts += 1;
            out.push(uri.to_owned());
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Where a domain wants its reports: its one valid `_smtp._tls` record.
pub async fn rua_for(r: &TokioResolver, domain: &str) -> Option<Vec<String>> {
    let name = format!("_smtp._tls.{}.", domain.trim_end_matches('.'));
    let lookup = r.txt_lookup(name.as_str()).await.ok()?;
    let records: Vec<String> = lookup
        .answers()
        .iter()
        .filter_map(|rec| match &rec.data {
            RData::TXT(t) => Some(
                t.txt_data
                    .iter()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect::<String>(),
            ),
            _ => None,
        })
        .filter(|t| t.to_ascii_lowercase().starts_with("v=tlsrptv1"))
        .collect();
    // RFC 8460 3: more than one record means none.
    if records.len() != 1 {
        return None;
    }
    parse_txt(&records[0])
}

/// One domain's report for one day, as JSON.
pub fn report_json(hostname: &str, day: i64, report_id: &str, counts: &[TlsRptCount]) -> Value {
    let mut policies: Vec<Value> = Vec::new();
    let mut i = 0;
    while i < counts.len() {
        let first = &counts[i];
        let mut j = i;
        let (mut ok, mut failed) = (0u64, 0u64);
        let mut details = Vec::new();
        while j < counts.len()
            && counts[j].policy == first.policy
            && counts[j].detail == first.detail
        {
            let c = &counts[j];
            if c.result.is_empty() {
                ok += c.count;
            } else {
                failed += c.count;
                if details.len() < 100 {
                    details.push(json!({
                        "result-type": c.result,
                        "receiving-mx-hostname": c.mx,
                        "failed-session-count": c.count,
                    }));
                }
            }
            j += 1;
        }
        let lines: Vec<String> = serde_json::from_str(&first.detail).unwrap_or_default();
        let mut policy = json!({
            "policy-type": first.policy,
            "policy-domain": first.domain,
        });
        if !lines.is_empty() {
            policy["policy-string"] = json!(lines);
        }
        if first.policy == "sts" {
            policy["mx-host"] = json!(
                lines
                    .iter()
                    .filter_map(|l| l.strip_prefix("mx: "))
                    .collect::<Vec<_>>()
            );
        }
        let mut entry = json!({
            "policy": policy,
            "summary": {
                "total-successful-session-count": ok,
                "total-failure-session-count": failed,
            },
        });
        if !details.is_empty() {
            entry["failure-details"] = json!(details);
        }
        policies.push(entry);
        i = j;
    }
    let start = day * 86_400;
    json!({
        "organization-name": hostname,
        "date-range": {
            "start-datetime": utc_date(start),
            "end-datetime": utc_date(start + 86_399),
        },
        "contact-info": format!("postmaster@{hostname}"),
        "report-id": report_id,
        "policies": policies,
    })
}

/// The report as a mail message (RFC 8460 5.3), without a signature.
pub fn report_email(
    hostname: &str,
    domain: &str,
    to: &str,
    report_id: &str,
    json: &str,
) -> Vec<u8> {
    let t = now();
    let boundary = format!("tlsrpt-{t:x}-{}", report_id.len());
    let day = report_id.split('.').next().unwrap_or_default();
    format!(
        "From: TLS reports <tls-reports@{hostname}>\r\n\
         To: <{to}>\r\n\
         Subject: Report Domain: {domain} Submitter: {hostname} Report-ID: <{report_id}>\r\n\
         Date: {date}\r\n\
         Message-ID: <{report_id}>\r\n\
         TLS-Report-Domain: {domain}\r\n\
         TLS-Report-Submitter: {hostname}\r\n\
         Auto-Submitted: auto-generated\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=\"tlsrpt\"; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         This is a TLS report (RFC 8460) for {domain} from {hostname}.\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: application/tlsrpt+json\r\n\
         Content-Disposition: attachment; filename=\"{hostname}!{domain}!{day}.json\"\r\n\
         \r\n\
         {json}\r\n\
         --{boundary}--\r\n",
        date = rfc5322(t),
    )
    .into_bytes()
}

/// Posts a report to an `https:` address: only to public addresses, with
/// a checked certificate and no redirects.
pub async fn post(r: &TokioResolver, url: &str, json: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
    if parsed.scheme() != "https" {
        return Err("only https is used".into());
    }
    let host = parsed.host_str().ok_or("no host")?.to_owned();
    let port = parsed.port().unwrap_or(443);
    let ips = r
        .lookup_ip(format!("{host}.").as_str())
        .await
        .map_err(|e| format!("cannot resolve {host}: {e}"))?;
    let addrs: Vec<SocketAddr> = ips
        .iter()
        .filter(is_public)
        .map(|ip| SocketAddr::new(ip, port))
        .take(4)
        .collect();
    if addrs.is_empty() {
        return Err(format!("{host} has no public address"));
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("rexmail/", env!("CARGO_PKG_VERSION")))
        .resolve_to_addrs(&host, &addrs)
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(parsed)
        .header(reqwest::header::CONTENT_TYPE, "application/tlsrpt+json")
        .body(json.to_owned())
        .send()
        .await
        .map_err(|e| format!("{host}: {e}"))?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("{host} answered {}", resp.status()))
    }
}

/// A report to send by mail; the caller signs and queues it.
pub struct MailReport {
    pub domain: String,
    pub to: String,
    pub message: Vec<u8>,
}

/// Builds the reports for every finished day: posts the `https:` ones
/// itself and hands the mail ones to `mail`. A day's counts are dropped
/// once its reports are out, delivered or not (RFC 8460 doesn't ask for
/// retries beyond the mail queue's own).
pub async fn send_due(
    ctx: &QueueContext,
    mail: &(dyn Fn(MailReport) -> Result<(), String> + Send + Sync),
) -> usize {
    let today = day_of(now());
    let days = match ctx.store.run(move |s| s.tlsrpt_days_before(today)).await {
        Ok(d) => d,
        Err(e) => {
            warn!("cannot read TLS report counts: {e}");
            return 0;
        }
    };
    let mut sent = 0;
    for day in days {
        let counts = match ctx.store.run(move |s| s.tlsrpt_counts(day)).await {
            Ok(c) => c,
            Err(e) => {
                warn!("cannot read TLS report counts: {e}");
                return sent;
            }
        };
        let mut i = 0;
        while i < counts.len() {
            let j = i + counts[i..]
                .iter()
                .take_while(|c| c.domain == counts[i].domain)
                .count();
            let domain = counts[i].domain.clone();
            let rua = match ctx.resolver.dns() {
                Some(r) => rua_for(r, &domain).await,
                None => ctx
                    .tls_report_rua
                    .as_ref()
                    .map(|f| f(&domain))
                    .unwrap_or_default(),
            };
            if let Some(rua) = rua {
                let report_id = format!("{day}.{domain}@{}", ctx.hostname);
                let json = report_json(&ctx.hostname, day, &report_id, &counts[i..j]).to_string();
                for uri in rua {
                    let res = if let Some(to) = uri.strip_prefix("mailto:") {
                        let message = report_email(&ctx.hostname, &domain, to, &report_id, &json);
                        mail(MailReport {
                            domain: domain.clone(),
                            to: to.to_owned(),
                            message,
                        })
                    } else {
                        match ctx.resolver.dns() {
                            Some(r) => post(r, &uri, &json).await,
                            None => Err("no DNS".into()),
                        }
                    };
                    match res {
                        Ok(()) => sent += 1,
                        Err(e) => debug!("TLS report for {domain} to {uri} failed: {e}"),
                    }
                }
            }
            i = j;
        }
        if let Err(e) = ctx.store.run(move |s| s.tlsrpt_forget(day)).await {
            warn!("cannot drop TLS report counts: {e}");
        }
    }
    if sent > 0 {
        info!(sent, "TLS reports sent");
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_addresses() {
        assert_eq!(
            parse_txt("v=TLSRPTv1; rua=mailto:tls@example.net,https://r.example.net/v1"),
            Some(vec![
                "mailto:tls@example.net".into(),
                "https://r.example.net/v1".into()
            ])
        );
        assert_eq!(parse_txt("v=TLSRPTv1;rua=ftp://x.example"), None);
        assert_eq!(parse_txt("v=STSv1; rua=mailto:a@example.net"), None);
        assert_eq!(
            parse_txt("v=TLSRPTv1; rua=mailto:a@example.net?subject=x,mailto:b c@example.net"),
            Some(vec!["mailto:a@example.net".into()])
        );
    }

    #[test]
    fn reports_group_sessions_by_policy() {
        let c = |policy: &str, detail: &str, mx: &str, result: &str, count| TlsRptCount {
            day: 20_000,
            domain: "example.net".into(),
            policy: policy.into(),
            detail: detail.into(),
            mx: mx.into(),
            result: result.into(),
            count,
        };
        let sts = r#"["version: STSv1","mode: enforce","mx: mx1.example.net","max_age: 86400"]"#;
        let counts = vec![
            c("no-policy-found", "[]", "mx1.example.net", "", 2),
            c("sts", sts, "mx1.example.net", "", 7),
            c("sts", sts, "mx2.example.net", "certificate-expired", 1),
        ];
        let r = report_json(
            "mail.example.com",
            20_000,
            "20000.example.net@mail.example.com",
            &counts,
        );
        assert_eq!(r["date-range"]["start-datetime"], "2024-10-04T00:00:00Z");
        assert_eq!(r["date-range"]["end-datetime"], "2024-10-04T23:59:59Z");
        let p = r["policies"].as_array().unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[0]["policy"]["policy-type"], "no-policy-found");
        assert_eq!(p[0]["summary"]["total-successful-session-count"], 2);
        assert!(p[0].get("failure-details").is_none());
        assert_eq!(p[1]["policy"]["mx-host"], json!(["mx1.example.net"]));
        assert_eq!(p[1]["summary"]["total-successful-session-count"], 7);
        assert_eq!(p[1]["summary"]["total-failure-session-count"], 1);
        assert_eq!(
            p[1]["failure-details"][0]["result-type"],
            "certificate-expired"
        );

        let m = String::from_utf8(report_email(
            "mail.example.com",
            "example.net",
            "tls@example.net",
            "20000.example.net@mail.example.com",
            &r.to_string(),
        ))
        .unwrap();
        assert!(m.contains("TLS-Report-Domain: example.net\r\n"));
        assert!(m.contains("report-type=\"tlsrpt\""));
        assert!(m.contains("Content-Type: application/tlsrpt+json\r\n"));
    }
}

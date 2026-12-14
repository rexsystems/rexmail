//! DMARC aggregate reports in the panel: where each domain collects them,
//! a summary over a time, and the reports themselves. Domain admins see
//! and set only their own domains.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::Manager,
};
use axum::{
    Json,
    extract::{Path, Query, State},
};
use rexmail_store::{
    DmarcFilter, DmarcReportInfo, DmarcRow, DmarcSummary, domain_of, normalize_address, now,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// Reports in one answer, at most.
const MAX_LIST: usize = 500;
/// The time asked about when none is given.
const DEFAULT_DAYS: i64 = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeQuery {
    domain: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    limit: Option<usize>,
}

/// The filter a manager may ask for: one of their domains, or all of
/// them, over a time that defaults to the last 30 days.
fn filter(ctx: &WebContext, m: &Manager, q: &RangeQuery) -> ApiResult<DmarcFilter> {
    let until = q.until.unwrap_or_else(now);
    let since = q.since.unwrap_or(until - DEFAULT_DAYS * 86_400);
    if since >= until {
        return Err(ApiError::bad_request("since must be before until"));
    }
    let domains = match q.domain.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) => {
            let d = d.to_lowercase();
            m.check_domain(&d, "domain")?;
            if !ctx.store.is_local_domain(&d)? {
                return Err(ApiError::not_found("domain"));
            }
            Some(vec![d])
        }
        None => m.domains.clone(),
    };
    Ok(DmarcFilter {
        domains,
        since: Some(since),
        until: Some(until),
    })
}

fn rate(part: u64, whole: u64) -> Value {
    if whole == 0 {
        Value::Null
    } else {
        json!((part as f64 / whole as f64 * 1000.0).round() / 1000.0)
    }
}

fn summary_json(s: &DmarcSummary, f: &DmarcFilter) -> Value {
    json!({
        "since": f.since,
        "until": f.until,
        "reports": s.reports,
        "messages": s.messages,
        "dkim_pass": s.dkim_pass,
        "spf_pass": s.spf_pass,
        "dmarc_pass": s.dmarc_pass,
        "dkim_rate": rate(s.dkim_pass, s.messages),
        "spf_rate": rate(s.spf_pass, s.messages),
        "dmarc_rate": rate(s.dmarc_pass, s.messages),
        "quarantined": s.quarantined,
        "rejected": s.rejected,
        "sources": s.sources.iter().map(|x| json!({
            "source_ip": x.source_ip,
            "messages": x.messages,
            "dkim_fail": x.dkim_fail,
            "spf_fail": x.spf_fail,
            "dmarc_fail": x.dmarc_fail,
            "header_from": x.header_from,
            "reporters": x.reporters,
        })).collect::<Vec<_>>(),
    })
}

fn report_json(r: &DmarcReportInfo) -> Value {
    json!({
        "id": r.id,
        "domain": r.domain,
        "policy_domain": r.policy_domain,
        "org_name": r.org_name,
        "email": r.email,
        "report_id": r.report_id,
        "date_begin": r.date_begin,
        "date_end": r.date_end,
        "policy": {
            "p": r.p,
            "sp": r.sp,
            "pct": r.pct,
            "adkim": r.adkim,
            "aspf": r.aspf,
        },
        "messages": r.messages,
        "failed": r.failed,
        "received_at": r.received_at,
    })
}

fn row_json(r: &DmarcRow) -> Value {
    json!({
        "source_ip": r.source_ip,
        "count": r.count,
        "disposition": r.disposition,
        "dkim": r.dkim,
        "spf": r.spf,
        "dmarc": if r.passes() { "pass" } else { "fail" },
        "header_from": r.header_from,
        "envelope_from": r.envelope_from,
        "reasons": r.reasons,
        "auth": r.auth.iter().map(|a| json!({
            "method": a.method,
            "domain": a.domain,
            "detail": a.detail,
            "result": a.result,
        })).collect::<Vec<_>>(),
    })
}

/// Totals, pass rates and the busiest sources over a time.
pub async fn summary(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Query(q): Query<RangeQuery>,
) -> ApiResult<Json<Value>> {
    let f = filter(&ctx, &m, &q)?;
    let s = ctx.store.dmarc_summary(&f)?;
    Ok(Json(summary_json(&s, &f)))
}

/// The reports over a time, newest first.
pub async fn reports(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Query(q): Query<RangeQuery>,
) -> ApiResult<Json<Value>> {
    let f = filter(&ctx, &m, &q)?;
    let limit = q.limit.unwrap_or(100).clamp(1, MAX_LIST);
    let list: Vec<Value> = ctx
        .store
        .dmarc_reports(&f, limit)?
        .iter()
        .map(report_json)
        .collect();
    Ok(Json(
        json!({ "reports": list, "keep_days": ctx.logs.dmarc_report_days }),
    ))
}

/// One report with its rows.
pub async fn report(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let (info, rows) = ctx
        .store
        .dmarc_report(id)?
        .ok_or_else(|| ApiError::not_found("report"))?;
    m.check_domain(&info.domain, "report")?;
    let mut v = report_json(&info);
    v["rows"] = Value::Array(rows.iter().map(row_json).collect());
    Ok(Json(v))
}

fn settings_json(ctx: &WebContext, domain: &str) -> ApiResult<Value> {
    let address = ctx.store.dmarc_report_address(domain)?;
    // A report address in another domain needs that domain's leave
    // (RFC 7489 section 7.1), or reporters skip it.
    let authorization = address
        .as_deref()
        .map(domain_of)
        .filter(|d| *d != domain)
        .map(|d| {
            json!({
                "kind": "TXT",
                "name": format!("{domain}._report._dmarc.{d}"),
                "content": "v=DMARC1",
            })
        });
    Ok(json!({
        "domain": domain,
        "report_address": address,
        "rua": address.as_deref().map(|a| format!("mailto:{a}")),
        "authorization_record": authorization,
        "keep_days": ctx.logs.dmarc_report_days,
    }))
}

fn local_domain(ctx: &WebContext, m: &Manager, name: &str) -> ApiResult<String> {
    let name = name.trim().to_lowercase();
    m.check_domain(&name, "domain")?;
    if !ctx.store.is_local_domain(&name)? {
        return Err(ApiError::not_found("domain"));
    }
    Ok(name)
}

/// Where the domain collects its reports.
pub async fn get_settings(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let name = local_domain(&ctx, &m, &name)?;
    Ok(Json(settings_json(&ctx, &name)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsBody {
    report_address: Option<String>,
}

/// Sets or clears where the domain collects its reports. A domain admin
/// may only name an address in a domain they look after.
pub async fn set_settings(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(name): Path<String>,
    Json(b): Json<SettingsBody>,
) -> ApiResult<Json<Value>> {
    let name = local_domain(&ctx, &m, &name)?;
    let address = b
        .report_address
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty());
    if let Some(a) = address {
        if a.len() > 254 {
            return Err(ApiError::bad_request("the address is too long"));
        }
        let a = normalize_address(a)?;
        if !m.manages_address(&a) {
            return Err(ApiError::bad_request(
                "the address must be in a domain you look after",
            ));
        }
    }
    ctx.store.set_dmarc_report_address(&name, address)?;
    m.user.audit(
        &ctx,
        "DMARC report address changed",
        &format!("{name}: {}", address.unwrap_or("none")),
    );
    Ok(Json(settings_json(&ctx, &name)?))
}

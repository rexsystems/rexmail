//! Mailing lists in the panel: lists, subscribers and posts.
//!
//! A list can be managed by its owner, by full admins, and by domain
//! admins for lists in their domains. Anyone else is told it doesn't
//! exist. People without a role make lists only in their own domain, and
//! never with an address like postmaster@ that others rely on.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    mail::clean_html,
    session::User,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
};
use rexmail_delivery::lists::Post;
use rexmail_store::{
    Campaign, ListSettings, MAX_LIST_HTML, MAX_LIST_SUBJECT, MAX_LIST_TEXT, MailingList, Role,
    Subscriber, SubscriberStatus, domain_of,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};

/// Most addresses one import takes.
const MAX_IMPORT: usize = 10_000;
/// Local parts people expect to reach the people running a domain.
const RESERVED: &[&str] = &[
    "postmaster",
    "abuse",
    "hostmaster",
    "webmaster",
    "mailer-daemon",
    "root",
    "admin",
    "administrator",
    "security",
    "noc",
];

fn list_json(l: &MailingList) -> Value {
    json!({
        "id": l.id,
        "address": l.address,
        "name": l.name,
        "description": l.description,
        "owner": l.owner,
        "double_opt_in": l.double_opt_in,
        "from_name": l.from_name,
        "footer": l.footer,
        "created_at": l.created_at,
        "counts": {
            "confirmed": l.confirmed,
            "pending": l.pending,
            "unsubscribed": l.unsubscribed,
            "bounced": l.bounced,
        },
    })
}

fn subscriber_json(s: &Subscriber) -> Value {
    json!({
        "id": s.id,
        "address": s.address,
        "status": s.status.as_str(),
        "created_at": s.created_at,
        "confirmed_at": s.confirmed_at,
        "source": s.source,
        "bounces": s.bounces,
    })
}

fn campaign_json(c: &Campaign) -> Value {
    json!({
        "id": c.id,
        "subject": c.subject,
        "status": c.status,
        "created_at": c.created_at,
        "sent_at": c.sent_at,
        "recipients": c.recipients,
        "sent": c.sent,
        "has_html": !c.body_html.is_empty(),
    })
}

/// The domains a user manages, and whether they manage all.
async fn reach(ctx: &WebContext, user: &User) -> ApiResult<(Vec<String>, bool)> {
    if user.is_admin() {
        return Ok((Vec::new(), true));
    }
    let id = user.info.id;
    Ok((ctx.store.run(move |s| s.managed_domains(id)).await?, false))
}

/// A list the user may manage; otherwise "not found".
async fn manageable(ctx: &WebContext, user: &User, id: i64) -> ApiResult<MailingList> {
    let list = ctx
        .store
        .run(move |s| s.mailing_list(id))
        .await?
        .ok_or_else(|| ApiError::not_found("list"))?;
    if list.owner_id == user.info.id {
        return Ok(list);
    }
    let (domains, all) = reach(ctx, user).await?;
    let d = domain_of(&list.address);
    if all || domains.iter().any(|m| m.eq_ignore_ascii_case(d)) {
        Ok(list)
    } else {
        Err(ApiError::not_found("list"))
    }
}

pub async fn list(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let (domains, all) = reach(&ctx, &user).await?;
    let id = user.info.id;
    let lists = ctx
        .store
        .run(move |s| s.manageable_lists(id, &domains, all))
        .await?;
    let l = ctx.delivery.lists;
    Ok(Json(json!({
        "lists": lists.iter().map(list_json).collect::<Vec<_>>(),
        "public_url": ctx.public_url,
        "limits": {
            "per_minute": l.per_minute,
            "max_per_hour": l.max_per_hour,
            "max_subscribers": l.max_subscribers,
            "max_per_account": l.max_per_account,
        },
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewList {
    address: String,
    /// Another account to own it; admins and domain admins only.
    owner: Option<String>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "yes")]
    double_opt_in: bool,
    #[serde(default)]
    from_name: String,
    #[serde(default)]
    footer: String,
}

fn yes() -> bool {
    true
}

pub async fn create(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<NewList>,
) -> ApiResult<Json<Value>> {
    let address = rexmail_store::normalize_address(&b.address)?.to_lowercase();
    let domain = domain_of(&address).to_owned();
    let (domains, all) = reach(&ctx, &user).await?;
    let manages = all || domains.iter().any(|d| d.eq_ignore_ascii_case(&domain));
    if !manages {
        if !domain.eq_ignore_ascii_case(domain_of(&user.info.address)) {
            return Err(ApiError::bad_request(
                "you can make lists only in your own domain",
            ));
        }
        let local = address.split('@').next().unwrap_or_default();
        if RESERVED.contains(&local) {
            return Err(ApiError::bad_request(format!(
                "{local}@ is kept for the people who run the domain"
            )));
        }
    }
    let owner_id = match b.owner.as_deref().map(str::trim).filter(|o| !o.is_empty()) {
        None => user.info.id,
        Some(o) => {
            let owner_domain = domain_of(o).to_owned();
            if !(all
                || (manages
                    && domains
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(&owner_domain))))
            {
                return Err(ApiError::new(
                    axum::http::StatusCode::FORBIDDEN,
                    "only admins can make lists for other people",
                ));
            }
            let o = o.to_owned();
            let acc = ctx
                .store
                .run(move |s| s.account_by_address(&o))
                .await?
                .ok_or_else(|| ApiError::bad_request("there's no account with that address"))?;
            // Domain admins don't hand lists to admins.
            if !all {
                let id = acc.id;
                let info = ctx.store.run(move |s| s.account_info(id)).await?;
                if info.is_some_and(|i| i.role == Role::Admin) {
                    return Err(ApiError::bad_request(
                        "there's no account with that address",
                    ));
                }
            }
            acc.id
        }
    };
    let mut settings = ListSettings {
        name: b.name,
        description: b.description,
        double_opt_in: b.double_opt_in,
        from_name: b.from_name,
        footer: b.footer,
    };
    settings.validate()?;
    let max = ctx.delivery.lists.max_per_account as usize;
    let list = ctx
        .store
        .run(move |s| s.create_list(owner_id, &address, &settings, max))
        .await?;
    user.audit(&ctx, "list added", &list.address);
    Ok(Json(json!({ "list": list_json(&list) })))
}

pub async fn get_one(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let list = manageable(&ctx, &user, id).await?;
    Ok(Json(json!({ "list": list_json(&list) })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeList {
    name: Option<String>,
    description: Option<String>,
    double_opt_in: Option<bool>,
    from_name: Option<String>,
    footer: Option<String>,
}

pub async fn update(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(b): Json<ChangeList>,
) -> ApiResult<Json<Value>> {
    let l = manageable(&ctx, &user, id).await?;
    let mut s = ListSettings {
        name: b.name.unwrap_or(l.name),
        description: b.description.unwrap_or(l.description),
        double_opt_in: b.double_opt_in.unwrap_or(l.double_opt_in),
        from_name: b.from_name.unwrap_or(l.from_name),
        footer: b.footer.unwrap_or(l.footer),
    };
    s.validate()?;
    let list = ctx
        .store
        .run(move |st| {
            st.update_list(id, &s)?;
            st.mailing_list(id)
        })
        .await?
        .ok_or_else(|| ApiError::not_found("list"))?;
    user.audit(&ctx, "list changed", &list.address);
    Ok(Json(json!({ "list": list_json(&list) })))
}

pub async fn remove(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let l = manageable(&ctx, &user, id).await?;
    ctx.store.run(move |s| s.delete_list(id)).await?;
    user.audit(&ctx, "list removed", &l.address);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct SubscriberQuery {
    #[serde(default)]
    q: String,
    status: Option<String>,
    #[serde(default)]
    offset: u32,
}

pub async fn subscribers(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Query(q): Query<SubscriberQuery>,
) -> ApiResult<Json<Value>> {
    manageable(&ctx, &user, id).await?;
    let status = match q.status.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(s) => Some(
            SubscriberStatus::parse(s).ok_or_else(|| ApiError::bad_request("unknown status"))?,
        ),
    };
    let text: String = q.q.chars().take(200).collect();
    let offset = q.offset;
    let subs = ctx
        .store
        .run(move |s| s.subscribers(id, &text, status, 101, offset))
        .await?;
    let more = subs.len() > 100;
    Ok(Json(json!({
        "subscribers": subs.iter().take(100).map(subscriber_json).collect::<Vec<_>>(),
        "more": more,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    /// Pasted addresses, one per line or separated by commas.
    addresses: String,
    /// The manager says these people agreed to get the list.
    consent: bool,
}

pub async fn import(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(b): Json<Import>,
) -> ApiResult<Json<Value>> {
    let l = manageable(&ctx, &user, id).await?;
    if !b.consent {
        return Err(ApiError::bad_request(
            "add people only when they agreed to get this list",
        ));
    }
    let addresses: Vec<String> = b
        .addresses
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .map(|a| a.trim_matches(|c| c == '<' || c == '>' || c == '"'))
        .filter(|a| !a.is_empty())
        .map(str::to_owned)
        .collect();
    if addresses.len() > MAX_IMPORT {
        return Err(ApiError::bad_request(format!(
            "add at most {MAX_IMPORT} addresses at a time"
        )));
    }
    let max = ctx.delivery.lists.max_subscribers as usize;
    let (added, skipped) = ctx
        .store
        .run(move |s| s.import_subscribers(id, &addresses, max))
        .await?;
    user.audit(
        &ctx,
        "list subscribers added",
        &format!("{}: {added} added, {skipped} skipped", l.address),
    );
    Ok(Json(json!({ "added": added, "skipped": skipped })))
}

pub async fn remove_subscriber(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path((id, sub)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    let l = manageable(&ctx, &user, id).await?;
    if !ctx.store.run(move |s| s.remove_subscriber(id, sub)).await? {
        return Err(ApiError::not_found("subscriber"));
    }
    user.audit(&ctx, "list subscriber removed", &l.address);
    Ok(Json(json!({ "ok": true })))
}

/// A CSV cell that a spreadsheet won't take for a formula.
fn csv_cell(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Every subscriber as CSV.
pub async fn export(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let l = manageable(&ctx, &user, id).await?;
    let subs = ctx
        .store
        .run(move |s| s.subscribers(id, "", None, u32::MAX, 0))
        .await?;
    let mut out = String::from("address,status,created_at,confirmed_at,source,bounces\r\n");
    for s in &subs {
        out.push_str(&format!(
            "{},{},{},{},{},{}\r\n",
            csv_cell(&s.address),
            s.status.as_str(),
            s.created_at,
            s.confirmed_at.map(|t| t.to_string()).unwrap_or_default(),
            csv_cell(&s.source),
            s.bounces
        ));
    }
    user.audit(&ctx, "list exported", &l.address);
    let name = format!(
        "attachment; filename=\"{}.csv\"",
        l.address.replace(['@', '"', '\\'], "_")
    );
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/csv; charset=utf-8"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&name).map_err(ApiError::internal)?,
            ),
        ],
        out,
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compose {
    subject: String,
    text: String,
    #[serde(default)]
    html: String,
}

impl Compose {
    fn check(&mut self) -> ApiResult<()> {
        self.subject = self.subject.trim().replace(['\r', '\n'], " ");
        if self.subject.is_empty() || self.subject.chars().count() > MAX_LIST_SUBJECT {
            return Err(ApiError::bad_request(format!(
                "the subject must be 1 to {MAX_LIST_SUBJECT} characters"
            )));
        }
        if self.text.trim().is_empty() {
            return Err(ApiError::bad_request("write the text of the post"));
        }
        if self.text.len() > MAX_LIST_TEXT || self.html.len() > MAX_LIST_HTML {
            return Err(ApiError::bad_request("the post is too long"));
        }
        Ok(())
    }

    fn post(&self) -> Post<'_> {
        Post {
            subject: &self.subject,
            text: &self.text,
            html: Some(&self.html),
        }
    }
}

pub async fn campaigns(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    manageable(&ctx, &user, id).await?;
    let cs = ctx.store.run(move |s| s.campaigns(id)).await?;
    Ok(Json(json!({
        "campaigns": cs.iter().map(campaign_json).collect::<Vec<_>>(),
    })))
}

/// Starts sending a post to every confirmed subscriber.
pub async fn send(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(mut b): Json<Compose>,
) -> ApiResult<Json<Value>> {
    b.check()?;
    let l = manageable(&ctx, &user, id).await?;
    if l.confirmed == 0 {
        return Err(ApiError::bad_request("the list has nobody to send to yet"));
    }
    let c = ctx
        .store
        .run(move |s| s.create_campaign(id, &b.subject, &b.text, &b.html))
        .await?;
    ctx.delivery.list_wake.notify_one();
    user.audit(
        &ctx,
        "list post sent",
        &format!("{}: {} ({} people)", l.address, c.subject, c.recipients),
    );
    Ok(Json(json!({ "campaign": campaign_json(&c) })))
}

pub async fn cancel(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path((id, campaign)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    let l = manageable(&ctx, &user, id).await?;
    let ok = ctx
        .store
        .run(move |s| {
            if s.campaign(campaign)?.is_none_or(|c| c.list_id != id) {
                return Ok(false);
            }
            s.cancel_campaign(campaign)
        })
        .await?;
    if !ok {
        return Err(ApiError::not_found("a post still sending"));
    }
    user.audit(&ctx, "list post stopped", &l.address);
    Ok(Json(json!({ "ok": true })))
}

/// What a post will look like, footer and all, with the HTML cleaned as
/// the webmail cleans mail.
pub async fn preview(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(mut b): Json<Compose>,
) -> ApiResult<Json<Value>> {
    b.check()?;
    let l = manageable(&ctx, &user, id).await?;
    let url = ctx.delivery.list_unsubscribe_url("preview");
    let message = ctx
        .delivery
        .list_message(&l, &user.info.address, &b.post(), &url, &l.address, 0);
    let parsed = mail_parser::MessageParser::default()
        .parse(&message)
        .ok_or_else(|| ApiError::internal("the preview can't be read"))?;
    let text = parsed.body_text(0).map(|t| t.into_owned());
    let html = (!b.html.trim().is_empty())
        .then(|| parsed.body_html(0))
        .flatten()
        .map(|h| clean_html(&h, HashMap::new()).0);
    Ok(Json(json!({ "text": text, "html": html })))
}

/// Sends the post to the signed-in person only, to see it in a mail app.
pub async fn test(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(mut b): Json<Compose>,
) -> ApiResult<Json<Value>> {
    b.check()?;
    let l = manageable(&ctx, &user, id).await?;
    let to = user.info.address.clone();
    let d = ctx.delivery.clone();
    let sent = ctx
        .store
        .run(move |st| {
            let subject = format!("[Test] {}", b.subject);
            let post = Post {
                subject: &subject,
                ..b.post()
            };
            let url = d.list_unsubscribe_url("test");
            let m = d.list_message(&l, &to, &post, &url, &l.address, 0);
            d.send_from_list(st, &l, &to, &m)
        })
        .await?;
    if !sent {
        return Err(ApiError::bad_request("your address can't get mail here"));
    }
    Ok(Json(json!({ "to": user.info.address })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_cells_are_safe() {
        assert_eq!(csv_cell("a@x.org"), "a@x.org");
        assert_eq!(csv_cell("=cmd@x.org"), "'=cmd@x.org");
        assert_eq!(csv_cell("\"a,b\"@x.org"), "\"\"\"a,b\"\"@x.org\"");
    }
}

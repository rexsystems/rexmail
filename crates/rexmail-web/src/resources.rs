//! Rooms and equipment: accounts that answer meeting invitations by
//! themselves. Full admins and domain admins manage them, each within
//! the domains they look after.

use crate::{
    WebContext,
    admin::managed_target,
    error::{ApiError, ApiResult},
    me::hash,
    session::Manager,
};
use axum::{
    Json,
    extract::{Path, State},
};
use rexmail_store::{AccountInfo, Booking, Resource, ResourceKind, domain_of, now};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// Largest room a form will take; a typo shouldn't make a stadium.
const MAX_CAPACITY: u32 = 100_000;

#[derive(Deserialize)]
pub struct ResourceBody {
    kind: String,
    booking: String,
    #[serde(default)]
    capacity: u32,
}

impl ResourceBody {
    fn parse(&self) -> ApiResult<Resource> {
        let kind = ResourceKind::parse(&self.kind)
            .ok_or_else(|| ApiError::bad_request("kind must be room, equipment or other"))?;
        let booking = Booking::parse(&self.booking).ok_or_else(|| {
            ApiError::bad_request("booking must be accept, accept_if_free or manual")
        })?;
        if self.capacity > MAX_CAPACITY {
            return Err(ApiError::bad_request("that capacity is too large"));
        }
        Ok(Resource {
            kind,
            booking,
            capacity: if kind == ResourceKind::Room {
                self.capacity
            } else {
                0
            },
        })
    }
}

fn resource_json(a: &AccountInfo, r: &Resource, next: Option<Value>, upcoming: usize) -> Value {
    json!({
        "id": a.id,
        "address": a.address,
        "display_name": a.display_name,
        "kind": r.kind.as_str(),
        "booking": r.booking.as_str(),
        "capacity": r.capacity,
        "upcoming": upcoming,
        "next": next,
    })
}

fn booking_json(b: &rexmail_store::ResourceBooking) -> Value {
    json!({
        "uid": b.uid,
        "starts": b.starts,
        "ends": b.ends,
        "organizer": b.organizer,
        "summary": b.summary,
    })
}

pub async fn list(State(ctx): State<Arc<WebContext>>, m: Manager) -> ApiResult<Json<Value>> {
    let mut out = Vec::new();
    for (id, r) in ctx.store.resources()? {
        let Some(a) = ctx.store.account_info(id)? else {
            continue;
        };
        if !m.manages_address(&a.address) {
            continue;
        }
        let bookings = ctx.store.resource_bookings(id, now())?;
        out.push(resource_json(
            &a,
            &r,
            bookings.first().map(booking_json),
            bookings.len(),
        ));
    }
    Ok(Json(json!(out)))
}

#[derive(Deserialize)]
pub struct NewResource {
    address: String,
    #[serde(default)]
    display_name: String,
    #[serde(flatten)]
    resource: ResourceBody,
}

/// Makes a new resource account. Its password is made up and never
/// shown: nobody signs in as a room. An admin who wants to read its
/// mailbox sets a new password for it.
pub async fn create(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Json(body): Json<NewResource>,
) -> ApiResult<Json<Value>> {
    let r = body.resource.parse()?;
    let address = body.address.trim();
    let domain = domain_of(address).to_lowercase();
    m.check_domain(&domain, "domain")?;
    if body.display_name.trim().is_empty() {
        return Err(ApiError::bad_request("give the room or item a name"));
    }
    if !ctx.store.domain_has_room_for_account(&domain)? {
        return Err(ApiError::bad_request(format!(
            "{domain} already has as many accounts as its limit allows"
        )));
    }
    let password = rexmail_auth::generate_password().map_err(ApiError::internal)?;
    let acc = ctx.store.create_account(address, &hash(&password).await?)?;
    ctx.store
        .set_display_name(acc.id, body.display_name.trim())?;
    let quota = ctx.store.domain_limits(&domain)?.default_quota_bytes;
    if quota > 0 {
        ctx.store.set_quota(acc.id, quota)?;
    }
    ctx.store.set_resource(acc.id, &r)?;
    m.user.audit(
        &ctx,
        "resource added",
        &format!("{} ({})", acc.address, r.kind.as_str()),
    );
    let info = ctx
        .store
        .account_info(acc.id)?
        .ok_or_else(|| ApiError::not_found("account"))?;
    Ok(Json(resource_json(&info, &r, None, 0)))
}

/// Makes an existing account a resource or changes how it books.
pub async fn set(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(id): Path<i64>,
    Json(body): Json<ResourceBody>,
) -> ApiResult<Json<Value>> {
    let acc = managed_target(&ctx, &m, id)?;
    if acc.role == rexmail_store::Role::Admin || !ctx.store.managed_domains(id)?.is_empty() {
        return Err(ApiError::bad_request(
            "an admin or domain admin can't be a resource",
        ));
    }
    let r = body.parse()?;
    ctx.store.set_resource(id, &r)?;
    m.user.audit(
        &ctx,
        "resource changed",
        &format!(
            "{}: {}, {}",
            acc.address,
            r.kind.as_str(),
            r.booking.as_str()
        ),
    );
    let bookings = ctx.store.resource_bookings(id, now())?;
    Ok(Json(resource_json(
        &acc,
        &r,
        bookings.first().map(booking_json),
        bookings.len(),
    )))
}

/// Turns a resource back into a plain account.
pub async fn clear(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let acc = managed_target(&ctx, &m, id)?;
    if ctx.store.resource(id)?.is_none() {
        return Err(ApiError::not_found("resource"));
    }
    ctx.store.clear_resource(id)?;
    m.user.audit(&ctx, "resource removed", &acc.address);
    Ok(Json(json!({ "status": "ok" })))
}

/// What a resource is booked for from now on.
pub async fn bookings(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    managed_target(&ctx, &m, id)?;
    if ctx.store.resource(id)?.is_none() {
        return Err(ApiError::not_found("resource"));
    }
    let list: Vec<Value> = ctx
        .store
        .resource_bookings(id, now())?
        .iter()
        .map(booking_json)
        .collect();
    Ok(Json(json!(list)))
}

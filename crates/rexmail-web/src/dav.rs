//! The panel's calendars and contacts pages: a person's calendars and
//! address books, the addresses to give a CalDAV or CardDAV app, and
//! sharing with other accounts on this server. The protocol itself lives
//! in `rexmail-dav`.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::User,
};
use axum::{
    Json,
    extract::{Path, Request, State},
    http::{StatusCode, Uri},
    response::Response,
};
use rexmail_dav::{PanelError, db::Owner};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

impl From<PanelError> for ApiError {
    fn from(e: PanelError) -> Self {
        match e {
            PanelError::NotFound(what) => ApiError::not_found(&what),
            PanelError::Invalid(m) => ApiError::bad_request(m),
            PanelError::Internal(m) => ApiError::internal(m),
        }
    }
}

fn dav(ctx: &WebContext) -> ApiResult<Arc<rexmail_dav::Dav>> {
    ctx.dav.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "calendars and contacts aren't turned on on this server",
        )
    })
}

fn owner(user: &User) -> Owner {
    Owner {
        id: user.info.id,
        address: user.info.address.clone(),
    }
}

/// Runs blocking DAV work off the async threads.
async fn run<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, PanelError> + Send + 'static,
) -> ApiResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::from)
}

pub async fn list(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let dav = dav(&ctx)?;
    let me = owner(&user);
    let list = run(move || dav.panel_list(&me)).await?;
    let base = ctx.public_url.trim_end_matches('/');
    Ok(Json(json!({
        "collections": list,
        "server": format!("{base}{}/", rexmail_dav::BASE),
        "principal": format!("{base}{}/principals/{}/", rexmail_dav::BASE, user.info.address),
    })))
}

#[derive(Deserialize)]
pub struct NewCollection {
    kind: String,
    name: String,
    #[serde(default)]
    color: String,
}

pub async fn create(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<NewCollection>,
) -> ApiResult<Json<Value>> {
    let dav = dav(&ctx)?;
    let me = owner(&user);
    let name = body.name.clone();
    let info = run(move || dav.panel_create(&me, &body.kind, &body.name, &body.color)).await?;
    user.audit(&ctx, "collection added", &name);
    Ok(Json(json!(info)))
}

#[derive(Deserialize)]
pub struct CollectionChange {
    name: Option<String>,
    color: Option<String>,
    description: Option<String>,
}

pub async fn update(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(body): Json<CollectionChange>,
) -> ApiResult<Json<Value>> {
    let dav = dav(&ctx)?;
    let me = owner(&user);
    let info = run(move || {
        dav.panel_update(
            &me,
            id,
            body.name.as_deref(),
            body.color.as_deref(),
            body.description.as_deref(),
        )
    })
    .await?;
    Ok(Json(json!(info)))
}

pub async fn remove(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let dav = dav(&ctx)?;
    let me = owner(&user);
    run(move || dav.panel_delete(&me, id)).await?;
    user.audit(&ctx, "collection removed", &id.to_string());
    Ok(Json(json!({ "status": "ok" })))
}

#[derive(Deserialize)]
pub struct NewShare {
    address: String,
    #[serde(default)]
    writable: bool,
}

pub async fn share(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(body): Json<NewShare>,
) -> ApiResult<Json<Value>> {
    let dav = dav(&ctx)?;
    let me = owner(&user);
    let detail = format!(
        "{id} with {} ({})",
        body.address.trim(),
        if body.writable {
            "can edit"
        } else {
            "read only"
        }
    );
    let info = run(move || dav.panel_share(&me, id, &body.address, body.writable)).await?;
    user.audit(&ctx, "collection shared", &detail);
    Ok(Json(json!(info)))
}

pub async fn unshare(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path((id, account)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    let dav = dav(&ctx)?;
    let me = owner(&user);
    let info = run(move || dav.panel_unshare(&me, id, account)).await?;
    user.audit(
        &ctx,
        "collection unshared",
        &format!("{id} from account {account}"),
    );
    Ok(Json(json!(info)))
}

pub async fn leave(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let dav = dav(&ctx)?;
    let me = owner(&user);
    run(move || dav.panel_leave(&me, id)).await?;
    Ok(Json(json!({ "status": "ok" })))
}

/// The panel's fallback: a CalDAV or CardDAV client asking `/` for its
/// principal is answered by `rexmail-dav`, and Outlook asking for settings
/// by `autoconfig`; everything else gets the panel's pages.
pub async fn fallback(State(ctx): State<Arc<WebContext>>, uri: Uri, req: Request) -> Response {
    if let Some(dav) = ctx.dav.clone()
        && rexmail_dav::is_root_discovery(req.method(), uri.path())
    {
        return rexmail_dav::handle_root(dav, client_ip, req).await;
    }
    if rexmail_autoconfig::autodiscover::is_path(uri.path()) {
        return crate::autoconfig::autodiscover(ctx, req).await;
    }
    crate::assets::serve(uri).await
}

/// Where `rexmail-dav` finds the client's address.
pub fn client_ip(ext: &axum::http::Extensions) -> Option<std::net::IpAddr> {
    ext.get::<crate::session::ClientIp>().map(|c| c.0)
}

//! Backups in the panel, for admins: the passphrase, where backups go,
//! schedules, the list of archives, and backing up, checking, restoring,
//! downloading and deleting them.
//!
//! Backups, checks and restores can take long, so they run in the
//! background; the page follows them through the current activity and the
//! run history. Restoring a whole server needs it stopped and is done from
//! the command line; the panel restores mailboxes and domains.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::Admin,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use futures_util::StreamExt;
use rexmail_backup::{
    BackupError, BackupScope, BackupService, TargetInput,
    catalog::ScheduleSettings,
    export::{Mode, Scope},
};
use rexmail_vault::Secret;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

pub fn routes() -> Router<Arc<WebContext>> {
    Router::new()
        .route("/backup", get(overview))
        .route("/backup/passphrase", post(passphrase))
        .route("/backup/targets", post(add_target))
        .route("/backup/targets/{id}", axum::routing::delete(delete_target))
        .route("/backup/targets/{id}/test", post(test_target))
        .route("/backup/targets/{id}/scan", post(scan_target))
        .route("/backup/schedules", post(add_schedule))
        .route(
            "/backup/schedules/{id}",
            put(update_schedule).delete(delete_schedule),
        )
        .route("/backup/schedules/{id}/run", post(run_schedule))
        .route("/backup/run", post(backup_now))
        .route(
            "/backup/archives/{id}",
            axum::routing::delete(delete_archive),
        )
        .route("/backup/archives/{id}/verify", post(verify))
        .route("/backup/archives/{id}/restore", post(restore))
        .route("/backup/archives/{id}/download", get(download))
}

fn svc(ctx: &WebContext) -> ApiResult<&Arc<BackupService>> {
    ctx.backup.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "backups are not running on this server",
        )
    })
}

impl From<BackupError> for ApiError {
    fn from(e: BackupError) -> Self {
        match e {
            BackupError::NotFound(m) => {
                ApiError::new(StatusCode::NOT_FOUND, format!("{m} not found"))
            }
            BackupError::Conflict(m) => ApiError::new(StatusCode::CONFLICT, m),
            BackupError::Invalid(m) => ApiError::bad_request(m),
            BackupError::Store(s) => s.into(),
            e @ (BackupError::NoPassphrase
            | BackupError::Passphrase
            | BackupError::Integrity(_)
            | BackupError::Format(_)
            | BackupError::Remote(_)) => ApiError::bad_request(e.to_string()),
            other => ApiError::internal(other),
        }
    }
}

/// Fails early when something is already running.
fn not_busy(svc: &BackupService) -> ApiResult<()> {
    if let Some(a) = svc.activity() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("a {} is running; try again when it ends", a.action),
        ));
    }
    Ok(())
}

pub async fn overview(State(ctx): State<Arc<WebContext>>, _admin: Admin) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let c = svc.catalog();
    Ok(Json(json!({
        "passphrase_set": svc.has_passphrase(),
        "activity": svc.activity(),
        "targets": c.targets()?,
        "schedules": c.schedules()?,
        "archives": c.archives(false)?,
        "runs": c.runs(30)?,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassphraseBody {
    /// Your own; empty makes one.
    #[serde(default)]
    passphrase: String,
    #[serde(default)]
    replace: bool,
}

pub async fn passphrase(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Json(b): Json<PassphraseBody>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let shown = if b.passphrase.is_empty() {
        Some(svc.new_passphrase(b.replace)?)
    } else {
        svc.set_passphrase(&Secret::new(b.passphrase), b.replace)?;
        None
    };
    admin.audit(
        &ctx,
        if b.replace {
            "backup passphrase replaced"
        } else {
            "backup passphrase set"
        },
        "",
    );
    // A made-up passphrase is shown this one time.
    Ok(Json(
        json!({ "passphrase": shown.as_ref().map(|p| p.expose()) }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetBody {
    name: String,
    kind: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    bucket: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    access_key: String,
    #[serde(default)]
    secret_key: String,
    #[serde(default = "yes")]
    path_style: bool,
}

fn yes() -> bool {
    true
}

pub async fn add_target(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Json(b): Json<TargetBody>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let t = svc.add_target(&TargetInput {
        name: b.name,
        kind: b.kind,
        path: b.path,
        endpoint: b.endpoint,
        region: b.region,
        bucket: b.bucket,
        prefix: b.prefix,
        access_key: b.access_key,
        secret_key: Secret::new(b.secret_key),
        path_style: b.path_style,
    })?;
    admin.audit(
        &ctx,
        "backup storage added",
        &format!("{} ({})", t.name, t.kind),
    );
    // Check access right away, so a typo shows now and not at 2 am.
    let test = svc.test_target(t.id).await.err().map(|e| e.to_string());
    Ok(Json(json!({ "target": t, "test_error": test })))
}

pub async fn delete_target(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    svc.delete_target(id)?;
    admin.audit(&ctx, "backup storage removed", &id.to_string());
    Ok(Json(json!({ "status": "ok" })))
}

pub async fn test_target(
    State(ctx): State<Arc<WebContext>>,
    _admin: Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    Ok(Json(match svc.test_target(id).await {
        Ok(()) => json!({ "ok": true }),
        Err(e @ BackupError::NotFound(_)) => return Err(e.into()),
        Err(e) => json!({ "ok": false, "error": e.to_string() }),
    }))
}

pub async fn scan_target(
    State(ctx): State<Arc<WebContext>>,
    _admin: Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    Ok(Json(json!(svc.scan(id).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleBody {
    #[serde(default)]
    name: String,
    target_id: i64,
    scope: String,
    every: String,
    at_minute: u32,
    #[serde(default)]
    weekday: u32,
    #[serde(default = "six")]
    full_every: u32,
    keep: u32,
    #[serde(default = "yes")]
    enabled: bool,
}

fn six() -> u32 {
    6
}

impl ScheduleBody {
    fn settings(self) -> ApiResult<ScheduleSettings> {
        Ok(ScheduleSettings {
            name: self.name.trim().to_owned(),
            target_id: self.target_id,
            scope: BackupScope::parse(&self.scope)?.as_string(),
            every: self.every,
            at_minute: self.at_minute,
            weekday: self.weekday,
            full_every: self.full_every,
            keep: self.keep,
            enabled: self.enabled,
        })
    }
}

pub async fn add_schedule(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Json(b): Json<ScheduleBody>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let s = svc.add_schedule(&b.settings()?)?;
    admin.audit(
        &ctx,
        "backup schedule added",
        &format!("{} {}", s.scope, s.every),
    );
    Ok(Json(json!(s)))
}

pub async fn update_schedule(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Path(id): Path<i64>,
    Json(b): Json<ScheduleBody>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let s = svc.update_schedule(id, &b.settings()?)?;
    admin.audit(
        &ctx,
        "backup schedule changed",
        &format!("{} {}", s.scope, s.every),
    );
    Ok(Json(json!(s)))
}

pub async fn delete_schedule(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    svc.catalog().delete_schedule(id)?;
    admin.audit(&ctx, "backup schedule removed", &id.to_string());
    Ok(Json(json!({ "status": "ok" })))
}

pub async fn run_schedule(
    State(ctx): State<Arc<WebContext>>,
    _admin: Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    svc.run_schedule_now(id)?;
    Ok(Json(json!({ "status": "queued" })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunBody {
    target_id: i64,
    scope: String,
}

pub async fn backup_now(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Json(b): Json<RunBody>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?.clone();
    let scope = BackupScope::parse(&b.scope)?;
    if !svc.has_passphrase() {
        return Err(BackupError::NoPassphrase.into());
    }
    svc.catalog()
        .target(b.target_id)?
        .ok_or_else(|| ApiError::not_found("storage"))?;
    not_busy(&svc)?;
    admin.audit(&ctx, "backup started", &scope.as_string());
    let actor = admin.info.address.clone();
    tokio::spawn(async move {
        if let Err(e) = svc.backup(b.target_id, &scope, None, &actor).await {
            tracing::warn!("backup from the panel failed: {e}");
        }
    });
    Ok(Json(json!({ "status": "started" })))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct KeyBody {
    /// For archives made with another passphrase.
    #[serde(default)]
    passphrase: String,
}

fn given(p: String) -> Option<Secret> {
    (!p.is_empty()).then(|| Secret::new(p))
}

pub async fn verify(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Path(id): Path<String>,
    body: Option<Json<KeyBody>>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?.clone();
    svc.catalog()
        .archive(&id)?
        .ok_or_else(|| ApiError::not_found("archive"))?;
    not_busy(&svc)?;
    let pass = given(body.map(|b| b.0.passphrase).unwrap_or_default());
    let actor = admin.info.address.clone();
    tokio::spawn(async move {
        if let Err(e) = svc.verify(&id, pass.as_ref(), &actor).await {
            tracing::warn!("backup check failed: {e}");
        }
    });
    Ok(Json(json!({ "status": "started" })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreBody {
    #[serde(default)]
    accounts: Vec<String>,
    #[serde(default)]
    domain: String,
    mode: String,
    #[serde(default)]
    passphrase: String,
}

pub async fn restore(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Path(id): Path<String>,
    Json(b): Json<RestoreBody>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?.clone();
    let a = svc
        .catalog()
        .archive(&id)?
        .ok_or_else(|| ApiError::not_found("archive"))?;
    let mode = Mode::parse(&b.mode)
        .ok_or_else(|| ApiError::bad_request("mode is new, replace or merge"))?;
    let accounts: Vec<String> = b
        .accounts
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let select = match (accounts.is_empty(), b.domain.trim()) {
        (true, "") => None,
        (false, "") => Some(Scope::Accounts(accounts)),
        (true, d) => Some(Scope::Domain(d.to_owned())),
        _ => {
            return Err(ApiError::bad_request(
                "choose mailboxes or a domain, not both",
            ));
        }
    };
    if select.is_none() && (a.kind == "full" || a.kind == "incremental") {
        return Err(ApiError::bad_request(
            "choose the mailboxes or the domain to restore; a whole server is restored with `rexmail backup restore-server`",
        ));
    }
    not_busy(&svc)?;
    admin.audit(&ctx, "restore started", &format!("{} ({})", a.name, b.mode));
    let pass = given(b.passphrase);
    let actor = admin.info.address.clone();
    tokio::spawn(async move {
        if let Err(e) = svc.restore(&id, select, mode, pass.as_ref(), &actor).await {
            tracing::warn!("restore from the panel failed: {e}");
        }
    });
    Ok(Json(json!({ "status": "started" })))
}

pub async fn delete_archive(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let a = svc
        .catalog()
        .archive(&id)?
        .ok_or_else(|| ApiError::not_found("archive"))?;
    svc.delete_archive(&id).await?;
    admin.audit(&ctx, "backup deleted", &a.name);
    Ok(Json(json!({ "status": "ok" })))
}

/// Deletes a temporary download copy once it has been sent.
struct TempFile(Option<std::path::PathBuf>);

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(&p);
            if let Some(d) = p.parent() {
                let _ = std::fs::remove_dir(d);
            }
        }
    }
}

/// The archive file itself: encrypted, so safe to keep anywhere.
pub async fn download(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let svc = svc(&ctx)?;
    let (row, path, temp) = svc.download(&id).await?;
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(ApiError::internal)?;
    let len = file.metadata().await.map_err(ApiError::internal)?.len();
    admin.audit(&ctx, "backup downloaded", &row.name);
    let guard = TempFile(temp.then_some(path));
    let stream = tokio_util::io::ReaderStream::with_capacity(file, 256 * 1024).map(move |chunk| {
        let _keep = &guard;
        chunk
    });
    let mut res = Body::from_stream(stream).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    // The name only has safe characters (checked when it was made).
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", row.name)) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(res)
}

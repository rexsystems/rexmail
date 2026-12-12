//! Sync jobs in the panel: people copy mail from their old provider into
//! their own account; admins see and manage everyone's jobs, can make jobs
//! for any account and set how the server runs them.
//!
//! Passwords go one way: in when a job is saved, never back out.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::{Admin, User},
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use rexmail_sync::{Actor, FolderRules, Job, JobSettings, SyncError, SyncService};
use rexmail_vault::Secret;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

pub fn routes() -> Router<Arc<WebContext>> {
    Router::new()
        .route("/sync/jobs", get(list).post(create))
        .route("/sync/jobs/{id}", get(get_job).put(update).delete(remove))
        .route("/sync/jobs/{id}/run", post(run))
        .route("/sync/jobs/{id}/stop", post(stop))
        .route("/sync/jobs/{id}/test", post(test_saved))
        .route("/sync/jobs/{id}/runs", get(runs))
        .route("/sync/runs/{id}/log", get(run_log))
        .route("/sync/test", post(test))
        .route("/sync/settings", get(settings).put(set_settings))
}

fn svc(ctx: &WebContext) -> ApiResult<&Arc<SyncService>> {
    ctx.sync.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "sync jobs are not running on this server",
        )
    })
}

fn actor(u: &User) -> Actor {
    Actor {
        address: u.info.address.clone(),
        account_id: u.info.id,
        admin: u.is_admin(),
    }
}

impl From<SyncError> for ApiError {
    fn from(e: SyncError) -> Self {
        match e {
            SyncError::NotFound(m) => {
                ApiError::new(StatusCode::NOT_FOUND, format!("{m} not found"))
            }
            SyncError::Invalid(m) | SyncError::Policy(m) => ApiError::bad_request(m),
            SyncError::Store(s) => s.into(),
            e @ (SyncError::Db(_) | SyncError::Vault(_)) => ApiError::internal(e),
            other => ApiError::bad_request(other.to_string()),
        }
    }
}

fn job_json(svc: &SyncService, j: &Job) -> Value {
    let mut v = serde_json::to_value(j).unwrap_or(Value::Null);
    if let Value::Object(o) = &mut v {
        o.insert("live".into(), json!(svc.live(j.id)));
        o.insert(
            "folder_totals".into(),
            json!(
                svc.db()
                    .folder_totals(j.id)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(r, l, n)| json!({ "remote": r, "local": l, "copied": n }))
                    .collect::<Vec<_>>()
            ),
        );
    }
    v
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    all: bool,
}

pub async fn list(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let all = q.all && user.is_admin();
    let jobs: Vec<Value> = svc
        .db()
        .list(if all { None } else { Some(user.info.id) })?
        .iter()
        .map(|j| job_json(svc, j))
        .collect();
    Ok(Json(json!({
        "jobs": jobs,
        "users_allowed": svc.users_allowed(),
        "can_manage": user.is_admin() || svc.users_allowed(),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobBody {
    /// Admins may make jobs for any account; others for their own.
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    name: String,
    host: String,
    port: u16,
    security: String,
    #[serde(default)]
    fingerprint: String,
    username: String,
    /// Required for new jobs; empty keeps the saved one.
    #[serde(default)]
    password: String,
    #[serde(default)]
    include: String,
    #[serde(default)]
    exclude: String,
    #[serde(default)]
    map: String,
    #[serde(default)]
    prefix: String,
    mode: String,
    interval_minutes: u32,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default = "yes")]
    sync_flags: bool,
    #[serde(default)]
    mirror_deletes: bool,
    #[serde(default)]
    max_age_days: u32,
    #[serde(default)]
    max_message_mb: u32,
    #[serde(default)]
    rate_messages: u32,
    #[serde(default)]
    rate_kbps: u32,
}

fn yes() -> bool {
    true
}

impl JobBody {
    fn settings(&self) -> ApiResult<JobSettings> {
        Ok(JobSettings {
            name: self.name.trim().to_owned(),
            host: self.host.trim().to_owned(),
            port: self.port,
            security: self.security.clone(),
            fingerprint: self.fingerprint.trim().to_owned(),
            username: self.username.trim().to_owned(),
            folders: FolderRules {
                include: FolderRules::parse_patterns(&self.include),
                exclude: FolderRules::parse_patterns(&self.exclude),
                map: FolderRules::parse_map(&self.map).map_err(ApiError::bad_request)?,
                prefix: self.prefix.trim().trim_matches('/').to_owned(),
            },
            mode: self.mode.clone(),
            interval_minutes: self.interval_minutes,
            enabled: self.enabled,
            sync_flags: self.sync_flags,
            mirror_deletes: self.mirror_deletes,
            max_age_days: self.max_age_days,
            max_message_mb: self.max_message_mb,
            rate_messages: self.rate_messages,
            rate_kbps: self.rate_kbps,
        })
    }
}

pub async fn create(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<JobBody>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let s = b.settings()?;
    let account = b
        .account
        .clone()
        .filter(|a| !a.trim().is_empty())
        .unwrap_or_else(|| user.info.address.clone());
    let pw = Secret::new(b.password);
    let j = svc.create_job(&actor(&user), &account, &s, &pw)?;
    user.audit(
        &ctx,
        "sync job added",
        &format!("{} <- {}@{}", j.account, j.username, j.host),
    );
    Ok(Json(job_json(svc, &j)))
}

pub async fn get_job(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let j = svc.job_for(&actor(&user), id)?;
    Ok(Json(job_json(svc, &j)))
}

pub async fn update(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(b): Json<JobBody>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let s = b.settings()?;
    let pw = (!b.password.is_empty()).then(|| Secret::new(b.password));
    let j = svc.update_job(&actor(&user), id, &s, pw.as_ref())?;
    user.audit(
        &ctx,
        "sync job changed",
        &format!(
            "{} <- {}@{}{}",
            j.account,
            j.username,
            j.host,
            if pw.is_some() { ", new password" } else { "" }
        ),
    );
    Ok(Json(job_json(svc, &j)))
}

pub async fn remove(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let j = svc.job_for(&actor(&user), id)?;
    svc.delete_job(&actor(&user), id)?;
    user.audit(
        &ctx,
        "sync job removed",
        &format!("{} <- {}@{}", j.account, j.username, j.host),
    );
    Ok(Json(json!({ "status": "ok" })))
}

pub async fn run(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    svc.request_run(&actor(&user), id)?;
    Ok(Json(json!({ "status": "queued" })))
}

pub async fn stop(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    svc.job_for(&actor(&user), id)?;
    Ok(Json(json!({ "stopping": svc.cancel(id) })))
}

/// A test answers 200 either way: whether the login worked is the answer.
fn test_answer(r: rexmail_sync::Result<rexmail_sync::TestReport>) -> ApiResult<Json<Value>> {
    match r {
        Ok(rep) => Ok(Json(
            json!({ "ok": true, "capabilities": rep.capabilities, "folders": rep.folders }),
        )),
        Err(SyncError::Tls {
            reason,
            fingerprint,
        }) => Ok(Json(json!({
            "ok": false,
            "error": format!("the server's certificate was not accepted: {reason}"),
            "fingerprint": fingerprint,
        }))),
        Err(e @ (SyncError::Db(_) | SyncError::Vault(_) | SyncError::Store(_))) => Err(e.into()),
        Err(e @ (SyncError::Invalid(_) | SyncError::Policy(_))) => Err(e.into()),
        Err(e) => Ok(Json(json!({ "ok": false, "error": e.to_string() }))),
    }
}

pub async fn test(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<JobBody>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let s = b.settings()?;
    let pw = Secret::new(b.password);
    if pw.is_empty() {
        return Err(ApiError::bad_request(
            "enter the password for the other server",
        ));
    }
    test_answer(svc.test(&actor(&user), &s, &pw).await)
}

pub async fn test_saved(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    test_answer(svc.test_saved(&actor(&user), id).await)
}

pub async fn runs(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    svc.job_for(&actor(&user), id)?;
    Ok(Json(json!({ "runs": svc.db().runs(id, 30)? })))
}

pub async fn run_log(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    let run = svc
        .db()
        .run(id)?
        .ok_or_else(|| ApiError::not_found("run"))?;
    // Only the job's owner (or an admin) may read its log.
    svc.job_for(&actor(&user), run.job_id)?;
    Ok(Json(json!({ "run": run, "lines": svc.db().run_log(id)? })))
}

pub async fn settings(State(ctx): State<Arc<WebContext>>, _admin: Admin) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    Ok(Json(
        json!({ "users_allowed": svc.users_allowed(), "concurrency": svc.concurrency() }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsBody {
    users_allowed: bool,
    concurrency: usize,
}

pub async fn set_settings(
    State(ctx): State<Arc<WebContext>>,
    Admin(admin): Admin,
    Json(b): Json<SettingsBody>,
) -> ApiResult<Json<Value>> {
    let svc = svc(&ctx)?;
    svc.set_settings(b.users_allowed, b.concurrency)?;
    admin.audit(
        &ctx,
        "sync settings changed",
        &format!(
            "people {} make jobs, {} at a time",
            if b.users_allowed { "may" } else { "may not" },
            b.concurrency
        ),
    );
    Ok(Json(
        json!({ "users_allowed": b.users_allowed, "concurrency": b.concurrency }),
    ))
}

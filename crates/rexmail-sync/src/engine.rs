//! One run of a sync job: log in elsewhere, walk the folders, copy what is
//! new, follow flag changes and (when asked) deletions.
//!
//! Progress is written after every message, so a run that stops for any
//! reason (a crash, a lost connection, the person pressing Stop) picks up
//! right where it was. Copies are also recognized by content: a message
//! that is already in the local folder is never added twice, even when the
//! other server renumbers its folder.

use crate::{
    client::{Client, Endpoint, Fetched, Security, Trust, tls::parse_fingerprint},
    db::{Counts, FolderState, Job, JobDb, Seen, password_purpose},
    error::{Result, SyncError},
    folders,
    ratelimit::Limits,
};
use rexmail_store::Store;
use rexmail_vault::{Secret, Vault};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// Largest message copied when the job sets no limit.
pub const DEFAULT_MAX_MESSAGE: u64 = 100 * 1024 * 1024;
/// Messages fetched in one command, at most.
const BATCH_MESSAGES: usize = 25;
/// Bytes fetched in one command, about.
const BATCH_BYTES: u64 = 16 * 1024 * 1024;
/// How long a job is held by one runner before others may take it over;
/// renewed while it runs.
pub const LEASE_SECONDS: i64 = 300;

/// What a running job is doing, for the panel.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Live {
    pub run_id: i64,
    pub started_at: i64,
    pub folder: String,
    pub folder_done: u64,
    pub folder_todo: u64,
    pub counts: Counts,
}

/// Live progress of every running job, by job id.
pub type Progress = Arc<Mutex<HashMap<i64, Live>>>;

/// What a run needs.
pub struct RunCtx<'a> {
    pub store: &'a Store,
    pub db: &'a JobDb,
    pub vault: &'a Vault,
    pub progress: &'a Progress,
    pub cancel: &'a AtomicBool,
    pub run: i64,
    pub owner: &'a str,
    pub timeout: Duration,
}

impl RunCtx<'_> {
    fn log(&self, level: &str, msg: &str) {
        if let Err(e) = self.db.log(self.run, level, msg) {
            tracing::warn!("sync: cannot write the run log: {e}");
        }
    }

    fn live(&self, job: i64, f: impl FnOnce(&mut Live)) {
        let mut p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        f(p.entry(job).or_default());
    }

    fn check_cancel(&self) -> Result<()> {
        if self.cancel.load(Ordering::Relaxed) {
            Err(SyncError::Cancelled)
        } else {
            Ok(())
        }
    }
}

/// How a run ended.
#[derive(Debug)]
pub struct Outcome {
    pub counts: Counts,
    /// Every folder went through without an error.
    pub complete: bool,
    pub error: Option<SyncError>,
}

/// The flags a copied message keeps: system flags and keywords, without
/// `\Recent` (meaningless here) and `\Deleted` (such mail isn't copied).
pub fn keep_flags(flags: &[String]) -> Vec<String> {
    let mut v: Vec<String> = flags
        .iter()
        .filter(|f| {
            let l = f.to_ascii_lowercase();
            match l.as_str() {
                "\\seen" | "\\answered" | "\\flagged" | "\\draft" => true,
                _ => {
                    !l.starts_with('\\')
                        && !f.is_empty()
                        && f.len() <= 64
                        && f.chars()
                            .all(|c| c.is_ascii_graphic() && !"(){%*\"\\]".contains(c))
                }
            }
        })
        .take(50)
        .cloned()
        .collect();
    v.sort();
    v.dedup();
    v
}

fn flag_key(flags: &[String]) -> String {
    keep_flags(flags).join(" ")
}

/// The endpoint a job connects to.
pub fn endpoint(job: &Job, timeout: Duration) -> Result<Endpoint> {
    let security = Security::parse(&job.security)
        .ok_or_else(|| SyncError::Invalid(format!("security {:?}", job.security)))?;
    let trust =
        if job.fingerprint.trim().is_empty() {
            Trust::WebPki
        } else {
            Trust::Pinned(parse_fingerprint(&job.fingerprint).ok_or_else(|| {
                SyncError::Invalid("the certificate fingerprint is not valid".into())
            })?)
        };
    Ok(Endpoint {
        host: job.host.clone(),
        port: job.port,
        security,
        trust,
        allow_private: job.allow_private,
        timeout,
        max_message: max_message(job),
    })
}

fn max_message(job: &Job) -> u64 {
    if job.max_message_mb > 0 {
        job.max_message_mb as u64 * 1024 * 1024
    } else {
        DEFAULT_MAX_MESSAGE
    }
}

/// Opens a job's password.
pub fn password(vault: &Vault, job: &Job) -> Result<Secret> {
    Ok(vault.open_secret(&password_purpose(job.id), &job.password_sealed)?)
}

/// Runs a job once. Never panics on bad input from the other server.
pub async fn run(ctx: &RunCtx<'_>, job: &Job) -> Outcome {
    let mut counts = Counts::default();
    let res = run_inner(ctx, job, &mut counts).await;
    match res {
        Ok(complete) => Outcome {
            counts,
            complete,
            error: None,
        },
        Err(e) => Outcome {
            counts,
            complete: false,
            error: Some(e),
        },
    }
}

async fn run_inner(ctx: &RunCtx<'_>, job: &Job, counts: &mut Counts) -> Result<bool> {
    let store = ctx.store;
    // The account may have been deleted, or its id given to another one.
    let info = store
        .account_info(job.account_id)?
        .filter(|a| a.address == job.account)
        .ok_or_else(|| {
            SyncError::NotFound(format!("the account {} no longer exists", job.account))
        })?;
    let ep = endpoint(job, ctx.timeout)?;
    let password = password(ctx.vault, job)?;
    ctx.log(
        "info",
        &format!(
            "connecting to {}:{} ({}) as {}",
            job.host,
            job.port,
            ep.security.as_str(),
            job.username
        ),
    );
    let mut client = Client::connect(&ep, &job.username, &password).await?;
    drop(password);
    ctx.log("info", "logged in");
    let remote = client.list().await?;
    let plan = folders::plan(&remote, &job.folders);
    let todo: Vec<_> = plan.iter().filter(|p| p.local.is_some()).collect();
    counts.folders_total = todo.len() as u64;
    ctx.log(
        "info",
        &format!(
            "{} folders on the server, {} to copy",
            remote.len(),
            todo.len()
        ),
    );
    for p in plan.iter().filter(|p| p.local.is_none()) {
        ctx.log("info", &format!("skipping {}: {}", p.remote, p.note));
    }

    let mut limits = Limits::new(job.rate_messages, job.rate_kbps);
    let mut quota = Quota {
        limit: info.quota_bytes,
        used: info.used_bytes,
    };
    let mut complete = true;
    for p in todo {
        ctx.check_cancel()?;
        let local = p.local.clone().unwrap_or_default();
        ctx.live(job.id, |l| {
            l.folder = p.remote.clone();
            l.folder_done = 0;
            l.folder_todo = 0;
        });
        match copy_folder(
            ctx,
            job,
            &mut client,
            &p.remote,
            &p.raw,
            &local,
            &mut limits,
            &mut quota,
            counts,
        )
        .await
        {
            Ok(()) => {}
            // Problems with one folder don't stop the others.
            Err(SyncError::Refused(m)) | Err(SyncError::Invalid(m)) => {
                complete = false;
                ctx.log("warn", &format!("{}: {m}", p.remote));
            }
            Err(SyncError::Store(rexmail_store::StoreError::Invalid(m))) => {
                complete = false;
                ctx.log("warn", &format!("{} → {local}: {m}", p.remote));
            }
            Err(e) => {
                let _ = ctx.db.update_run(ctx.run, counts);
                return Err(e);
            }
        }
        counts.folders += 1;
        let _ = ctx.db.update_run(ctx.run, counts);
        ctx.live(job.id, |l| l.counts = counts.clone());
    }
    client.logout().await;
    ctx.log(
        "info",
        &format!(
            "done: {} copied, {} already here, {} skipped, {} failed, {} flag changes, {} deleted",
            counts.copied,
            counts.duplicates,
            counts.skipped,
            counts.failed,
            counts.flags_updated,
            counts.deleted
        ),
    );
    Ok(complete)
}

struct Quota {
    /// 0 means none.
    limit: u64,
    used: u64,
}

impl Quota {
    fn take(&mut self, size: u64) -> Result<()> {
        if self.limit > 0 && self.used + size > self.limit {
            return Err(SyncError::Quota);
        }
        self.used += size;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn copy_folder(
    ctx: &RunCtx<'_>,
    job: &Job,
    client: &mut Client,
    remote: &str,
    raw: &[u8],
    local: &str,
    limits: &mut Limits,
    quota: &mut Quota,
    counts: &mut Counts,
) -> Result<()> {
    let store = ctx.store;
    let db = ctx.db;
    let account_id = job.account_id;
    let mailbox = {
        let local = local.to_owned();
        store
            .run(move |s| -> rexmail_store::Result<_> {
                match s.mailbox(account_id, &local)? {
                    Some(m) => Ok(m),
                    None => match s.create_mailbox(account_id, &local) {
                        Err(rexmail_store::StoreError::Exists(_)) => s
                            .mailbox(account_id, &local)?
                            .ok_or_else(|| rexmail_store::StoreError::NotFound(local.clone())),
                        other => other,
                    },
                }
            })
            .await?
    };
    let ex = client.examine(raw).await?;
    let mut state = match db.folder_state(job.id, remote)? {
        Some(s) if s.uid_validity == ex.uid_validity => s,
        Some(_) => {
            ctx.log(
                "warn",
                &format!("{remote} was renumbered by the server; checking it again from the start (nothing is copied twice)"),
            );
            db.reset_folder(job.id, remote)?;
            FolderState {
                uid_validity: ex.uid_validity,
                last_uid: 0,
                local: local.to_owned(),
            }
        }
        None => FolderState {
            uid_validity: ex.uid_validity,
            last_uid: 0,
            local: local.to_owned(),
        },
    };
    state.local = local.to_owned();
    let follow = job.sync_flags || job.mirror_deletes;
    let meta: Vec<Fetched> = if ex.exists == 0 {
        Vec::new()
    } else if follow {
        client.fetch_meta(1).await?
    } else {
        client.fetch_meta(state.last_uid + 1).await?
    };
    let seen = db.seen(job.id, remote)?;
    let seen_uids: HashSet<u32> = seen.iter().map(|s| s.uid).collect();

    // What the local folder already holds, by content.
    let mbox_id = mailbox.id;
    let mut local_blobs: HashMap<String, u32> = store
        .run(move |s| s.messages(mbox_id))
        .await?
        .into_iter()
        .map(|m| (m.blob, m.uid))
        .collect();

    let max = max_message(job);
    let oldest =
        (job.max_age_days > 0).then(|| rexmail_store::now() - job.max_age_days as i64 * 86_400);
    let mut wanted: Vec<&Fetched> = Vec::new();
    for m in meta
        .iter()
        .filter(|m| m.uid > state.last_uid && !seen_uids.contains(&m.uid))
    {
        let flags = m.flags.clone().unwrap_or_default();
        let reason = if flags.iter().any(|f| f.eq_ignore_ascii_case("\\Deleted")) {
            Some("marked as deleted".to_owned())
        } else if oldest.is_some_and(|o| m.internal_date.is_some_and(|d| d < o)) {
            Some(String::new())
        } else if m.size.unwrap_or(0) > max {
            Some(format!(
                "{} MB is over the {} MB limit",
                m.size.unwrap_or(0) / (1024 * 1024),
                max / (1024 * 1024)
            ))
        } else {
            None
        };
        match reason {
            Some(r) => {
                counts.skipped += 1;
                if !r.is_empty() {
                    ctx.log("info", &format!("{remote}: skipped UID {}: {r}", m.uid));
                }
            }
            None => wanted.push(m),
        }
    }
    // Skipped messages at the front need not be looked at again.
    let first_wanted = wanted.first().map(|m| m.uid).unwrap_or(u32::MAX);
    let skipped_upto = meta
        .iter()
        .filter(|m| m.uid > state.last_uid && m.uid < first_wanted)
        .map(|m| m.uid)
        .max();
    if let Some(u) = skipped_upto {
        state.last_uid = u;
        db.record_copied(job.id, remote, &state, None)?;
    }
    let todo = wanted.len() as u64;
    if todo > 0 {
        ctx.log("info", &format!("{remote} → {local}: {todo} new messages"));
    }
    ctx.live(job.id, |l| l.folder_todo = todo);

    let mut done = 0u64;
    let mut last_lease = std::time::Instant::now();
    // With a rate limit, fetch one message at a time, so the other server
    // sees the pace asked for and not bursts.
    let batch_max = if job.rate_messages > 0 || job.rate_kbps > 0 {
        1
    } else {
        BATCH_MESSAGES
    };
    let mut i = 0;
    while i < wanted.len() {
        ctx.check_cancel()?;
        // A batch of a few messages or a few megabytes.
        let mut batch = Vec::new();
        let mut bytes = 0u64;
        while i < wanted.len()
            && batch.len() < batch_max
            && (batch.is_empty() || bytes < BATCH_BYTES)
        {
            bytes += wanted[i].size.unwrap_or(0);
            batch.push(wanted[i]);
            i += 1;
        }
        for m in &batch {
            limits.before(m.size.unwrap_or(0)).await;
        }
        let uids: Vec<u32> = batch.iter().map(|m| m.uid).collect();
        let fetched = client.fetch_bodies(&uids).await?;
        let mut by_uid: HashMap<u32, Fetched> = fetched.into_iter().map(|f| (f.uid, f)).collect();
        for m in &batch {
            ctx.check_cancel()?;
            let Some(f) = by_uid.remove(&m.uid) else {
                counts.failed += 1;
                ctx.log(
                    "warn",
                    &format!(
                        "{remote}: UID {} was not returned by the server (deleted meanwhile?)",
                        m.uid
                    ),
                );
                state.last_uid = state.last_uid.max(m.uid);
                db.record_copied(job.id, remote, &state, None)?;
                continue;
            };
            let body = f.body.unwrap_or_default();
            if body.len() as u64 > max {
                counts.skipped += 1;
                state.last_uid = state.last_uid.max(m.uid);
                db.record_copied(job.id, remote, &state, None)?;
                continue;
            }
            let flags = keep_flags(&f.flags.or_else(|| m.flags.clone()).unwrap_or_default());
            let date = f
                .internal_date
                .or(m.internal_date)
                .unwrap_or_else(rexmail_store::now);
            let size = body.len() as u64;
            let blob = store.run(move |s| s.put_blob(&body)).await?;
            let local_uid = if let Some(&uid) = local_blobs.get(&blob) {
                counts.duplicates += 1;
                uid
            } else {
                quota.take(size)?;
                let (b, fl) = (blob.clone(), flags.clone());
                let uid = store
                    .run(move |s| s.append(mbox_id, &b, size as u32, date, &fl))
                    .await?;
                local_blobs.insert(blob.clone(), uid);
                counts.copied += 1;
                counts.bytes += size;
                uid
            };
            state.last_uid = state.last_uid.max(m.uid);
            db.record_copied(
                job.id,
                remote,
                &state,
                Some(&Seen {
                    uid: m.uid,
                    blob,
                    mailbox_id: mbox_id,
                    local_uid,
                    flags: flags.join(" "),
                }),
            )?;
            done += 1;
            ctx.live(job.id, |l| {
                l.folder_done = done;
                l.counts = counts.clone();
            });
        }
        if last_lease.elapsed() > Duration::from_secs(60) {
            db.extend(job.id, ctx.owner, rexmail_store::now() + LEASE_SECONDS)?;
            let _ = db.update_run(ctx.run, counts);
            last_lease = std::time::Instant::now();
        }
    }
    // Remember the folder even when nothing was new.
    db.record_copied(job.id, remote, &state, None)?;

    if !follow {
        return Ok(());
    }
    let remote_flags: HashMap<u32, String> = meta
        .iter()
        .map(|m| (m.uid, flag_key(m.flags.as_deref().unwrap_or(&[]))))
        .collect();
    let seen = db.seen(job.id, remote)?;
    if job.sync_flags {
        for s in seen.iter() {
            let Some(now_flags) = remote_flags.get(&s.uid) else {
                continue;
            };
            if *now_flags == s.flags {
                continue;
            }
            let (mb, uid) = (s.mailbox_id, s.local_uid);
            let flags: Vec<String> = now_flags.split_whitespace().map(str::to_owned).collect();
            let changed = store
                .run(move |st| -> rexmail_store::Result<bool> {
                    match st.message_by_uid(mb, uid)? {
                        Some(_) => {
                            st.set_flags(mb, uid, &flags)?;
                            Ok(true)
                        }
                        None => Ok(false),
                    }
                })
                .await?;
            if changed {
                counts.flags_updated += 1;
            }
            db.set_seen_flags(job.id, remote, s.uid, now_flags)?;
        }
    }
    if job.mirror_deletes {
        let gone: Vec<&Seen> = seen
            .iter()
            .filter(|s| !remote_flags.contains_key(&s.uid))
            .collect();
        if meta.is_empty() && gone.len() > 10 {
            ctx.log(
                "warn",
                &format!(
                    "{remote} looks empty on the server; not deleting {} local copies in case that is a server problem",
                    gone.len()
                ),
            );
            return Ok(());
        }
        for s in gone {
            let (mb, uid) = (s.mailbox_id, s.local_uid);
            let deleted = store
                .run(move |st| -> rexmail_store::Result<bool> {
                    let Some(m) = st.message_by_uid(mb, uid)? else {
                        return Ok(false);
                    };
                    let mut flags = m.flags.clone();
                    flags.push("\\Deleted".into());
                    st.set_flags(mb, uid, &flags)?;
                    Ok(!st.expunge(mb, Some(&[uid]))?.is_empty())
                })
                .await?;
            if deleted {
                counts.deleted += 1;
            }
            db.forget_seen(job.id, remote, s.uid)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_kept() {
        let v: Vec<String> = [
            "\\Seen",
            "\\Recent",
            "\\Deleted",
            "$Forwarded",
            "\\Flagged",
            "bad(flag",
            "\\Seen",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(keep_flags(&v), vec!["$Forwarded", "\\Flagged", "\\Seen"]);
    }
}

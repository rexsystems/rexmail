//! `rexmail backup ...`
//!
//! Secrets (the passphrase, S3 secret keys) come from standard input or
//! environment variables, never from arguments, which other users of the
//! machine can see in the process list.

use crate::{
    BackupError, BackupScope, BackupService, Result, TargetInput,
    catalog::ScheduleSettings,
    export::{ImportReport, Mode, Scope},
    format::{Header, KdfParams},
    restore::{self, ServerOptions},
    s3::S3Config,
    service::PASSPHRASE_ENV,
    target::Target,
};
use clap::{Args, Subcommand};
use rexmail_vault::Secret;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

/// Environment variable for an S3 secret key on the command line.
pub const S3_SECRET_ENV: &str = "REXMAIL_S3_SECRET_KEY";

#[derive(Subcommand, Debug)]
pub enum BackupCmd {
    /// Set the passphrase backups are encrypted with. Without --stdin a
    /// strong one is made and printed once: keep it somewhere safe, away
    /// from this server. Without it, backups can't be restored.
    Passphrase {
        /// Read your own passphrase from standard input.
        #[arg(long)]
        stdin: bool,
        /// Replace the current passphrase. Older archives still need the
        /// old one.
        #[arg(long)]
        replace: bool,
    },
    /// Manage where backups are stored.
    #[command(subcommand)]
    Target(TargetCmd),
    /// Manage backup schedules.
    #[command(subcommand)]
    Schedule(ScheduleCmd),
    /// Make a backup now.
    Now {
        /// Storage id (see `backup target list`).
        #[arg(long)]
        target: i64,
        /// server, domain:<name> or account:<address>.
        #[arg(long, default_value = "server")]
        scope: String,
    },
    /// List archives.
    List {
        /// Also those deleted.
        #[arg(long)]
        all: bool,
    },
    /// Read an archive (an id from `backup list`, or a file) and check
    /// everything in it.
    Verify {
        archive: String,
        /// Read the passphrase from standard input instead of using the
        /// stored one (for archives made with another passphrase).
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Restore mailboxes or a domain into this server, which may be
    /// running. From a whole-server backup, choose with --account or
    /// --domain.
    Restore {
        /// An id from `backup list`, or an archive file.
        archive: String,
        /// Restore this mailbox; may repeat.
        #[arg(long)]
        account: Vec<String>,
        /// Restore this domain.
        #[arg(long)]
        domain: Option<String>,
        /// new: refuse existing mailboxes. replace: put them back as they
        /// were. merge: add the mail they're missing.
        #[arg(long, default_value = "new")]
        mode: String,
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Restore a whole server into an empty data directory, for a new
    /// machine or after a disaster. The server must not be running.
    /// Parents of an incremental archive are looked up next to it.
    RestoreServer(RestoreServerArgs),
    /// Delete an archive from its storage.
    Delete { archive: String },
    /// Show recent backup, check and restore runs.
    Runs,
}

#[derive(Args, Debug)]
pub struct RestoreServerArgs {
    /// The newest archive to restore: a file, or a name in the bucket
    /// given with --s3-*.
    pub archive: String,
    /// Where the server keeps its data.
    #[arg(long)]
    pub data_dir: PathBuf,
    /// Write the backed-up config file here (if it doesn't exist yet).
    #[arg(long)]
    pub config_out: Option<PathBuf>,
    /// Move what is in the data directory aside instead of refusing.
    #[arg(long)]
    pub force: bool,
    #[arg(long)]
    pub passphrase_stdin: bool,
    #[command(flatten)]
    pub s3: S3Args,
}

#[derive(Args, Debug, Clone, Default)]
pub struct S3Args {
    /// S3 endpoint, like https://s3.eu-central-1.amazonaws.com. The secret
    /// key comes from REXMAIL_S3_SECRET_KEY or standard input.
    #[arg(long)]
    pub s3_endpoint: Option<String>,
    #[arg(long, default_value = "us-east-1")]
    pub s3_region: String,
    #[arg(long)]
    pub s3_bucket: Option<String>,
    #[arg(long, default_value = "")]
    pub s3_prefix: String,
    #[arg(long)]
    pub s3_access_key: Option<String>,
    /// Use bucket.host URLs instead of host/bucket.
    #[arg(long)]
    pub s3_virtual_host: bool,
}

#[derive(Subcommand, Debug)]
pub enum TargetCmd {
    /// Add a folder on this machine, or an S3 bucket (with --s3-*).
    Add {
        #[arg(long)]
        name: String,
        /// A folder, like /var/backups/rexmail.
        #[arg(long)]
        local: Option<PathBuf>,
        #[command(flatten)]
        s3: S3Args,
        /// Read the S3 secret key from standard input.
        #[arg(long)]
        secret_stdin: bool,
    },
    List,
    /// Check that the storage can be written to.
    Test {
        id: i64,
    },
    /// Find archives in the storage that aren't listed yet (made by
    /// another server, say) and note the ones that are gone.
    Scan {
        id: i64,
    },
    /// Forget a storage place; its archives stay where they are.
    Remove {
        id: i64,
    },
}

#[derive(Subcommand, Debug)]
pub enum ScheduleCmd {
    Add {
        #[arg(long)]
        target: i64,
        /// server, domain:<name> or account:<address>.
        #[arg(long, default_value = "server")]
        scope: String,
        /// hourly, daily or weekly.
        #[arg(long, default_value = "daily")]
        every: String,
        /// Time of day in UTC (daily, weekly), or minute of the hour
        /// (hourly), like 02:30 or 15.
        #[arg(long, default_value = "02:00")]
        at: String,
        /// Day for weekly backups: mon, tue, ...
        #[arg(long, default_value = "sun")]
        weekday: String,
        /// Full backups (with their incrementals) or archives to keep.
        #[arg(long, default_value_t = 7)]
        keep: u32,
        /// Incremental backups between full ones (whole server; 0: always
        /// full).
        #[arg(long, default_value_t = 6)]
        full_every: u32,
        #[arg(long, default_value = "")]
        name: String,
    },
    List,
    /// Run a schedule now (the server must be running).
    Run {
        id: i64,
    },
    Remove {
        id: i64,
    },
}

fn read_line_secret(what: &str) -> Result<Secret> {
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| BackupError::Invalid(format!("reading the {what}: {e}")))?;
    let s = Secret::new(line.trim_end_matches(['\r', '\n']));
    line.clear();
    if s.is_empty() {
        return Err(BackupError::Invalid(format!(
            "empty {what} on standard input"
        )));
    }
    Ok(s)
}

/// The passphrase to read archives with: standard input, the environment,
/// or the stored one.
fn passphrase(svc: Option<&BackupService>, from_stdin: bool) -> Result<Secret> {
    if from_stdin {
        return read_line_secret("passphrase");
    }
    if let Ok(p) = std::env::var(PASSPHRASE_ENV)
        && !p.is_empty()
    {
        return Ok(Secret::new(p));
    }
    match svc {
        Some(s) => s.passphrase(),
        None => Err(BackupError::Invalid(format!(
            "give the passphrase with --passphrase-stdin or {PASSPHRASE_ENV}"
        ))),
    }
}

fn s3_secret(secret_stdin: bool) -> Result<Secret> {
    match std::env::var(S3_SECRET_ENV) {
        Ok(s) if !s.is_empty() => Ok(Secret::new(s)),
        _ if secret_stdin => read_line_secret("secret key"),
        _ => Err(BackupError::Invalid(format!(
            "give the S3 secret key in {S3_SECRET_ENV} or with --secret-stdin"
        ))),
    }
}

fn s3_config(a: &S3Args, secret_stdin: bool) -> Result<Option<S3Config>> {
    if a.s3_endpoint.is_none() {
        return Ok(None);
    }
    s3_config_with(a, s3_secret(secret_stdin)?)
}

fn s3_config_with(a: &S3Args, secret: Secret) -> Result<Option<S3Config>> {
    let Some(endpoint) = &a.s3_endpoint else {
        return Ok(None);
    };
    Ok(Some(S3Config {
        endpoint: endpoint.clone(),
        region: a.s3_region.clone(),
        bucket: a
            .s3_bucket
            .clone()
            .ok_or_else(|| BackupError::Invalid("give --s3-bucket".into()))?,
        prefix: a.s3_prefix.clone(),
        access_key: a
            .s3_access_key
            .clone()
            .ok_or_else(|| BackupError::Invalid("give --s3-access-key".into()))?,
        secret_key: secret,
        path_style: !a.s3_virtual_host,
    }))
}

fn when(ts: i64) -> String {
    if ts <= 0 {
        "-".into()
    } else {
        rexmail_store::time::rfc5322(ts)
    }
}

fn size(n: u64) -> String {
    let mut v = n as f64;
    for u in ["B", "KB", "MB", "GB", "TB"] {
        if v < 1024.0 {
            return format!("{v:.1} {u}");
        }
        v /= 1024.0;
    }
    format!("{v:.1} PB")
}

/// Parses `02:30` (minute of the day) or `15` (minute of the hour).
pub fn parse_at(at: &str, hourly: bool) -> Result<u32> {
    let bad = || BackupError::Invalid(format!("{at:?} is not a time like 02:30"));
    if hourly {
        let m: u32 = at.trim_start_matches(':').parse().map_err(|_| bad())?;
        return if m < 60 { Ok(m) } else { Err(bad()) };
    }
    let (h, m) = at.split_once(':').ok_or_else(bad)?;
    let (h, m): (u32, u32) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if h > 23 || m > 59 {
        return Err(bad());
    }
    Ok(h * 60 + m)
}

pub fn parse_weekday(d: &str) -> Result<u32> {
    let days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
    let d = d.to_lowercase();
    days.iter()
        .position(|x| d.starts_with(x))
        .map(|i| i as u32)
        .ok_or_else(|| BackupError::Invalid(format!("{d:?} is not a weekday")))
}

fn print_import(r: &ImportReport) {
    for a in &r.accounts_restored {
        println!("restored {a}");
    }
    for a in &r.accounts_merged {
        println!("merged into {a}");
    }
    for d in &r.domains_added {
        println!("added the domain {d}");
    }
    println!(
        "{} messages restored, {} merged",
        r.messages, r.messages_merged
    );
    for w in &r.warnings {
        println!("note: {w}");
    }
}

fn selection(account: Vec<String>, domain: Option<String>) -> Result<Option<Scope>> {
    match (account.is_empty(), domain) {
        (true, None) => Ok(None),
        (false, None) => Ok(Some(Scope::Accounts(account))),
        (true, Some(d)) => Ok(Some(Scope::Domain(d))),
        (false, Some(_)) => Err(BackupError::Invalid(
            "choose accounts or a domain, not both".into(),
        )),
    }
}

/// A chain from an archive file, its parents looked up next to it.
fn file_chain(path: &Path) -> Result<Vec<(PathBuf, Header)>> {
    let dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let find = restore::find_in_dir(&dir);
    restore::chain(path, &find)
}

/// Runs `rexmail backup restore-server`; needs no config or store.
pub async fn restore_server(args: RestoreServerArgs) -> Result<()> {
    let pass = passphrase(None, args.passphrase_stdin)?;
    let s3_secret = match args.s3.s3_endpoint {
        Some(_) => Some(s3_secret(false)?),
        None => None,
    };
    restore_server_with(args, pass, s3_secret).await
}

/// [`restore_server`] with the secrets already read.
pub async fn restore_server_with(
    args: RestoreServerArgs,
    pass: Secret,
    s3_secret: Option<Secret>,
) -> Result<()> {
    let work = tempdir_for(&args.data_dir)?;
    let res = async {
        let cfg = match s3_secret {
            Some(sec) => s3_config_with(&args.s3, sec)?,
            None => None,
        };
        let chain = match cfg {
            None => file_chain(Path::new(&args.archive))?,
            Some(cfg) => {
                // Fetch the archive and its parents from the bucket.
                let t = Target::s3(cfg)?;
                let mut files = std::collections::HashMap::new();
                let mut name = args.archive.clone();
                let mut first = None;
                loop {
                    let p = t.fetch(&name, &work.join(&name)).await?;
                    let h = restore::header_of(&p)?;
                    files.insert(h.id.clone(), p.clone());
                    first.get_or_insert(p);
                    let Some(parent) = h.parent else { break };
                    let stored = t.list().await?;
                    name = stored
                        .into_iter()
                        .find(|s| crate::archive::id_of_name(&s.name) == Some(parent.as_str()))
                        .map(|s| s.name)
                        .ok_or_else(|| {
                            BackupError::NotFound(format!("the archive {parent} in the bucket"))
                        })?;
                }
                let newest = first.ok_or_else(|| BackupError::NotFound(args.archive.clone()))?;
                restore::chain(&newest, &|id| Ok(files.get(id).cloned()))?
            }
        };
        println!(
            "restoring {} archives into {}",
            chain.len(),
            args.data_dir.display()
        );
        let opts = ServerOptions {
            force: args.force,
            config_out: args.config_out.clone(),
        };
        let data = args.data_dir.clone();
        let rep = tokio::task::spawn_blocking(move || {
            restore::restore_server(&chain, pass.expose().as_bytes(), &data, &opts)
        })
        .await
        .map_err(|e| BackupError::Io(std::io::Error::other(e.to_string())))??;
        println!(
            "restored the server {} as of {} ({} databases, {} files, {} messages)",
            rep.manifest.hostname,
            when(rep.manifest.created_at),
            rep.databases.len(),
            rep.files,
            rep.blobs
        );
        if let Some(a) = &rep.moved_aside {
            println!("what was there before is in {}", a.display());
        }
        if let Some(c) = &rep.config_written {
            println!("wrote the config file {}", c.display());
        }
        for w in &rep.warnings {
            println!("note: {w}");
        }
        println!("check the config (hostname, data_dir), then start the server");
        Ok(())
    }
    .await;
    let _ = std::fs::remove_dir_all(&work);
    res
}

fn tempdir_for(data_dir: &Path) -> Result<PathBuf> {
    // Next to the data directory, not in it: it must stay empty.
    let base = data_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!(".rexmail-restore-{}", crate::format::new_id()?));
    std::fs::create_dir_all(&base)?;
    crate::archive::private_dir(&base)?;
    Ok(base)
}

/// The catalog id of an archive given by id or name.
fn archive_id(svc: &BackupService, a: &str) -> Result<String> {
    if let Some(r) = svc.catalog().archive(a)? {
        return Ok(r.id);
    }
    svc.catalog()
        .archives(false)?
        .into_iter()
        .find(|r| r.name == a)
        .map(|r| r.id)
        .ok_or_else(|| BackupError::NotFound(format!("archive {a}")))
}

/// Runs one `rexmail backup` command.
pub async fn run(svc: Arc<BackupService>, cmd: BackupCmd) -> Result<()> {
    match cmd {
        BackupCmd::Passphrase { stdin, replace } => {
            if stdin {
                let p = read_line_secret("passphrase")?;
                svc.set_passphrase(&p, replace)?;
                println!("passphrase set");
            } else {
                let p = svc.new_passphrase(replace)?;
                println!("backup passphrase: {}", p.expose());
                println!("(shown only once; keep it away from this server: restores need it)");
            }
        }
        BackupCmd::Target(t) => target_cmd(&svc, t).await?,
        BackupCmd::Schedule(s) => schedule_cmd(&svc, s)?,
        BackupCmd::Now { target, scope } => {
            let scope = BackupScope::parse(&scope)?;
            let a = svc.backup(target, &scope, None, "cli").await?;
            let _ = svc.store().audit("cli", "backup.created", &a.name, "");
            println!(
                "made {} ({}, {} messages)",
                a.name,
                size(a.size),
                a.messages
            );
        }
        BackupCmd::List { all } => {
            let rows = svc.catalog().archives(all)?;
            if rows.is_empty() {
                println!("no archives");
            }
            for a in rows {
                println!(
                    "{}  {}  {:<11} {:<28} {:>10}  {}{}",
                    a.id,
                    when(a.created_at),
                    a.kind,
                    a.scope,
                    size(a.size),
                    a.status,
                    if a.verified_at > 0 { ", checked" } else { "" }
                );
            }
        }
        BackupCmd::Verify {
            archive,
            passphrase_stdin,
        } => {
            let p = Path::new(&archive);
            let rep = if p.is_file() {
                let pass = passphrase(Some(&svc), passphrase_stdin)?;
                let work = crate::archive::work_dir(svc.data_dir(), "verify-cli")?;
                let r = restore::verify(p, pass.expose().as_bytes(), &work);
                let _ = std::fs::remove_dir_all(&work);
                r?
            } else {
                let pass = if passphrase_stdin {
                    Some(read_line_secret("passphrase")?)
                } else {
                    None
                };
                svc.verify(&archive_id(&svc, &archive)?, pass.as_ref(), "cli")
                    .await?
            };
            println!(
                "ok: {} archive from {}, {} entries, {} messages files checked",
                rep.header.kind.as_str(),
                when(rep.header.created_at),
                rep.entries,
                rep.blobs
            );
            for w in &rep.report.warnings {
                println!("note: {w}");
            }
        }
        BackupCmd::Restore {
            archive,
            account,
            domain,
            mode,
            passphrase_stdin,
        } => {
            let mode = Mode::parse(&mode)
                .ok_or_else(|| BackupError::Invalid("mode is new, replace or merge".into()))?;
            let select = selection(account, domain)?;
            let p = Path::new(&archive);
            let rep = if p.is_file() {
                let pass = passphrase(Some(&svc), passphrase_stdin)?;
                let chain = file_chain(p)?;
                let s2 = svc.clone();
                tokio::task::spawn_blocking(move || {
                    restore::restore_items(
                        &chain,
                        pass.expose().as_bytes(),
                        s2.store(),
                        s2.data_dir(),
                        select.as_ref(),
                        mode,
                    )
                })
                .await
                .map_err(|e| BackupError::Io(std::io::Error::other(e.to_string())))??
            } else {
                let pass = if passphrase_stdin {
                    Some(read_line_secret("passphrase")?)
                } else {
                    None
                };
                svc.restore(
                    &archive_id(&svc, &archive)?,
                    select,
                    mode,
                    pass.as_ref(),
                    "cli",
                )
                .await?
            };
            let _ = svc.store().audit("cli", "backup.restored", &archive, "");
            print_import(&rep);
        }
        BackupCmd::RestoreServer(_) => {
            return Err(BackupError::Invalid(
                "restore-server runs without a server; see --help".into(),
            ));
        }
        BackupCmd::Delete { archive } => {
            svc.delete_archive(&archive_id(&svc, &archive)?).await?;
            println!("deleted");
        }
        BackupCmd::Runs => {
            for r in svc.runs(50)? {
                println!(
                    "{:>5}  {}  {:<8} {:<9} {} {}",
                    r.id,
                    when(r.started_at),
                    r.action,
                    r.status,
                    r.archive_id.unwrap_or_default(),
                    r.error
                );
            }
        }
    }
    Ok(())
}

async fn target_cmd(svc: &BackupService, cmd: TargetCmd) -> Result<()> {
    match cmd {
        TargetCmd::Add {
            name,
            local,
            s3,
            secret_stdin,
        } => {
            let input = match (local, s3_config(&s3, secret_stdin)?) {
                (Some(p), None) => TargetInput {
                    name,
                    kind: "local".into(),
                    path: p.to_string_lossy().into_owned(),
                    endpoint: String::new(),
                    region: String::new(),
                    bucket: String::new(),
                    prefix: String::new(),
                    access_key: String::new(),
                    secret_key: Secret::default(),
                    path_style: true,
                },
                (None, Some(c)) => TargetInput {
                    name,
                    kind: "s3".into(),
                    path: String::new(),
                    endpoint: c.endpoint,
                    region: c.region,
                    bucket: c.bucket,
                    prefix: c.prefix,
                    access_key: c.access_key,
                    secret_key: c.secret_key,
                    path_style: c.path_style,
                },
                _ => {
                    return Err(BackupError::Invalid(
                        "give --local or the --s3-* options".into(),
                    ));
                }
            };
            let t = svc.add_target(&input)?;
            println!("added storage {} ({})", t.id, t.name);
            match svc.test_target(t.id).await {
                Ok(()) => println!("it can be written to"),
                Err(e) => println!("warning: writing a test file failed: {e}"),
            }
        }
        TargetCmd::List => {
            for t in svc.catalog().targets()? {
                let place = if t.kind == "local" {
                    t.path.clone()
                } else {
                    format!("s3 {} bucket {} {}", t.endpoint, t.bucket, t.prefix)
                };
                println!("{:>4}  {:<20} {place}", t.id, t.name);
            }
        }
        TargetCmd::Test { id } => {
            svc.test_target(id).await?;
            println!("storage {id} can be written to");
        }
        TargetCmd::Scan { id } => {
            let r = svc.scan(id).await?;
            println!(
                "{} archives there, {} newly listed, {} missing",
                r.found, r.added, r.missing
            );
        }
        TargetCmd::Remove { id } => {
            svc.delete_target(id)?;
            println!("removed storage {id}; its archives were left in place");
        }
    }
    Ok(())
}

fn schedule_cmd(svc: &BackupService, cmd: ScheduleCmd) -> Result<()> {
    match cmd {
        ScheduleCmd::Add {
            target,
            scope,
            every,
            at,
            weekday,
            keep,
            full_every,
            name,
        } => {
            let s = svc.add_schedule(&ScheduleSettings {
                name,
                target_id: target,
                scope: BackupScope::parse(&scope)?.as_string(),
                at_minute: parse_at(&at, every == "hourly")?,
                every,
                weekday: parse_weekday(&weekday)?,
                full_every,
                keep,
                enabled: true,
            })?;
            println!("added schedule {}; first run {}", s.id, when(s.next_run_at));
        }
        ScheduleCmd::List => {
            for s in svc.catalog().schedules()? {
                println!(
                    "{:>4}  {:<24} {:<7} to storage {}  keep {}  next {}  last {} {}",
                    s.id,
                    s.scope,
                    s.every,
                    s.target_id,
                    s.keep,
                    when(s.next_run_at),
                    s.last_status,
                    s.last_error
                );
            }
        }
        ScheduleCmd::Run { id } => {
            svc.run_schedule_now(id)?;
            println!("schedule {id} will run within a minute if the server is running");
        }
        ScheduleCmd::Remove { id } => {
            svc.catalog().delete_schedule(id)?;
            println!("removed schedule {id}");
        }
    }
    Ok(())
}

/// The key settings tests use, for `BackupService::with_kdf`.
pub fn test_kdf() -> KdfParams {
    KdfParams::insecure_for_tests()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(parse_at("02:30", false).unwrap(), 150);
        assert_eq!(parse_at("15", true).unwrap(), 15);
        assert!(parse_at("24:00", false).is_err());
        assert!(parse_at("x", false).is_err());
        assert!(parse_at("60", true).is_err());
        assert_eq!(parse_weekday("Monday").unwrap(), 0);
        assert_eq!(parse_weekday("sun").unwrap(), 6);
        assert!(parse_weekday("x").is_err());
    }
}

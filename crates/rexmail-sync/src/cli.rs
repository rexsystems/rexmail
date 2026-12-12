//! `rexmail sync ...`: manage and run sync jobs from the command line.
//!
//! Passwords are read from standard input or the `REXMAIL_SYNC_PASSWORD`
//! environment variable, never from arguments (which other users of the
//! machine can see in the process list).

use crate::{Actor, FolderRules, JobSettings, Result, SyncError, SyncService};
use clap::{Args, Subcommand};
use rexmail_vault::Secret;
use std::sync::Arc;

#[derive(Subcommand, Debug)]
pub enum SyncCmd {
    /// List sync jobs.
    List {
        /// Only the jobs of this account.
        #[arg(long)]
        account: Option<String>,
    },
    /// Add a job that copies mail from another IMAP server into ACCOUNT.
    Add {
        /// The account here that receives the mail.
        #[arg(long)]
        account: String,
        #[command(flatten)]
        job: JobArgs,
        /// Read the other server's password from standard input.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Log in to the other server with these settings and show which
    /// folders would be copied where, without saving anything.
    Test {
        #[arg(long)]
        account: String,
        #[command(flatten)]
        job: JobArgs,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Show a job, its folders and its last runs.
    Show { id: i64 },
    /// Run a job now and wait for it to end.
    Run { id: i64 },
    /// Show the log of a job's last run, or of RUN.
    Log {
        id: i64,
        #[arg(long)]
        run: Option<i64>,
    },
    /// Turn a job on.
    Enable { id: i64 },
    /// Turn a job off; its progress is kept.
    Disable { id: i64 },
    /// Set a new password for a job.
    Passwd {
        id: i64,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Delete a job and its history. Copied mail stays.
    Remove { id: i64 },
}

#[derive(Args, Debug, Clone)]
pub struct JobArgs {
    /// The other server, like imap.example.net.
    #[arg(long)]
    host: String,
    #[arg(long, default_value_t = 993)]
    port: u16,
    /// tls (port 993), starttls (port 143) or plain (this machine only).
    #[arg(long, default_value = "tls")]
    security: String,
    /// Trust a self-signed certificate with this SHA-256 fingerprint.
    #[arg(long, default_value = "")]
    fingerprint: String,
    /// User name on the other server.
    #[arg(long)]
    user: String,
    #[arg(long, default_value = "")]
    name: String,
    /// once: copy everything, then stop. sync: keep copying new mail.
    #[arg(long, default_value = "sync")]
    mode: String,
    /// Minutes between runs, for --mode sync.
    #[arg(long, default_value_t = 60)]
    interval: u32,
    /// Only folders matching this pattern (* and ?); may repeat.
    #[arg(long)]
    include: Vec<String>,
    /// Never folders matching this pattern; may repeat.
    #[arg(long)]
    exclude: Vec<String>,
    /// Map a folder: "Old/* => Archive/*"; may repeat.
    #[arg(long)]
    map: Vec<String>,
    /// Put every folder under this local folder.
    #[arg(long, default_value = "")]
    prefix: String,
    /// Don't follow flag changes (read, flagged) after copying.
    #[arg(long)]
    no_flags: bool,
    /// Delete local copies of messages deleted on the other server.
    #[arg(long)]
    mirror_deletes: bool,
    /// Only messages from the last N days (0: all).
    #[arg(long, default_value_t = 0)]
    max_age_days: u32,
    /// Skip messages over N MB (0: 100 MB).
    #[arg(long, default_value_t = 0)]
    max_message_mb: u32,
    /// At most N messages a minute (0: no limit).
    #[arg(long, default_value_t = 0)]
    rate_messages: u32,
    /// At most N KB a second (0: no limit).
    #[arg(long, default_value_t = 0)]
    rate_kbps: u32,
    /// Save the job switched off.
    #[arg(long)]
    disabled: bool,
}

impl JobArgs {
    pub fn settings(&self) -> Result<JobSettings> {
        let map = FolderRules::parse_map(&self.map.join("\n")).map_err(SyncError::Invalid)?;
        Ok(JobSettings {
            name: self.name.clone(),
            host: self.host.trim().to_owned(),
            port: self.port,
            security: self.security.clone(),
            fingerprint: self.fingerprint.clone(),
            username: self.user.clone(),
            folders: FolderRules {
                include: self.include.clone(),
                exclude: self.exclude.clone(),
                map,
                prefix: self.prefix.trim().to_owned(),
            },
            mode: self.mode.clone(),
            interval_minutes: self.interval,
            enabled: !self.disabled,
            sync_flags: !self.no_flags,
            mirror_deletes: self.mirror_deletes,
            max_age_days: self.max_age_days,
            max_message_mb: self.max_message_mb,
            rate_messages: self.rate_messages,
            rate_kbps: self.rate_kbps,
        })
    }
}

fn read_password(from_stdin: bool) -> Result<Secret> {
    if let Ok(p) = std::env::var("REXMAIL_SYNC_PASSWORD") {
        return Ok(Secret::new(p));
    }
    if !from_stdin {
        return Err(SyncError::Invalid(
            "give the password on standard input with --password-stdin, or in REXMAIL_SYNC_PASSWORD".into(),
        ));
    }
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| SyncError::Invalid(format!("reading the password: {e}")))?;
    let p = Secret::new(line.trim_end_matches(['\r', '\n']));
    line.clear();
    if p.is_empty() {
        return Err(SyncError::Invalid(
            "empty password on standard input".into(),
        ));
    }
    Ok(p)
}

fn cli_actor() -> Actor {
    Actor {
        address: "cli".into(),
        account_id: 0,
        admin: true,
    }
}

fn when(ts: i64) -> String {
    if ts <= 0 {
        "-".into()
    } else {
        rexmail_store::time::rfc5322(ts)
    }
}

/// Runs one `rexmail sync` command.
pub async fn run(svc: Arc<SyncService>, cmd: SyncCmd) -> Result<()> {
    let actor = cli_actor();
    match cmd {
        SyncCmd::List { account } => {
            let id = match account {
                Some(a) => Some(
                    svc.store()
                        .account_by_address(&a)?
                        .ok_or_else(|| SyncError::NotFound(format!("account {a}")))?
                        .id,
                ),
                None => None,
            };
            let jobs = svc.db().list(id)?;
            if jobs.is_empty() {
                println!("no sync jobs");
            }
            for j in jobs {
                println!(
                    "{:>4}  {:<30} <- {}@{}:{}  {} every {}m  {}  last: {} {}",
                    j.id,
                    j.account,
                    j.username,
                    j.host,
                    j.port,
                    j.mode,
                    j.interval_minutes,
                    if j.enabled { "on" } else { "off" },
                    j.last_status,
                    when(j.last_run_at)
                );
            }
        }
        SyncCmd::Add {
            account,
            job,
            password_stdin,
        } => {
            let s = job.settings()?;
            let pw = read_password(password_stdin)?;
            let j = svc.create_job(&actor, &account, &s, &pw)?;
            println!("added sync job {} for {}", j.id, j.account);
            if j.enabled {
                println!(
                    "it runs when the server is running, or now with `rexmail sync run {}`",
                    j.id
                );
            }
        }
        SyncCmd::Test {
            account,
            job,
            password_stdin,
        } => {
            let s = job.settings()?;
            let pw = read_password(password_stdin)?;
            let acc = svc
                .store()
                .account_by_address(&account)?
                .ok_or_else(|| SyncError::NotFound(format!("account {account}")))?;
            let a = Actor {
                account_id: acc.id,
                address: acc.address,
                admin: true,
            };
            report_test(svc.test(&a, &s, &pw).await)?;
        }
        SyncCmd::Show { id } => {
            let j = svc.job_for(&actor, id)?;
            println!("job {}  {}", j.id, j.name);
            println!("  account   {}", j.account);
            println!("  server    {}:{} ({})", j.host, j.port, j.security);
            if !j.fingerprint.is_empty() {
                println!("  pinned    {}", j.fingerprint);
            }
            println!("  user      {}", j.username);
            println!(
                "  mode      {} every {} minutes, {}",
                j.mode,
                j.interval_minutes,
                if j.enabled { "on" } else { "off" }
            );
            println!(
                "  flags     {}",
                if j.sync_flags {
                    "followed"
                } else {
                    "copied once"
                }
            );
            println!(
                "  deletes   {}",
                if j.mirror_deletes {
                    "mirrored"
                } else {
                    "kept here"
                }
            );
            println!("  next run  {}", when(j.next_run_at));
            for (remote, local, n) in svc.db().folder_totals(id)? {
                println!("  folder    {remote} -> {local} ({n} copied)");
            }
            for r in svc.db().runs(id, 10)? {
                println!(
                    "  run {:>5}  {}  {:<11} {} copied, {} already there, {} skipped, {} failed {}",
                    r.id,
                    when(r.started_at),
                    r.status,
                    r.counts.copied,
                    r.counts.duplicates,
                    r.counts.skipped,
                    r.counts.failed,
                    r.error
                );
            }
        }
        SyncCmd::Run { id } => {
            svc.job_for(&actor, id)?;
            let run = svc.run_job(id, "command line").await?;
            print_log(&svc, run.id)?;
            println!(
                "{}: {} copied, {} already there, {} skipped, {} failed",
                run.status,
                run.counts.copied,
                run.counts.duplicates,
                run.counts.skipped,
                run.counts.failed
            );
            if run.status == "error" {
                return Err(SyncError::Refused(run.error));
            }
        }
        SyncCmd::Log { id, run } => {
            svc.job_for(&actor, id)?;
            let run = match run {
                Some(r) => r,
                None => svc
                    .db()
                    .runs(id, 1)?
                    .first()
                    .map(|r| r.id)
                    .ok_or_else(|| SyncError::NotFound("runs of this job".into()))?,
            };
            match svc.db().run(run)? {
                Some(r) if r.job_id == id => print_log(&svc, run)?,
                _ => return Err(SyncError::NotFound(format!("run {run} of job {id}"))),
            }
        }
        SyncCmd::Enable { id } | SyncCmd::Disable { id } => {
            let on = matches!(cmd, SyncCmd::Enable { .. });
            let j = svc.job_for(&actor, id)?;
            let mut s = settings_of(&j);
            s.enabled = on;
            svc.update_job(&actor, id, &s, None)?;
            println!("job {id} is {}", if on { "on" } else { "off" });
        }
        SyncCmd::Passwd { id, password_stdin } => {
            let j = svc.job_for(&actor, id)?;
            let pw = read_password(password_stdin)?;
            svc.update_job(&actor, id, &settings_of(&j), Some(&pw))?;
            println!("password changed for job {id}");
        }
        SyncCmd::Remove { id } => {
            svc.delete_job(&actor, id)?;
            println!("removed job {id}; mail it copied stays");
        }
    }
    Ok(())
}

/// A saved job's settings, to change some of them.
pub fn settings_of(j: &crate::Job) -> JobSettings {
    JobSettings {
        name: j.name.clone(),
        host: j.host.clone(),
        port: j.port,
        security: j.security.clone(),
        fingerprint: j.fingerprint.clone(),
        username: j.username.clone(),
        folders: j.folders.clone(),
        mode: j.mode.clone(),
        interval_minutes: j.interval_minutes,
        enabled: j.enabled,
        sync_flags: j.sync_flags,
        mirror_deletes: j.mirror_deletes,
        max_age_days: j.max_age_days,
        max_message_mb: j.max_message_mb,
        rate_messages: j.rate_messages,
        rate_kbps: j.rate_kbps,
    }
}

fn print_log(svc: &SyncService, run: i64) -> Result<()> {
    for l in svc.db().run_log(run)? {
        println!("{}  {:<5} {}", when(l.at), l.level, l.message);
    }
    Ok(())
}

fn report_test(r: Result<crate::TestReport>) -> Result<()> {
    match r {
        Ok(rep) => {
            println!(
                "logged in; the server supports: {}",
                rep.capabilities.join(" ")
            );
            for f in rep.folders {
                match f.local {
                    Some(l) => println!("  {:<40} -> {l}  ({})", f.remote, f.note),
                    None => println!("  {:<40}    skipped: {}", f.remote, f.note),
                }
            }
            Ok(())
        }
        Err(SyncError::Tls {
            reason,
            fingerprint: Some(fp),
        }) => {
            println!("the certificate was not accepted: {reason}");
            println!("its SHA-256 fingerprint is {fp}");
            println!("if you trust this server, add --fingerprint {fp}");
            Err(SyncError::Tls {
                reason,
                fingerprint: Some(fp),
            })
        }
        Err(e) => Err(e),
    }
}

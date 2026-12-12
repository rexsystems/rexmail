//! A small client for the Cloudflare DNS API: find the zone, read its
//! records, and apply a plan.
//!
//! It needs an API token limited to one zone with the "Edit zone DNS"
//! permission. The token never leaves this process and is never printed.

use crate::plan::{Change, ChangeKind};
use crate::records::{Record, normalize_name};
use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

pub const API: &str = "https://api.cloudflare.com/client/v4";

/// Step by step, how to make the token the wizard asks for.
pub fn token_instructions(domain: &str) -> String {
    format!(
        "To let rexmail set up DNS for {domain}, make a Cloudflare API token that can\n\
         only edit this one zone:\n\
         \n\
         \x20 1. Open https://dash.cloudflare.com/profile/api-tokens\n\
         \x20 2. Press \"Create Token\" and pick the \"Edit zone DNS\" template.\n\
         \x20 3. Under \"Zone Resources\" choose: Include, Specific zone, {domain}.\n\
         \x20 4. Press \"Continue to summary\", then \"Create Token\", and copy it.\n\
         \n\
         rexmail uses the token only during setup and does not save it."
    )
}

pub struct Cloudflare {
    http: reqwest::Client,
    base: String,
    token: String,
}

#[derive(Debug, Clone)]
pub struct Zone {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    errors: Vec<ApiError>,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

#[derive(Deserialize)]
struct ApiError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct ResultInfo {
    #[serde(default)]
    total_pages: Option<u32>,
}

#[derive(Deserialize)]
struct ApiRecord {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    name: String,
    #[serde(default)]
    content: String,
    /// The parts of records that aren't plain text, such as SRV.
    #[serde(default)]
    data: Option<SrvData>,
    #[serde(default)]
    priority: Option<u16>,
    #[serde(default)]
    proxied: Option<bool>,
}

/// Other kinds of records have other parts here, so nothing is required.
#[derive(Deserialize)]
struct SrvData {
    #[serde(default)]
    priority: Option<u16>,
    #[serde(default)]
    weight: Option<u16>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    target: Option<String>,
}

impl SrvData {
    fn record(&self, name: &str) -> Option<Record> {
        let target = self.target.as_deref()?;
        Some(Record::srv(
            name,
            self.priority?,
            self.weight?,
            self.port?,
            target,
        ))
    }
}

/// What `apply` did.
#[derive(Debug, Default)]
pub struct Applied {
    pub created: usize,
    pub updated: usize,
    pub removed: usize,
    pub skipped: Vec<Record>,
}

impl Cloudflare {
    /// `base` is only changed by tests; real use passes `None`.
    pub fn new(token: &str, base: Option<&str>) -> Result<Self> {
        let token = token.trim().to_owned();
        if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
            bail!("that doesn't look like a Cloudflare API token");
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("rexmail-setup/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Cloudflare {
            http,
            base: base.unwrap_or(API).trim_end_matches('/').to_owned(),
            token,
        })
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Envelope> {
        let mut req = self
            .http
            .request(method.clone(), format!("{}{path}", self.base))
            .bearer_auth(&self.token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        // reqwest errors can include the URL but never the token.
        let resp = req
            .send()
            .await
            .context("cannot reach the Cloudflare API")?;
        let status = resp.status();
        let env: Envelope = resp
            .json()
            .await
            .with_context(|| format!("Cloudflare sent an unreadable answer ({status})"))?;
        if !env.success || !status.is_success() {
            let msg = env
                .errors
                .iter()
                .map(|e| format!("{} (code {})", e.message, e.code))
                .collect::<Vec<_>>()
                .join("; ");
            if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                bail!(
                    "Cloudflare refused the token: {msg}. Check that it has the \
                     \"Edit zone DNS\" permission for this zone"
                );
            }
            bail!("Cloudflare said no to {method} {path}: {status} {msg}");
        }
        Ok(env)
    }

    /// Finds the zone that holds `domain`, trying its parents too, so
    /// `mail.example.org` finds `example.org`.
    pub async fn find_zone(&self, domain: &str) -> Result<Zone> {
        let domain = normalize_name(domain);
        let labels: Vec<&str> = domain.split('.').collect();
        for i in 0..labels.len().saturating_sub(1) {
            let name = labels[i..].join(".");
            let env = self
                .call(reqwest::Method::GET, &format!("/zones?name={name}"), None)
                .await?;
            if let Some(z) = env.result.as_array().and_then(|a| a.first()) {
                let id = z["id"].as_str().unwrap_or_default().to_owned();
                if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
                    bail!("Cloudflare sent a zone without a usable id");
                }
                return Ok(Zone {
                    id,
                    name: z["name"].as_str().unwrap_or(&name).to_owned(),
                });
            }
        }
        Err(anyhow!(
            "the token can't see a Cloudflare zone for {domain}; check the \
             token's \"Zone Resources\""
        ))
    }

    /// Every record in the zone.
    pub async fn records(&self, zone: &Zone) -> Result<Vec<Record>> {
        let mut out = Vec::new();
        for page in 1..=100u32 {
            let env = self
                .call(
                    reqwest::Method::GET,
                    &format!("/zones/{}/dns_records?per_page=100&page={page}", zone.id),
                    None,
                )
                .await?;
            let list: Vec<ApiRecord> =
                serde_json::from_value(env.result).context("unreadable DNS record list")?;
            let done = list.is_empty()
                || env
                    .result_info
                    .and_then(|i| i.total_pages)
                    .is_none_or(|t| page >= t);
            for r in list {
                let srv = r.data.filter(|_| r.kind == "SRV");
                let mut rec = match srv.and_then(|d| d.record(&r.name)) {
                    Some(srv) => srv,
                    None => {
                        let mut rec = Record::new(&r.kind, &r.name, &r.content);
                        rec.priority = r.priority.filter(|_| rec.kind == "MX");
                        rec
                    }
                };
                rec.id = Some(r.id);
                rec.proxied = r.proxied;
                out.push(rec);
            }
            if done {
                return Ok(out);
            }
        }
        bail!("the zone has too many records to read")
    }

    fn body(r: &Record) -> Value {
        let mut b = json!({
            "type": r.kind,
            "name": r.name,
            "content": r.wire_content(),
            "ttl": 1,
            "comment": "set by rexmail setup",
        });
        if let Some((port, target)) = r.srv_target() {
            let weight = r.content.split(' ').next().unwrap_or("0");
            // Cloudflare takes SRV records in parts, not as text.
            b["data"] = json!({
                "priority": r.priority.unwrap_or(0),
                "weight": weight.parse::<u16>().unwrap_or(0),
                "port": port,
                "target": target,
            });
            if let Some(b) = b.as_object_mut() {
                b.remove("content");
            }
        } else if let Some(p) = r.priority {
            b["priority"] = json!(p);
        }
        if matches!(r.kind.as_str(), "A" | "AAAA" | "CNAME") {
            // Cloudflare's proxy only passes web traffic, never mail.
            b["proxied"] = json!(false);
        }
        b
    }

    pub async fn create(&self, zone: &Zone, r: &Record) -> Result<()> {
        self.call(
            reqwest::Method::POST,
            &format!("/zones/{}/dns_records", zone.id),
            Some(Self::body(r)),
        )
        .await?;
        Ok(())
    }

    pub async fn update(&self, zone: &Zone, id: &str, r: &Record) -> Result<()> {
        self.call(
            reqwest::Method::PUT,
            &format!("/zones/{}/dns_records/{}", zone.id, safe_id(id)?),
            Some(Self::body(r)),
        )
        .await?;
        Ok(())
    }

    pub async fn delete(&self, zone: &Zone, id: &str) -> Result<()> {
        self.call(
            reqwest::Method::DELETE,
            &format!("/zones/{}/dns_records/{}", zone.id, safe_id(id)?),
            None,
        )
        .await?;
        Ok(())
    }

    /// Applies the changes. Ones that need the owner's yes are applied only
    /// if `approved` says so; the others are listed in `skipped`.
    pub async fn apply(
        &self,
        zone: &Zone,
        changes: &[Change],
        approved: impl Fn(&Change) -> bool,
    ) -> Result<Applied> {
        let mut done = Applied::default();
        for c in changes {
            match c.kind {
                ChangeKind::Keep => {}
                _ if c.needs_confirmation && !approved(c) => done.skipped.push(c.new.clone()),
                ChangeKind::Create => {
                    self.create(zone, &c.new).await?;
                    done.created += 1;
                }
                ChangeKind::Update => {
                    let mut rest = c.old.iter();
                    match rest.next() {
                        Some(first) if first.kind == c.new.kind => {
                            self.update(zone, id_of(first)?, &c.new).await?;
                            done.updated += 1;
                        }
                        Some(_) => {
                            // A record can't become another type in place,
                            // and a CNAME can't sit next to anything else,
                            // so all the old ones go first.
                            for r in c.old.iter() {
                                self.delete(zone, id_of(r)?).await?;
                                done.removed += 1;
                            }
                            rest = [].iter();
                            self.create(zone, &c.new).await?;
                            done.created += 1;
                        }
                        None => {
                            self.create(zone, &c.new).await?;
                            done.created += 1;
                        }
                    }
                    for r in rest {
                        self.delete(zone, id_of(r)?).await?;
                        done.removed += 1;
                    }
                }
            }
        }
        Ok(done)
    }
}

fn id_of(r: &Record) -> Result<&str> {
    r.id.as_deref()
        .ok_or_else(|| anyhow!("record {r} has no Cloudflare id"))
}

/// Ids go into URL paths, so only letters and digits are allowed.
fn safe_id(id: &str) -> Result<&str> {
    if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric()) {
        Ok(id)
    } else {
        bail!("Cloudflare sent an unusual record id")
    }
}

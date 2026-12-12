//! A small client for S3-compatible storage (AWS S3, MinIO, Backblaze B2,
//! Wasabi, Garage...): upload, download, list and delete objects, signed
//! with AWS Signature Version 4.
//!
//! Large archives go up in parts (multipart upload), each part signed with
//! its own SHA-256, so the storage checks what it received. Endpoints must
//! use HTTPS, except on this machine itself (for a local MinIO, and tests).

use crate::error::{BackupError, Result};
use aws_lc_rs::hmac;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rexmail_vault::Secret;
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path, time::Duration};
use tokio::io::AsyncWriteExt;

/// Objects larger than this are uploaded in parts.
pub const MULTIPART_OVER: u64 = 64 * 1024 * 1024;
/// Size of each part.
pub const PART_SIZE: usize = 32 * 1024 * 1024;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Characters that stay as they are in a signed URI: A-Z a-z 0-9 - . _ ~
const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub fn uri_encode(s: &str) -> String {
    utf8_percent_encode(s, UNRESERVED).to_string()
}

/// Where and how to reach a bucket.
#[derive(Clone, PartialEq, Eq)]
pub struct S3Config {
    /// Like `https://s3.eu-central-1.amazonaws.com` or `https://minio.example.com:9000`.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Put archives under this folder in the bucket (may be empty).
    pub prefix: String,
    pub access_key: String,
    pub secret_key: Secret,
    /// `https://host/bucket/key` instead of `https://bucket.host/key`.
    pub path_style: bool,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("access_key", &self.access_key)
            .finish_non_exhaustive()
    }
}

/// An object in the bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// The name without the prefix.
    pub name: String,
    pub size: u64,
}

pub struct S3 {
    cfg: S3Config,
    scheme: String,
    host: String,
    http: reqwest::Client,
    /// Files larger than this go up in parts.
    pub multipart_over: u64,
    /// Bytes per part (S3 wants at least 5 MiB, except for the last).
    pub part_size: usize,
}

impl std::fmt::Debug for S3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

/// Checks a bucket setup before it is saved.
pub fn validate(cfg: &S3Config) -> Result<()> {
    let bad = |m: &str| Err(BackupError::Invalid(m.to_owned()));
    let (scheme, host) = split_endpoint(&cfg.endpoint)?;
    if scheme == "http" && !is_loopback_host(&host) {
        return bad("the storage endpoint must use https://");
    }
    let b = &cfg.bucket;
    if b.len() < 3
        || b.len() > 63
        || !b
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
    {
        return bad("the bucket name is 3 to 63 lowercase letters, digits, dots or dashes");
    }
    if cfg.region.is_empty()
        || cfg.region.len() > 64
        || !cfg
            .region
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return bad("enter the region, like us-east-1");
    }
    if cfg.prefix.len() > 200
        || cfg.prefix.starts_with('/')
        || cfg.prefix.contains("..")
        || cfg.prefix.chars().any(|c| c.is_control() || c == '\\')
    {
        return bad("the folder in the bucket is not valid");
    }
    if cfg.access_key.is_empty() || cfg.access_key.len() > 256 || cfg.secret_key.is_empty() {
        return bad("enter the access key and the secret key");
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
    let h = h.trim_start_matches('[').trim_end_matches(']');
    h == "localhost"
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// `(scheme, host[:port])` of an endpoint.
fn split_endpoint(endpoint: &str) -> Result<(String, String)> {
    let e = endpoint.trim().trim_end_matches('/');
    let (scheme, rest) = e
        .split_once("://")
        .ok_or_else(|| BackupError::Invalid("the endpoint starts with https://".into()))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(BackupError::Invalid(
            "the endpoint starts with https://".into(),
        ));
    }
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(BackupError::Invalid(
            "the endpoint is only the address, like https://s3.example.com".into(),
        ));
    }
    Ok((scheme, rest.to_ascii_lowercase()))
}

/// `YYYYMMDD'T'HHMMSS'Z'` for a Unix time.
pub fn amz_date(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let (y, m, d) = rexmail_store::time::civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data).as_ref().to_vec()
}

/// The `Authorization` header for one request (AWS Signature Version 4).
///
/// `path` and `query` must already be URI-encoded; `query` pairs are
/// sorted here. `headers` are the signed headers, `host` included.
#[allow(clippy::too_many_arguments)]
pub fn authorization(
    access_key: &str,
    secret_key: &str,
    region: &str,
    amz_date: &str,
    method: &str,
    path: &str,
    query: &[(String, String)],
    headers: &[(&str, String)],
    payload_sha256: &str,
) -> String {
    let date = &amz_date[..8];
    let mut q: Vec<&(String, String)> = query.iter().collect();
    q.sort();
    let canonical_query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut h: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    h.sort();
    let canonical_headers: String = h.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed: String = h
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let creq = format!(
        "{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed}\n{payload_sha256}"
    );
    let scope = format!("{date}/{region}/s3/aws4_request");
    let sts = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(creq.as_bytes()))
    );
    let k = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k = hmac_sha256(&k, region.as_bytes());
    let k = hmac_sha256(&k, b"s3");
    let k = hmac_sha256(&k, b"aws4_request");
    let sig = hex::encode(hmac_sha256(&k, sts.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}"
    )
}

/// Values of `<tag>...</tag>` in a small XML answer, entities decoded.
pub fn xml_values(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        rest = &rest[i + open.len()..];
        let Some(j) = rest.find(&close) else { break };
        out.push(xml_unescape(&rest[..j]));
        rest = &rest[j + close.len()..];
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#34;", "\"")
        .replace("&amp;", "&")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

struct Req<'a> {
    method: reqwest::Method,
    key: Option<&'a str>,
    query: Vec<(String, String)>,
    body: Vec<u8>,
}

impl S3 {
    pub fn new(cfg: S3Config) -> Result<Self> {
        validate(&cfg)?;
        let (scheme, host) = split_endpoint(&cfg.endpoint)?;
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rexmail/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| BackupError::Remote(e.to_string()))?;
        Ok(S3 {
            cfg,
            scheme,
            host,
            http,
            multipart_over: MULTIPART_OVER,
            part_size: PART_SIZE,
        })
    }

    fn object_key(&self, name: &str) -> String {
        let p = self.cfg.prefix.trim_matches('/');
        if p.is_empty() {
            name.to_owned()
        } else {
            format!("{p}/{name}")
        }
    }

    /// `(host header, encoded path)` for a key, or the bucket itself.
    fn location(&self, key: Option<&str>) -> (String, String) {
        let encoded_key = key
            .map(|k| k.split('/').map(uri_encode).collect::<Vec<_>>().join("/"))
            .unwrap_or_default();
        if self.cfg.path_style {
            let path = match key {
                Some(_) => format!("/{}/{encoded_key}", self.cfg.bucket),
                None => format!("/{}", self.cfg.bucket),
            };
            (self.host.clone(), path)
        } else {
            (
                format!("{}.{}", self.cfg.bucket, self.host),
                format!("/{encoded_key}"),
            )
        }
    }

    async fn send_once(&self, r: &Req<'_>) -> Result<reqwest::Response> {
        let (host, path) = self.location(r.key);
        let date = amz_date(rexmail_store::now());
        let payload = if r.body.is_empty() {
            EMPTY_SHA256.to_owned()
        } else {
            hex::encode(Sha256::digest(&r.body))
        };
        let auth = authorization(
            &self.cfg.access_key,
            self.cfg.secret_key.expose(),
            &self.cfg.region,
            &date,
            r.method.as_str(),
            &path,
            &r.query,
            &[
                ("host", host.clone()),
                ("x-amz-content-sha256", payload.clone()),
                ("x-amz-date", date.clone()),
            ],
            &payload,
        );
        let mut url = format!("{}://{host}{path}", self.scheme);
        if !r.query.is_empty() {
            let q: Vec<String> = r
                .query
                .iter()
                .map(|(k, v)| {
                    if v.is_empty() {
                        k.clone()
                    } else {
                        format!("{k}={v}")
                    }
                })
                .collect();
            url.push('?');
            url.push_str(&q.join("&"));
        }
        let res = self
            .http
            .request(r.method.clone(), &url)
            .header("x-amz-date", date)
            .header("x-amz-content-sha256", payload)
            .header("authorization", auth)
            .body(r.body.clone())
            .send()
            .await
            .map_err(|e| BackupError::Remote(format!("{}: {}", self.host, without_url(&e))))?;
        Ok(res)
    }

    /// Sends a request, retrying on network trouble and server errors.
    async fn send(&self, r: Req<'_>) -> Result<reqwest::Response> {
        let mut last = None;
        for attempt in 0..4u32 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(500 * 2u64.pow(attempt))).await;
            }
            match self.send_once(&r).await {
                Ok(res) if res.status().is_server_error() || res.status().as_u16() == 429 => {
                    last = Some(error_of(res).await);
                }
                Ok(res) => return Ok(res),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| BackupError::Remote("no answer".into())))
    }

    async fn expect_ok(&self, r: Req<'_>) -> Result<reqwest::Response> {
        let res = self.send(r).await?;
        if !res.status().is_success() {
            return Err(error_of(res).await);
        }
        Ok(res)
    }

    /// Uploads a file as `name`.
    pub async fn put_file(&self, name: &str, path: &Path) -> Result<()> {
        let size = tokio::fs::metadata(path).await?.len();
        let key = self.object_key(name);
        if size <= self.multipart_over {
            let body = tokio::fs::read(path).await?;
            self.expect_ok(Req {
                method: reqwest::Method::PUT,
                key: Some(&key),
                query: vec![],
                body,
            })
            .await?;
            return Ok(());
        }
        let res = self
            .expect_ok(Req {
                method: reqwest::Method::POST,
                key: Some(&key),
                query: vec![("uploads".into(), String::new())],
                body: vec![],
            })
            .await?;
        let text = res
            .text()
            .await
            .map_err(|e| BackupError::Remote(without_url(&e)))?;
        let upload_id = xml_values(&text, "UploadId")
            .into_iter()
            .next()
            .ok_or_else(|| BackupError::Remote("the storage didn't start the upload".into()))?;
        match self.upload_parts(&key, &upload_id, path).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // Don't leave half an upload (and its storage cost) behind.
                let _ = self
                    .send(Req {
                        method: reqwest::Method::DELETE,
                        key: Some(&key),
                        query: vec![("uploadId".into(), uri_encode(&upload_id))],
                        body: vec![],
                    })
                    .await;
                Err(e)
            }
        }
    }

    async fn upload_parts(&self, key: &str, upload_id: &str, path: &Path) -> Result<()> {
        let mut file = std::fs::File::open(path)?;
        let mut parts = Vec::new();
        for number in 1u32.. {
            let mut buf = Vec::with_capacity(self.part_size);
            (&mut file)
                .take(self.part_size as u64)
                .read_to_end(&mut buf)?;
            if buf.is_empty() {
                break;
            }
            let res = self
                .expect_ok(Req {
                    method: reqwest::Method::PUT,
                    key: Some(key),
                    query: vec![
                        ("partNumber".into(), number.to_string()),
                        ("uploadId".into(), uri_encode(upload_id)),
                    ],
                    body: buf,
                })
                .await?;
            let etag = res
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| BackupError::Remote("the storage didn't confirm a part".into()))?
                .to_owned();
            parts.push((number, etag));
        }
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (n, etag) in &parts {
            xml.push_str(&format!(
                "<Part><PartNumber>{n}</PartNumber><ETag>{}</ETag></Part>",
                xml_escape(etag)
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let res = self
            .expect_ok(Req {
                method: reqwest::Method::POST,
                key: Some(key),
                query: vec![("uploadId".into(), uri_encode(upload_id))],
                body: xml.into_bytes(),
            })
            .await?;
        // S3 may answer 200 and still report an error in the body.
        let text = res
            .text()
            .await
            .map_err(|e| BackupError::Remote(without_url(&e)))?;
        if text.contains("<Error>") {
            return Err(BackupError::Remote(format!(
                "the upload was not completed: {}",
                xml_values(&text, "Message").join(" ")
            )));
        }
        Ok(())
    }

    /// Downloads `name` into a new file at `path`.
    pub async fn get_file(&self, name: &str, path: &Path) -> Result<u64> {
        let key = self.object_key(name);
        let mut res = self
            .expect_ok(Req {
                method: reqwest::Method::GET,
                key: Some(&key),
                query: vec![],
                body: vec![],
            })
            .await?;
        let want = res.content_length();
        let mut f = tokio::fs::File::create(path).await?;
        let mut n = 0u64;
        while let Some(chunk) = res
            .chunk()
            .await
            .map_err(|e| BackupError::Remote(without_url(&e)))?
        {
            f.write_all(&chunk).await?;
            n += chunk.len() as u64;
        }
        f.sync_all().await?;
        if want.is_some_and(|w| w != n) {
            return Err(BackupError::Remote("the download was cut short".into()));
        }
        Ok(n)
    }

    /// The first `len` bytes of `name` (to read an archive's header).
    pub async fn get_start(&self, name: &str, len: u64) -> Result<Vec<u8>> {
        let key = self.object_key(name);
        let (host, path) = self.location(Some(&key));
        let date = amz_date(rexmail_store::now());
        let range = format!("bytes=0-{}", len.saturating_sub(1));
        let auth = authorization(
            &self.cfg.access_key,
            self.cfg.secret_key.expose(),
            &self.cfg.region,
            &date,
            "GET",
            &path,
            &[],
            &[
                ("host", host.clone()),
                ("range", range.clone()),
                ("x-amz-content-sha256", EMPTY_SHA256.into()),
                ("x-amz-date", date.clone()),
            ],
            EMPTY_SHA256,
        );
        let res = self
            .http
            .get(format!("{}://{host}{path}", self.scheme))
            .header("range", range)
            .header("x-amz-date", date)
            .header("x-amz-content-sha256", EMPTY_SHA256)
            .header("authorization", auth)
            .send()
            .await
            .map_err(|e| BackupError::Remote(without_url(&e)))?;
        if !res.status().is_success() {
            return Err(error_of(res).await);
        }
        let body = res
            .bytes()
            .await
            .map_err(|e| BackupError::Remote(without_url(&e)))?;
        Ok(body.iter().take(len as usize).copied().collect())
    }

    /// Every object under the prefix.
    pub async fn list(&self) -> Result<Vec<Object>> {
        let prefix = {
            let p = self.cfg.prefix.trim_matches('/');
            if p.is_empty() {
                String::new()
            } else {
                format!("{p}/")
            }
        };
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("list-type".into(), "2".into())];
            if !prefix.is_empty() {
                query.push(("prefix".into(), uri_encode(&prefix)));
            }
            if let Some(t) = &token {
                query.push(("continuation-token".into(), uri_encode(t)));
            }
            let res = self
                .expect_ok(Req {
                    method: reqwest::Method::GET,
                    key: None,
                    query,
                    body: vec![],
                })
                .await?;
            let text = res
                .text()
                .await
                .map_err(|e| BackupError::Remote(without_url(&e)))?;
            for block in xml_values(&text, "Contents") {
                let key = xml_values(&block, "Key")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let size = xml_values(&block, "Size")
                    .into_iter()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                if let Some(name) = key.strip_prefix(&prefix)
                    && !name.is_empty()
                    && !name.contains('/')
                {
                    out.push(Object {
                        name: name.to_owned(),
                        size,
                    });
                }
            }
            let truncated =
                xml_values(&text, "IsTruncated").first().map(String::as_str) == Some("true");
            token = xml_values(&text, "NextContinuationToken")
                .into_iter()
                .next();
            if !truncated || token.is_none() {
                break;
            }
        }
        Ok(out)
    }

    pub async fn delete(&self, name: &str) -> Result<()> {
        let key = self.object_key(name);
        self.expect_ok(Req {
            method: reqwest::Method::DELETE,
            key: Some(&key),
            query: vec![],
            body: vec![],
        })
        .await?;
        Ok(())
    }

    pub async fn exists(&self, name: &str) -> Result<bool> {
        let key = self.object_key(name);
        let res = self
            .send(Req {
                method: reqwest::Method::HEAD,
                key: Some(&key),
                query: vec![],
                body: vec![],
            })
            .await?;
        match res.status().as_u16() {
            200 => Ok(true),
            404 => Ok(false),
            _ => Err(error_of(res).await),
        }
    }
}

/// A reqwest error without the URL in it.
fn without_url(e: &reqwest::Error) -> String {
    let mut s = e.to_string();
    if let Some(u) = e.url() {
        s = s.replace(u.as_str(), "");
    }
    s
}

async fn error_of(res: reqwest::Response) -> BackupError {
    let status = res.status();
    let text = res.text().await.unwrap_or_default();
    let code = xml_values(&text, "Code").into_iter().next();
    let msg = xml_values(&text, "Message").into_iter().next();
    BackupError::Remote(match (code, msg) {
        (Some(c), Some(m)) => format!("{status}: {c}: {m}"),
        (Some(c), None) => format!("{status}: {c}"),
        _ => format!("the storage answered {status}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const AK: &str = "AKIAIOSFODNN7EXAMPLE";
    const SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    // The examples from AWS's "Authenticating Requests: Using the
    // Authorization Header (AWS Signature Version 4)" for S3.
    #[test]
    fn aws_example_get_object() {
        let auth = authorization(
            AK,
            SK,
            "us-east-1",
            "20130524T000000Z",
            "GET",
            "/test.txt",
            &[],
            &[
                ("host", "examplebucket.s3.amazonaws.com".into()),
                ("range", "bytes=0-9".into()),
                ("x-amz-content-sha256", EMPTY_SHA256.into()),
                ("x-amz-date", "20130524T000000Z".into()),
            ],
            EMPTY_SHA256,
        );
        assert!(
            auth.ends_with(
                "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
            ),
            "{auth}"
        );
        assert!(auth.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"));
    }

    #[test]
    fn aws_example_list_objects() {
        let auth = authorization(
            AK,
            SK,
            "us-east-1",
            "20130524T000000Z",
            "GET",
            "/",
            &[
                ("prefix".into(), "J".into()),
                ("max-keys".into(), "2".into()),
            ],
            &[
                ("host", "examplebucket.s3.amazonaws.com".into()),
                ("x-amz-content-sha256", EMPTY_SHA256.into()),
                ("x-amz-date", "20130524T000000Z".into()),
            ],
            EMPTY_SHA256,
        );
        assert!(
            auth.ends_with(
                "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
            ),
            "{auth}"
        );
    }

    #[test]
    fn dates_and_xml() {
        assert_eq!(amz_date(1_369_353_600), "20130524T000000Z");
        let xml = "<R><Contents><Key>a&amp;b</Key><Size>3</Size></Contents><Contents><Key>c</Key></Contents></R>";
        let blocks = xml_values(xml, "Contents");
        assert_eq!(blocks.len(), 2);
        assert_eq!(xml_values(&blocks[0], "Key"), vec!["a&b"]);
        assert_eq!(uri_encode("a b/c~"), "a%20b%2Fc~");
    }

    #[test]
    fn endpoints_must_be_https() {
        let mut cfg = S3Config {
            endpoint: "https://s3.example.com".into(),
            region: "us-east-1".into(),
            bucket: "backups".into(),
            prefix: "rexmail".into(),
            access_key: "ak".into(),
            secret_key: Secret::new("sk"),
            path_style: true,
        };
        assert!(validate(&cfg).is_ok());
        cfg.endpoint = "http://s3.example.com".into();
        assert!(validate(&cfg).is_err());
        cfg.endpoint = "http://127.0.0.1:9000".into();
        assert!(validate(&cfg).is_ok());
        cfg.endpoint = "https://user@evil/".into();
        assert!(validate(&cfg).is_err());
        cfg.endpoint = "https://s3.example.com/path".into();
        assert!(validate(&cfg).is_err());
        cfg.endpoint = "https://s3.example.com".into();
        cfg.bucket = "Bad_Bucket".into();
        assert!(validate(&cfg).is_err());
        cfg.bucket = "ok-bucket".into();
        cfg.prefix = "../x".into();
        assert!(validate(&cfg).is_err());
        // The secret never shows in debug output.
        cfg.prefix = String::new();
        assert!(!format!("{cfg:?}").contains("sk\""));
    }
}

//! BIMI logos: each domain's SVG logo (uploaded here and served at
//! `/.well-known/bimi/<domain>.svg`, or an HTTPS address elsewhere) and
//! its optional mark certificate.
//!
//! An uploaded SVG is checked for what would make it unsafe to serve or
//! that BIMI never allows: scripts, event handlers, other documents
//! (`<foreignObject>`, `<image>`), links and styles that reach outside the
//! file, animation, and DTDs. It must have a `<title>`. This is not a full
//! check of SVG Tiny Portable/Secure, which BIMI asks for; whether a
//! provider accepts the logo is theirs to decide, and a logo saved from a
//! tool's "SVG Tiny PS" export is the safest bet.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::Manager,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use quick_xml::{Reader, XmlVersion, events::Event};
use rexmail_setup::{plan::bimi_logo_url, records::bimi_record};
use rexmail_store::{Bimi, MAX_BIMI_SVG};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// Deepest nesting an uploaded logo may have.
const MAX_DEPTH: usize = 32;
/// Most elements an uploaded logo may have.
const MAX_ELEMENTS: usize = 5000;

/// Elements that run code, pull in other documents or change the picture
/// after it is shown.
const FORBIDDEN: &[&str] = &[
    "script",
    "foreignobject",
    "image",
    "iframe",
    "embed",
    "object",
    "audio",
    "video",
    "a",
    "animate",
    "animatemotion",
    "animatetransform",
    "animatecolor",
    "set",
    "discard",
    "handler",
    "listener",
];

/// What checking a logo found that is allowed but worth saying.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SvgCheck {
    pub warnings: Vec<String>,
}

/// True for a value that reaches outside the file: anything but a
/// `#fragment` in a link, or a `url()` that isn't one.
fn reaches_out(value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    if v.contains("javascript:") || v.contains("data:") || v.contains("@import") {
        return true;
    }
    let mut rest = v.as_str();
    while let Some(i) = rest.find("url(") {
        rest = &rest[i + 4..];
        let inner = rest.trim_start().trim_start_matches(['\'', '"']);
        if !inner.starts_with('#') {
            return true;
        }
    }
    false
}

/// Checks an uploaded SVG logo. `Err` says why it is refused.
pub fn check_svg(svg: &str) -> Result<SvgCheck, String> {
    if svg.len() > MAX_BIMI_SVG {
        return Err("the logo is larger than 32 KB".into());
    }
    let mut reader = Reader::from_str(svg);
    reader.config_mut().check_end_names = true;
    let mut depth = 0usize;
    let mut elements = 0usize;
    let mut root_done = false;
    let mut title = false;
    let mut in_title = false;
    let mut in_style = false;
    let mut out = SvgCheck::default();
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| format!("the logo isn't valid XML: {e}"))?;
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) => {
                elements += 1;
                if elements > MAX_ELEMENTS || depth >= MAX_DEPTH {
                    return Err("the logo is too complex".into());
                }
                let name = e.local_name().as_ref().to_ascii_lowercase();
                if depth == 0 {
                    if root_done || name != "svg" {
                        return Err("the file isn't an SVG image".into());
                    }
                    root_done = true;
                }
                if FORBIDDEN.contains(&name.as_str()) {
                    return Err(format!("the logo can't have <{name}> elements"));
                }
                let mut profile = String::new();
                for a in e.attributes() {
                    let a = a.map_err(|e| format!("the logo isn't valid XML: {e}"))?;
                    let key = a.key.local_name().as_ref().to_ascii_lowercase();
                    let value = a
                        .normalized_value(XmlVersion::Implicit1_0)
                        .map_err(|e| format!("the logo isn't valid XML: {e}"))?;
                    if key.starts_with("on") {
                        return Err(format!(
                            "the logo can't have event handlers like {key}=\"…\""
                        ));
                    }
                    if key == "href" && !value.trim_start().starts_with('#') {
                        return Err("the logo can't link to other files".into());
                    }
                    if reaches_out(&value) {
                        return Err("the logo can't refer to other files or scripts".into());
                    }
                    if depth == 0 && key == "baseprofile" {
                        profile = value.to_ascii_lowercase();
                    }
                }
                if depth == 0 && profile != "tiny-ps" {
                    out.warnings.push(
                        "the logo doesn't say baseProfile=\"tiny-ps\"; most providers want SVG Tiny PS"
                            .into(),
                    );
                }
                if matches!(ev, Event::Start(_)) {
                    in_title = depth == 1 && name == "title";
                    in_style = name == "style";
                    depth += 1;
                }
            }
            Event::End(_) => {
                depth = depth.saturating_sub(1);
                in_title = false;
                in_style = false;
            }
            Event::Text(t) => {
                let text = t.xml10_content();
                if in_style && reaches_out(&text) {
                    return Err("the logo's styles can't refer to other files".into());
                }
                if in_title && !text.trim().is_empty() {
                    title = true;
                }
            }
            Event::CData(t) => {
                if in_style && reaches_out(&t.xml10_content()) {
                    return Err("the logo's styles can't refer to other files".into());
                }
            }
            Event::DocType(_) => return Err("the logo can't have a DOCTYPE".into()),
            Event::PI(_) => return Err("the logo can't have processing instructions".into()),
            Event::Eof => break,
            _ => {}
        }
    }
    if !root_done || depth != 0 {
        return Err("the file isn't a complete SVG image".into());
    }
    if !title {
        return Err("the logo needs a <title> with the brand's name, as BIMI asks".into());
    }
    Ok(out)
}

fn local_domain(ctx: &WebContext, m: &Manager, name: &str) -> ApiResult<String> {
    let name = name.trim().to_lowercase();
    m.check_domain(&name, "domain")?;
    if !ctx.store.is_local_domain(&name)? {
        return Err(ApiError::not_found("domain"));
    }
    Ok(name)
}

/// The record for a domain's settings, if it can be published.
pub fn record_for(ctx: &WebContext, domain: &str, b: &Bimi) -> Option<(String, String)> {
    bimi_logo_url(b, &ctx.public_url, domain).map(|logo| (logo, b.vmc_url.clone()))
}

fn settings_json(ctx: &WebContext, domain: &str, b: Option<&Bimi>) -> Value {
    let Some(b) = b else {
        return json!({ "domain": domain, "logo": null, "logo_url": null, "vmc_url": "", "record": null });
    };
    let record = record_for(ctx, domain, b).map(|(logo, vmc)| {
        let r = bimi_record(domain, &logo, &vmc);
        json!({ "kind": r.kind, "name": r.name, "content": r.content })
    });
    json!({
        "domain": domain,
        "logo": if b.svg.is_some() { "uploaded" } else { "url" },
        "logo_url": bimi_logo_url(b, &ctx.public_url, domain),
        "svg_size": b.svg.as_ref().map(String::len),
        "vmc_url": b.vmc_url,
        "updated_at": b.updated_at,
        "record": record,
    })
}

/// A domain's BIMI logo and certificate, and the record to publish.
pub async fn get_settings(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let name = local_domain(&ctx, &m, &name)?;
    let b = ctx.store.bimi(&name)?;
    Ok(Json(settings_json(&ctx, &name, b.as_ref())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsBody {
    /// A new logo to upload, as SVG text.
    logo_svg: Option<String>,
    /// Or the address of a logo elsewhere.
    logo_url: Option<String>,
    /// The certificate's address; empty for none, left out to keep it.
    vmc_url: Option<String>,
}

/// Sets the logo (uploaded or elsewhere) and the certificate. What's
/// left out stays.
pub async fn set_settings(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(name): Path<String>,
    Json(body): Json<SettingsBody>,
) -> ApiResult<Json<Value>> {
    let name = local_domain(&ctx, &m, &name)?;
    let mut b = ctx.store.bimi(&name)?.unwrap_or_default();
    let mut warnings = Vec::new();
    let svg = body.logo_svg.filter(|s| !s.trim().is_empty());
    let url = body
        .logo_url
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty());
    match (svg, url) {
        (Some(_), Some(_)) => {
            return Err(ApiError::bad_request(
                "give an uploaded logo or a logo address, not both",
            ));
        }
        (Some(svg), None) => {
            warnings = check_svg(&svg).map_err(ApiError::bad_request)?.warnings;
            b.svg = Some(svg);
            b.logo_url.clear();
        }
        (None, Some(url)) => {
            b.svg = None;
            b.logo_url = url;
        }
        (None, None) => {}
    }
    if let Some(v) = body.vmc_url {
        b.vmc_url = v;
    }
    let b = ctx.store.set_bimi(&name, &b)?;
    if b.svg.is_some() && record_for(&ctx, &name, &b).is_none() {
        warnings.push(
            "the panel isn't on an https:// address, so the uploaded logo can't be published"
                .into(),
        );
    }
    m.user.audit(
        &ctx,
        "BIMI logo changed",
        &format!(
            "{name}: {}",
            if b.svg.is_some() {
                "uploaded logo"
            } else {
                b.logo_url.as_str()
            }
        ),
    );
    let mut v = settings_json(&ctx, &name, Some(&b));
    v["warnings"] = json!(warnings);
    Ok(Json(v))
}

/// Removes the domain's logo and certificate.
pub async fn remove(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let name = local_domain(&ctx, &m, &name)?;
    if ctx.store.delete_bimi(&name)? {
        m.user.audit(&ctx, "BIMI logo removed", &name);
    }
    Ok(Json(settings_json(&ctx, &name, None)))
}

/// Serves an uploaded logo to anyone: mail providers fetch it from the
/// address in the BIMI record.
pub async fn logo(State(ctx): State<Arc<WebContext>>, Path(file): Path<String>) -> Response {
    let Some(domain) = file.strip_suffix(".svg") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let svg = match ctx.store.bimi_svg(domain) {
        Ok(Some(svg)) => svg,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return ApiError::from(e).into_response(),
    };
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            // Opened on its own, the file can't run anything; it was
            // checked on upload, this is a second lock.
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; sandbox",
            ),
            (
                header::HeaderName::from_static("cross-origin-resource-policy"),
                "cross-origin",
            ),
        ],
        svg,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGO: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 64 64">
  <title>Example Inc.</title>
  <defs><linearGradient id="g"><stop offset="0" stop-color="#147"/></linearGradient></defs>
  <style>.a { fill: url(#g); }</style>
  <rect class="a" width="64" height="64"/>
  <circle cx="32" cy="32" r="20" fill="#fff"/>
  <use href="#g"/>
</svg>"##;

    #[test]
    fn a_clean_logo_passes() {
        assert_eq!(check_svg(LOGO).unwrap(), SvgCheck::default());
        let plain = LOGO.replace(r#" baseProfile="tiny-ps""#, "");
        assert_eq!(check_svg(&plain).unwrap().warnings.len(), 1);
    }

    #[test]
    fn unsafe_logos_are_refused() {
        let cases = [
            ("<rect ", "<script>alert(1)</script><rect "),
            ("<rect ", "<rect onload=\"alert(1)\" "),
            ("<rect ", "<rect onClick=\"x()\" "),
            ("<rect ", "<foreignObject><p>hi</p></foreignObject><rect "),
            (
                "<rect ",
                "<image href=\"https://evil.example/x.png\"/><rect ",
            ),
            (
                "<rect ",
                "<a href=\"https://evil.example\"><rect/></a><rect ",
            ),
            ("<rect ", "<animate attributeName=\"href\"/><rect "),
            ("<rect ", "<set attributeName=\"fill\" to=\"red\"/><rect "),
            (
                r##"<use href="#g"/>"##,
                r#"<use href="https://evil.example/s.svg#a"/>"#,
            ),
            (
                r##"<use href="#g"/>"##,
                r#"<use xmlns:xlink="http://www.w3.org/1999/xlink" xlink:href="http://evil.example/s.svg"/>"#,
            ),
            ("url(#g)", "url(https://evil.example/f.svg)"),
            ("url(#g)", "url( 'http://evil.example/f')"),
            (".a {", "@import url(#x); .a {"),
            (
                r##"fill="#fff""##,
                r#"fill="url(data:image/png;base64,AAAA)""#,
            ),
            (
                r##"fill="#fff""##,
                r#"style="fill:url(https://evil.example/x)""#,
            ),
            ("<title>Example Inc.</title>", ""),
            (
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
                "<?xml version=\"1.0\"?><!DOCTYPE svg [<!ENTITY x \"y\">]>",
            ),
            ("<rect ", "<?php echo 1 ?><rect "),
        ];
        for (from, to) in cases {
            let bad = LOGO.replacen(from, to, 1);
            assert_ne!(bad, LOGO, "{to}");
            assert!(check_svg(&bad).is_err(), "{to}");
        }
        for bad in [
            "<html><title>x</title></html>",
            "not xml",
            "<svg><title>x</title>",
            "",
            "<svg><title>x</title></svg><svg/>",
        ] {
            assert!(check_svg(bad).is_err(), "{bad}");
        }
        // A title deeper down doesn't count.
        assert!(check_svg("<svg><g><title>x</title></g></svg>").is_err());
        assert!(check_svg("<svg><title> </title></svg>").is_err());
        assert!(check_svg("<svg><title>x</title></svg>").is_ok());
        // Too big, too deep.
        let big = LOGO.replace(
            "<rect ",
            &format!("<!-- {} --><rect ", "x".repeat(MAX_BIMI_SVG)),
        );
        assert!(check_svg(&big).unwrap_err().contains("32 KB"));
        let deep = format!(
            "<svg><title>x</title>{}{}</svg>",
            "<g>".repeat(MAX_DEPTH),
            "</g>".repeat(MAX_DEPTH)
        );
        assert!(check_svg(&deep).is_err());
    }
}

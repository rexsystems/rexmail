//! The panel's pages, built from `web/admin` and put inside the binary.

use axum::{
    http::{HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "$CARGO_MANIFEST_DIR/../../web/admin/dist"]
#[allow_missing = true]
struct Dist;

const NOT_BUILT: &str = "<!doctype html><meta charset=utf-8><title>rexmail</title>\
<p style=\"font-family:system-ui;margin:3rem\">The panel's pages weren't built into this \
binary. Run <code>npm ci &amp;&amp; npm run build</code> in <code>web/admin</code> and \
build rexmail again.</p>";

/// The type to send a file as. Browsers only run a service worker sent
/// as JavaScript and only read a manifest sent as one, so those two are
/// set here rather than guessed.
fn content_type<'a>(path: &str, guessed: &'a str) -> &'a str {
    if path.ends_with(".js") || path.ends_with(".mjs") {
        "text/javascript; charset=utf-8"
    } else if path.ends_with(".webmanifest") {
        "application/manifest+json"
    } else {
        guessed
    }
}

pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if let Some(file) = (!path.is_empty()).then(|| Dist::get(path)).flatten() {
        let mime = content_type(path, file.metadata.mimetype());
        let cache = if path.starts_with("assets/") {
            // Vite puts a hash of the contents in these names.
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        let mut res = (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_str(mime)
                        .unwrap_or(HeaderValue::from_static("application/octet-stream")),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static(cache)),
            ],
            file.data.into_owned(),
        )
            .into_response();
        if path == "sw.js" {
            // The worker looks after every page, not only those under /.
            res.headers_mut()
                .insert("service-worker-allowed", HeaderValue::from_static("/"));
        }
        return res;
    }
    if path.starts_with("assets/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    // Every other address is a page of the app, which finds its way from
    // index.html.
    let html = Dist::get("index.html")
        .map(|f| f.data.into_owned())
        .unwrap_or_else(|| NOT_BUILT.as_bytes().to_vec());
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
        ],
        html,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workers_and_manifests_get_their_types() {
        assert_eq!(
            content_type("sw.js", "application/octet-stream"),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            content_type("manifest.webmanifest", "application/octet-stream"),
            "application/manifest+json"
        );
        assert_eq!(content_type("icon-192.png", "image/png"), "image/png");
    }
}

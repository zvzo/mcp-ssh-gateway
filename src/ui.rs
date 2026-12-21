//! Embedded admin UI assets (HTML/CSS/JS, no external CDN or build step).

use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

pub const INDEX_HTML: &str = include_str!("../ui/index.html");
pub const APP_JS: &str = include_str!("../ui/app.js");
pub const STYLES_CSS: &str = include_str!("../ui/styles.css");
pub const FAVICON_SVG: &str = include_str!("../ui/favicon.svg");

fn asset(content_type: &'static str, body: &'static str, cache: &'static str) -> Response {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(cache));
    (StatusCode::OK, headers, body).into_response()
}

pub async fn index() -> Response {
    asset("text/html; charset=utf-8", INDEX_HTML, "no-cache")
}

pub async fn app_js() -> Response {
    asset("text/javascript; charset=utf-8", APP_JS, "no-cache")
}

pub async fn styles_css() -> Response {
    asset("text/css; charset=utf-8", STYLES_CSS, "no-cache")
}

pub async fn favicon() -> Response {
    asset("image/svg+xml", FAVICON_SVG, "public, max-age=3600")
}

/// Returned for `/` and static assets when the gateway was started with `--no-ui`.
pub async fn disabled_ui() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(CONTENT_TYPE, "application/json; charset=utf-8")],
        r#"{"error":{"code":"ui_disabled","message":"Admin UI is disabled for this gateway (started with --no-ui). The MCP endpoint (/mcp) and REST API (/api/*) remain available."}}"#,
    )
        .into_response()
}

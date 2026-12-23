//! Shared HTTP plumbing used by the admin API, MCP transport, LAN listener and
//! server entry point. Keeping these helpers here lets display/interface
//! modules depend on HTTP utilities without core services depending on axum.

use axum::extract::{ConnectInfo, Request};
use axum::http::header::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
use serde_json::{json, Value};
use std::net::SocketAddr;

/// Extractor for the peer address of the current connection.
///
/// `ConnectInfo<SocketAddr>` is only available when the router is served with
/// `into_make_service_with_connect_info`; this wrapper degrades to `None` in
/// other setups (e.g. unit tests or embedded routers) instead of failing.
pub struct ClientIp(pub Option<String>);

impl<S> axum::extract::FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip().to_string());
        Ok(ClientIp(ip))
    }
}

/// `GET /healthz` liveness probe (shared by the primary and LAN listeners).
pub async fn healthz() -> axum::Json<Value> {
    axum::Json(json!({
        "status": "ok",
        "service": crate::APP_NAME,
        "version": crate::APP_VERSION,
    }))
}

/// Attach conservative security headers to every HTTP response.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
             img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; \
             base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    res
}

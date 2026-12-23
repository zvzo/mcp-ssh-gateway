//! Stateless Streamable HTTP transport for MCP (`/mcp`, `/mcp/ssh`, `/mcp/db`).

use crate::audit::AuditEvent;
use crate::gateway::AppState;
use crate::gateway::McpAuth;
use crate::http::ClientIp;
use crate::netaccess;
use crate::netaccess::IpDenyReason;
use crate::netaccess::LanIpMode;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::AUTHORIZATION;
use axum::http::header::CONTENT_TYPE;
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::HeaderMap;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::Response;
use serde_json::json;
use serde_json::Value;
use std::net::IpAddr;

use super::McpEndpoint;

use super::protocol::{
    dispatch_request, rpc_error_body, INVALID_REQUEST, PARSE_ERROR, UNAUTHORIZED,
};
use super::tools::endpoint_authorized;

/// Router exposing the MCP endpoints (`/mcp`, `/mcp/ssh`, `/mcp/db`).
pub fn router() -> axum::Router<AppState> {
    axum::Router::new()
        .route(
            "/mcp",
            axum::routing::post(mcp_post)
                .get(mcp_get)
                .delete(mcp_delete),
        )
        .route(
            "/mcp/ssh",
            axum::routing::post(mcp_post_ssh)
                .get(mcp_get_ssh)
                .delete(mcp_delete_ssh),
        )
        .route(
            "/mcp/db",
            axum::routing::post(mcp_post_db)
                .get(mcp_get_db)
                .delete(mcp_delete_db),
        )
}

// ---------------------------------------------------------------------------
// Streamable HTTP endpoint (/mcp)
// ---------------------------------------------------------------------------

fn json_response(status: StatusCode, headers: HeaderMap, value: &Value) -> Response {
    let body = serde_json::to_string(value).unwrap_or_else(|_| "{}".into());
    let mut headers = headers;
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    (status, headers, body).into_response()
}

fn audit_mcp_unauthorized(state: &AppState, source_ip: Option<&str>, path: &str, reason: &str) {
    let ev = AuditEvent::new("security", "mcp.unauthorized", "anonymous")
        .level("warn")
        .status("denied")
        .source_ip(source_ip.map(str::to_string))
        .detail(json!({"path": path, "reason": reason}));
    let _ = state.db().insert_audit(&ev);
}

fn audit_mcp_forbidden(
    state: &AppState,
    source_ip: Option<&str>,
    path: &str,
    actor: &str,
    reason: &str,
) {
    let ev = AuditEvent::new("security", "mcp.forbidden", actor)
        .level("warn")
        .status("denied")
        .source_ip(source_ip.map(str::to_string))
        .detail(json!({"path": path, "reason": reason}));
    let _ = state.db().insert_audit(&ev);
}

fn mcp_ip_blocked_response(
    state: &AppState,
    source_ip: Option<&str>,
    endpoint: McpEndpoint,
    reason: IpDenyReason,
) -> Response {
    let ip = source_ip.unwrap_or("").to_string();
    let ev = AuditEvent::new("security", "mcp.ip_blocked", "anonymous")
        .level("warn")
        .status("denied")
        .source_ip(Some(ip.clone()))
        .detail(json!({
            "path": endpoint.label(),
            "ip": ip,
            "reason": reason.as_str(),
        }));
    let _ = state.db().insert_audit(&ev);
    json_response(
        StatusCode::FORBIDDEN,
        HeaderMap::new(),
        &rpc_error_body(
            Value::Null,
            -32003,
            format!(
                "Forbidden: {}（来源 {}，端点 {}）",
                reason.message(),
                ip,
                endpoint.label()
            ),
        ),
    )
}

/// Enforce the LAN access capability and IP allow/deny lists for MCP requests
/// arriving from non-loopback peers. Loopback (and test/embedded calls without
/// peer information) always pass.
fn mcp_lan_gate(
    state: &AppState,
    source_ip: Option<&str>,
    endpoint: McpEndpoint,
) -> Option<Response> {
    let raw = source_ip?;
    let Ok(parsed) = raw.trim().parse::<IpAddr>() else {
        return Some(mcp_ip_blocked_response(
            state,
            source_ip,
            endpoint,
            IpDenyReason::InvalidIp,
        ));
    };
    let ip = netaccess::canonical_ip(parsed);
    if ip.is_loopback() {
        return None;
    }
    if !state.db().lan_access_enabled() {
        return Some(mcp_ip_blocked_response(
            state,
            source_ip,
            endpoint,
            IpDenyReason::LanDisabled,
        ));
    }
    let mode = LanIpMode::from_setting(Some(&state.db().lan_ip_mode_raw()));
    let whitelist = state.db().lan_whitelist();
    let blacklist = state.db().lan_blacklist();
    if let Err(reason) = netaccess::check_ip_policy(mode, &whitelist, &blacklist, ip) {
        return Some(mcp_ip_blocked_response(state, source_ip, endpoint, reason));
    }
    None
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let token = token.trim();
        if !token.is_empty() {
            return Some(token);
        }
    }
    None
}

fn unauthorized_response(
    state: &AppState,
    source_ip: Option<&str>,
    path: &str,
    reason: &str,
) -> Response {
    audit_mcp_unauthorized(state, source_ip, path, reason);
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"ssh-mcp-gateway\""),
    );
    json_response(
        StatusCode::UNAUTHORIZED,
        headers,
        &rpc_error_body(
            Value::Null,
            UNAUTHORIZED,
            "Unauthorized: invalid or missing MCP bearer token",
        ),
    )
}

fn forbidden_response(
    state: &AppState,
    source_ip: Option<&str>,
    endpoint: McpEndpoint,
    actor: &str,
    reason: &str,
) -> Response {
    audit_mcp_forbidden(state, source_ip, endpoint.label(), actor, reason);
    json_response(
        StatusCode::FORBIDDEN,
        HeaderMap::new(),
        &rpc_error_body(
            Value::Null,
            -32003,
            format!("Forbidden: {}（端点 {}）", reason, endpoint.label()),
        ),
    )
}

/// POST /mcp — stateless Streamable HTTP JSON-RPC endpoint (all tools the
/// token's scopes allow).
pub(crate) async fn mcp_post(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp_post_endpoint(state, client_ip, headers, body, McpEndpoint::All).await
}

/// POST /mcp/ssh — SSH-only endpoint (requires the `ssh` scope).
pub(crate) async fn mcp_post_ssh(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp_post_endpoint(state, client_ip, headers, body, McpEndpoint::Ssh).await
}

/// POST /mcp/db — database-only endpoint (requires `db:read` or `db:write`).
pub(crate) async fn mcp_post_db(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp_post_endpoint(state, client_ip, headers, body, McpEndpoint::Db).await
}

async fn mcp_post_endpoint(
    state: AppState,
    client_ip: ClientIp,
    headers: HeaderMap,
    body: Bytes,
    endpoint: McpEndpoint,
) -> Response {
    let source_ip = client_ip.0;
    if let Some(resp) = mcp_lan_gate(&state, source_ip.as_deref(), endpoint) {
        return resp;
    }

    let Some(token) = bearer_token(&headers) else {
        return unauthorized_response(
            &state,
            source_ip.as_deref(),
            endpoint.label(),
            "missing bearer token",
        );
    };
    let auth = match state.authenticate_mcp_token(token, source_ip.as_deref()) {
        Ok(auth) => auth,
        Err(reason) => {
            return unauthorized_response(&state, source_ip.as_deref(), endpoint.label(), reason)
        }
    };
    if !endpoint_authorized(endpoint, &auth) {
        return forbidden_response(
            &state,
            source_ip.as_deref(),
            endpoint,
            &auth.actor,
            "当前令牌的权限范围不允许访问该端点",
        );
    }
    tracing::debug!(token = %auth.token_name, actor = %auth.actor, endpoint = endpoint.label(), "authenticated MCP request");

    if let Some(ct) = headers.get(CONTENT_TYPE) {
        let ct = ct.to_str().unwrap_or("").to_ascii_lowercase();
        if !ct.starts_with("application/json") {
            return json_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                HeaderMap::new(),
                &rpc_error_body(
                    Value::Null,
                    INVALID_REQUEST,
                    "Content-Type must be application/json",
                ),
            );
        }
    }

    let message: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                HeaderMap::new(),
                &rpc_error_body(Value::Null, PARSE_ERROR, format!("Parse error: {e}")),
            );
        }
    };

    if message.is_array() {
        return json_response(
            StatusCode::BAD_REQUEST,
            HeaderMap::new(),
            &rpc_error_body(
                Value::Null,
                INVALID_REQUEST,
                "JSON-RPC batching is not supported; send one request per POST",
            ),
        );
    }

    let Some(obj) = message.as_object() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            HeaderMap::new(),
            &rpc_error_body(
                Value::Null,
                INVALID_REQUEST,
                "Invalid Request: expected a JSON object",
            ),
        );
    };

    let id = obj.get("id").cloned();
    let id_for_error = id.clone().unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return json_response(
            StatusCode::OK,
            HeaderMap::new(),
            &rpc_error_body(
                id_for_error,
                INVALID_REQUEST,
                "Invalid Request: jsonrpc must be \"2.0\"",
            ),
        );
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return json_response(
            StatusCode::OK,
            HeaderMap::new(),
            &rpc_error_body(
                id_for_error,
                INVALID_REQUEST,
                "Invalid Request: method must be a string",
            ),
        );
    };

    // Notifications (no id) are acknowledged with 202 and produce no body.
    if id.is_none() {
        return (StatusCode::ACCEPTED, HeaderMap::new(), String::new()).into_response();
    }
    let id = id.unwrap_or(Value::Null);
    if !(id.is_null() || id.is_string() || id.is_number()) {
        return json_response(
            StatusCode::OK,
            HeaderMap::new(),
            &rpc_error_body(
                Value::Null,
                INVALID_REQUEST,
                "Invalid Request: id must be a string, number or null",
            ),
        );
    }

    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    // Attribute the call to the token's client (e.g. `mcp:Cursor`) so audit
    // records and approval requests show which AI client performed the action.
    let response = match dispatch_request(
        &state,
        &auth,
        endpoint,
        source_ip.as_deref(),
        method,
        &params,
    )
    .await
    {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(e) => rpc_error_body(id, e.code, e.message),
    };
    json_response(StatusCode::OK, HeaderMap::new(), &response)
}

fn require_bearer(
    state: &AppState,
    headers: &HeaderMap,
    source_ip: Option<&str>,
    endpoint: McpEndpoint,
) -> Result<McpAuth, Response> {
    if let Some(resp) = mcp_lan_gate(state, source_ip, endpoint) {
        return Err(resp);
    }
    let Some(token) = bearer_token(headers) else {
        return Err(unauthorized_response(
            state,
            source_ip,
            endpoint.label(),
            "missing bearer token",
        ));
    };
    let auth = state
        .authenticate_mcp_token(token, source_ip)
        .map_err(|reason| unauthorized_response(state, source_ip, endpoint.label(), reason))?;
    if !endpoint_authorized(endpoint, &auth) {
        return Err(forbidden_response(
            state,
            source_ip,
            endpoint,
            &auth.actor,
            "当前令牌的权限范围不允许访问该端点",
        ));
    }
    Ok(auth)
}

async fn mcp_get_endpoint(
    state: AppState,
    client_ip: ClientIp,
    headers: HeaderMap,
    endpoint: McpEndpoint,
) -> Response {
    let source_ip = client_ip.0;
    if let Err(resp) = require_bearer(&state, &headers, source_ip.as_deref(), endpoint) {
        return resp;
    }
    let mut h = HeaderMap::new();
    h.insert(axum::http::header::ALLOW, HeaderValue::from_static("POST"));
    json_response(
        StatusCode::METHOD_NOT_ALLOWED,
        h,
        &rpc_error_body(
            Value::Null,
            INVALID_REQUEST,
            format!(
                "Method Not Allowed: this stateless MCP server does not provide a GET SSE stream; POST JSON-RPC requests to {}",
                endpoint.label()
            ),
        ),
    )
}

async fn mcp_delete_endpoint(
    state: AppState,
    client_ip: ClientIp,
    headers: HeaderMap,
    endpoint: McpEndpoint,
) -> Response {
    let source_ip = client_ip.0;
    if let Err(resp) = require_bearer(&state, &headers, source_ip.as_deref(), endpoint) {
        return resp;
    }
    let mut h = HeaderMap::new();
    h.insert(axum::http::header::ALLOW, HeaderValue::from_static("POST"));
    json_response(
        StatusCode::METHOD_NOT_ALLOWED,
        h,
        &rpc_error_body(
            Value::Null,
            INVALID_REQUEST,
            "Method Not Allowed: sessions are not used; nothing to terminate",
        ),
    )
}

/// GET /mcp (and /mcp/ssh, /mcp/db) — stateless, no standalone SSE stream.
pub(crate) async fn mcp_get(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_get_endpoint(state, client_ip, headers, McpEndpoint::All).await
}

pub(crate) async fn mcp_get_ssh(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_get_endpoint(state, client_ip, headers, McpEndpoint::Ssh).await
}

pub(crate) async fn mcp_get_db(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_get_endpoint(state, client_ip, headers, McpEndpoint::Db).await
}

/// DELETE /mcp (and /mcp/ssh, /mcp/db) — nothing to terminate.
pub(crate) async fn mcp_delete(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_delete_endpoint(state, client_ip, headers, McpEndpoint::All).await
}

pub(crate) async fn mcp_delete_ssh(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_delete_endpoint(state, client_ip, headers, McpEndpoint::Ssh).await
}

pub(crate) async fn mcp_delete_db(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_delete_endpoint(state, client_ip, headers, McpEndpoint::Db).await
}

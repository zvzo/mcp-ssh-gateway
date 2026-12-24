//! Admin REST API: the stable HTTP/JSON contract consumed by the embedded
//! management UI and by any future native or third-party client.
//!
//! Resource handlers live in private submodules; `router()` is the only
//! entry point the HTTP server needs. Handlers stay presentation-only and
//! delegate business logic to `gateway`, `ssh`, `dbconn` and the domain
//! modules, so swapping the client (web UI -> native app) requires no core
//! changes.

use crate::audit::AuditEvent;
use crate::gateway::AppState;
use crate::gateway::TokenMode;
use crate::gateway::SESSION_TTL_SECONDS;
use axum::extract::ConnectInfo;
use axum::extract::FromRequestParts;
use axum::http::header::CACHE_CONTROL;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::routing::get;
use axum::routing::post;
use axum::routing::put;
use axum::Json;
use axum::Router;
use serde_json::json;
use serde_json::Value;
use std::net::SocketAddr;

pub const SESSION_COOKIE: &str = "smg_session";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }

    pub fn bad_gateway(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, "ssh_error", message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        (
            self.status,
            headers,
            Json(json!({"error": {"code": self.code, "message": self.message}})),
        )
            .into_response()
    }
}

type ApiResult<T> = Result<T, ApiError>;

// ---------------------------------------------------------------------------
// Admin session extractor / cookies
// ---------------------------------------------------------------------------

pub struct AdminAuth {
    pub session_id: String,
    pub source_ip: Option<String>,
}

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session_id = cookie_value(&parts.headers, SESSION_COOKIE)
            .ok_or_else(|| ApiError::unauthorized("未登录或会话已过期，请重新登录"))?;
        if !state.session_valid(&session_id) {
            return Err(ApiError::unauthorized("未登录或会话已过期，请重新登录"));
        }
        let source_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip().to_string());
        Ok(Self {
            session_id,
            source_ip,
        })
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(axum::http::header::COOKIE) {
        let Ok(raw) = value.to_str() else { continue };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k.trim() == name {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

fn session_cookie(state: &AppState, session_id: &str) -> String {
    format!(
        "{SESSION_COOKIE}={session_id}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECONDS}{}",
        if state.runtime().cookie_secure { "; Secure" } else { "" }
    )
}

fn clear_cookie(state: &AppState) -> String {
    format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
        if state.runtime().cookie_secure {
            "; Secure"
        } else {
            ""
        }
    )
}

// Audit records carry category/action/level/status/actor/source/detail; a
// struct would only add noise at every call site.
#[allow(clippy::too_many_arguments)]
fn audit_event(
    state: &AppState,
    category: &str,
    action: &str,
    level: &str,
    status: &str,
    actor: &str,
    source_ip: Option<&str>,
    detail: Value,
) {
    let ev = AuditEvent::new(category, action, actor)
        .level(level)
        .status(status)
        .source_ip(source_ip.map(str::to_string))
        .detail(detail);
    if let Err(e) = state.db().insert_audit(&ev) {
        tracing::error!("failed to write admin audit log: {e}");
    }
}

fn token_mode_str(state: &AppState) -> &'static str {
    match state.inner.mcp_token_mode {
        TokenMode::Stored => "stored",
        TokenMode::Override => "override",
    }
}

mod approvals;
mod audit;
mod auth;
mod datasources;
mod command_presets;
mod environments;
mod hosts;
mod lan_access;
mod overview;
mod rules;
mod self_update;
mod settings;
mod tokens;

#[cfg(test)]
mod tests;

/// Admin REST API router (`/api/*`). This is the stable client contract used
/// by the embedded web UI and any future native client.
pub fn router() -> Router<AppState> {
    let router: Router<AppState> = Router::new()
        // Auth
        .route("/api/auth/login", post(auth::login))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/auth/me", get(auth::me))
        .route("/api/auth/password", put(auth::change_password))
        // Overview
        .route("/api/overview", get(overview::overview))
        // Environments
        .route(
            "/api/environments",
            get(environments::list_environments).post(environments::create_environment),
        )
        .route(
            "/api/environments/{id}",
            put(environments::update_environment).delete(environments::delete_environment),
        )
        .route(
            "/api/environments/{id}/policy",
            put(environments::update_environment_policy),
        )
        // Hosts
        .route(
            "/api/hosts",
            get(hosts::list_hosts).post(hosts::create_host),
        )
        .route(
            "/api/hosts/{id}",
            get(hosts::get_host)
                .put(hosts::update_host)
                .delete(hosts::delete_host),
        )
        .route("/api/hosts/{id}/connect", post(hosts::connect_host))
        .route("/api/hosts/{id}/disconnect", post(hosts::disconnect_host))
        .route("/api/hosts/{id}/reconnect", post(hosts::reconnect_host))
        .route("/api/hosts/{id}/test", post(hosts::test_host))
        .route("/api/hosts/{id}/exec", post(hosts::quick_exec))
        // Database datasources
        .route(
            "/api/datasources",
            get(datasources::list_datasources).post(datasources::create_datasource),
        )
        .route(
            "/api/datasources/{id}",
            get(datasources::get_datasource)
                .put(datasources::update_datasource)
                .delete(datasources::delete_datasource),
        )
        .route(
            "/api/datasources/test-connection",
            post(datasources::test_datasource_draft),
        )
        .route(
            "/api/datasources/{id}/test",
            post(datasources::test_datasource),
        )
        .route(
            "/api/datasources/{id}/connect",
            post(datasources::connect_datasource),
        )
        .route(
            "/api/datasources/{id}/disconnect",
            post(datasources::disconnect_datasource),
        )
        .route(
            "/api/datasources/{id}/reconnect",
            post(datasources::reconnect_datasource),
        )
        // Rules
        .route("/api/rules", get(rules::list_rules))
        .route("/api/rules/builtin/{id}", put(rules::toggle_builtin_rule))
        .route("/api/rules/sql/{id}", put(rules::toggle_sql_rule))
        .route("/api/rules/sql-test", post(rules::test_sql_rule))
        .route("/api/rules/custom", post(rules::create_custom_rule))
        .route(
            "/api/rules/custom/{id}",
            put(rules::update_custom_rule).delete(rules::delete_custom_rule),
        )
        .route("/api/rules/test", post(rules::test_rule))
        // Approvals
        .route("/api/approvals", get(approvals::list_approvals_api))
        .route("/api/approvals/{id}", get(approvals::get_approval_api))
        .route(
            "/api/approvals/{id}/approve",
            post(approvals::approve_approval_api),
        )
        .route(
            "/api/approvals/{id}/reject",
            post(approvals::reject_approval_api),
        )
        // Audit
        .route("/api/audit", get(audit::list_audit))
        .route("/api/audit/export", get(audit::export_audit))
        .route("/api/audit/prune", post(audit::prune_audit))
        .route("/api/audit/{id}", get(audit::get_audit))
        // Settings
        .route(
            "/api/settings",
            get(settings::get_settings).put(settings::update_settings),
        )
        .route(
            "/api/lan-access",
            get(lan_access::get_lan_access).put(lan_access::update_lan_access),
        )
        // MCP access tokens (one named token per AI client)
        .route(
            "/api/tokens",
            get(tokens::list_tokens).post(tokens::create_token),
        )
        .route(
            "/api/tokens/{id}",
            put(tokens::update_token).delete(tokens::delete_token),
        )
        .route("/api/tokens/{id}/rotate", post(tokens::rotate_token))
        // SSH command allowlist preset library + built-in readonly catalog
        .route(
            "/api/command-presets",
            get(command_presets::list_command_presets)
                .post(command_presets::create_command_preset),
        )
        .route(
            "/api/command-presets/{id}",
            put(command_presets::update_command_preset)
                .delete(command_presets::delete_command_preset),
        )
        // Update check & self-upgrade (GitHub Releases)
        .route("/api/update", get(self_update::get_update))
        .route("/api/update/check", post(self_update::check_update))
        .route("/api/update/install", post(self_update::install_update))
        .route("/api/update/progress", get(self_update::update_progress))
        .route(
            "/api/update/defer-restart",
            post(self_update::defer_restart),
        )
        .route("/api/update/restart", post(self_update::restart_restart))
        .route(
            "/api/update/settings",
            put(self_update::update_update_settings),
        );
    router
}

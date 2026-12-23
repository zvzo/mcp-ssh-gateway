//! Admin REST API: the stable HTTP/JSON contract consumed by the embedded
//! management UI and by any future native or third-party client.
//!
//! Resource handlers live in private submodules; `router()` is the only
//! entry point the HTTP server needs. Handlers stay presentation-only and
//! delegate business logic to `gateway`, `ssh`, `dbconn` and the domain
//! modules, so swapping the client (web UI -> native app) requires no core
//! changes.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Local, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit::{csv_escape, AuditEvent, AuditFilter, AuditLog};
use crate::db::{
    format_iso, new_id, now_iso, HostRow, SETTING_APPROVAL_TIMEOUT_SECS,
    SETTING_AUDIT_RETENTION_DAYS, SETTING_LAN_ACCESS_ENABLED, SETTING_LAN_BLACKLIST,
    SETTING_LAN_IP_MODE, SETTING_LAN_WHITELIST,
};
use crate::dbconn::{DbError, DbErrorKind};
use crate::gateway::{
    approve_approval, create_approval, datasource_view, execute_and_audit,
    expire_due_approvals_once, host_view, list_approvals, list_datasource_views, list_host_views,
    prune_audit_once, refresh_approval, reject_approval, AppState, ApprovalActionError, TokenError,
    TokenMode, TokenUpdate, SESSION_TTL_SECONDS,
};
use crate::models::{
    validate_environment_description, validate_environment_name, ApprovalView, CustomRuleInput,
    DataSourceInput, DataSourceRow, Environment, ExecRequest, HostInput, HostKeyPolicy, HostView,
    ValidatedDataSourceInput, MAX_DATA_SOURCES, MAX_MCP_TOKENS, MAX_OUTPUT_BYTES_LIMIT,
    MIN_OUTPUT_BYTES_LIMIT,
};
use crate::http::ClientIp;
use crate::netaccess::{self, LanIpMode};
use crate::policy;
use crate::sqlguard;
use crate::ssh::SshErrorKind;
use axum::routing::{get, post, put};
use axum::Router;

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
        if state.runtime().cookie_secure { "; Secure" } else { "" }
    )
}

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
mod environments;
mod hosts;
mod lan_access;
mod overview;
mod rules;
mod settings;
mod tokens;
mod self_update;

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
        // Hosts
        .route("/api/hosts", get(hosts::list_hosts).post(hosts::create_host))
        .route(
            "/api/hosts/{id}",
            get(hosts::get_host).put(hosts::update_host).delete(hosts::delete_host),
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
        .route("/api/datasources/test-connection", post(datasources::test_datasource_draft))
        .route("/api/datasources/{id}/test", post(datasources::test_datasource))
        .route("/api/datasources/{id}/connect", post(datasources::connect_datasource))
        .route("/api/datasources/{id}/disconnect", post(datasources::disconnect_datasource))
        .route("/api/datasources/{id}/reconnect", post(datasources::reconnect_datasource))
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
        .route("/api/approvals/{id}/approve", post(approvals::approve_approval_api))
        .route("/api/approvals/{id}/reject", post(approvals::reject_approval_api))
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
        .route("/api/tokens", get(tokens::list_tokens).post(tokens::create_token))
        .route(
            "/api/tokens/{id}",
            put(tokens::update_token).delete(tokens::delete_token),
        )
        .route("/api/tokens/{id}/rotate", post(tokens::rotate_token))
        // Update check & self-upgrade (GitHub Releases)
        .route("/api/update", get(self_update::get_update))
        .route("/api/update/check", post(self_update::check_update))
        .route("/api/update/install", post(self_update::install_update))
        .route("/api/update/progress", get(self_update::update_progress))
        .route("/api/update/defer-restart", post(self_update::defer_restart))
        .route("/api/update/restart", post(self_update::restart_restart))
        .route("/api/update/settings", put(self_update::update_update_settings));
    router
}

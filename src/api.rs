//! Admin REST API used by the embedded management UI.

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
    ClientIp,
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
use crate::netaccess::{self, LanIpMode};
use crate::policy;
use crate::sqlguard;
use crate::update::{self, UpdateError};
use crate::ssh::SshErrorKind;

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

// ---------------------------------------------------------------------------
// Auth endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct LoginInput {
    pub password: String,
}

pub async fn login(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Json(input): Json<LoginInput>,
) -> ApiResult<Response> {
    let source_ip = client_ip.0;
    let throttle_key = source_ip.clone().unwrap_or_else(|| "local".into());
    if state.login_locked(&throttle_key) {
        audit_event(
            &state,
            "auth",
            "login",
            "warn",
            "denied",
            "anonymous",
            source_ip.as_deref(),
            json!({"reason": "too many failed attempts; temporarily locked"}),
        );
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_attempts",
            "登录失败次数过多，请 10 分钟后再试",
        ));
    }
    let password = input.password.trim();
    if password.is_empty() || !state.verify_admin_password(password) {
        state.record_login_failure(&throttle_key);
        audit_event(
            &state,
            "auth",
            "login",
            "warn",
            "denied",
            "anonymous",
            source_ip.as_deref(),
            json!({"reason": "invalid password"}),
        );
        return Err(ApiError::unauthorized("密码错误"));
    }
    state.clear_login_failures(&throttle_key);
    let session_id = state.create_session();
    audit_event(
        &state,
        "auth",
        "login",
        "info",
        "success",
        "admin",
        source_ip.as_deref(),
        json!({"message": "管理员登录成功"}),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&session_cookie(&state, &session_id))
            .map_err(|_| ApiError::internal("构造会话 Cookie 失败"))?,
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, Json(json!({"ok": true, "expires_in": SESSION_TTL_SECONDS}))).into_response())
}

pub async fn logout(State(state): State<AppState>, auth: AdminAuth) -> ApiResult<Response> {
    state.remove_session(&auth.session_id);
    audit_event(
        &state,
        "auth",
        "logout",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({}),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&clear_cookie(&state)).map_err(|_| ApiError::internal("构造 Cookie 失败"))?,
    );
    Ok((headers, Json(json!({"ok": true}))).into_response())
}

pub async fn me(State(_state): State<AppState>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    Ok(Json(json!({"authenticated": true, "role": "admin"})))
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordInput {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<ChangePasswordInput>,
) -> ApiResult<Response> {
    let current_password = input.current_password.trim();
    let new_password = input.new_password.trim();
    if !state.verify_admin_password(current_password) {
        audit_event(
            &state,
            "auth",
            "password.change",
            "warn",
            "denied",
            "admin",
            auth.source_ip.as_deref(),
            json!({"reason": "current password mismatch"}),
        );
        return Err(ApiError::bad_request("当前密码不正确"));
    }
    if let Err(e) = state.set_admin_password(new_password) {
        return Err(ApiError::bad_request(e));
    }
    state.clear_sessions();
    let session_id = state.create_session();
    // Token secrets are stored hashed only, so only the startup override (whose
    // plaintext is in memory) can be written back to the credentials helper.
    state.write_credentials(Some(new_password), state.override_token().as_deref());
    audit_event(
        &state,
        "config",
        "password.changed",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"message": "管理员密码已修改，其他会话已全部失效"}),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&session_cookie(&state, &session_id))
            .map_err(|_| ApiError::internal("构造会话 Cookie 失败"))?,
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, Json(json!({"ok": true}))).into_response())
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

pub async fn overview(State(state): State<AppState>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    let _ = expire_due_approvals_once(&state);
    let envs = state
        .db()
        .list_environments()
        .map_err(|e| ApiError::internal(format!("读取环境失败：{e}")))?;
    let hosts = list_host_views(&state).map_err(ApiError::internal)?;
    let datasources = list_datasource_views(&state).map_err(ApiError::internal)?;
    let envs_with_hosts: Vec<Value> = envs
        .iter()
        .map(|env| {
            let env_hosts: Vec<&HostView> = hosts.iter().filter(|h| h.environment_id == env.id).collect();
            json!({
                "id": env.id,
                "name": env.name,
                "description": env.description,
                "created_at": env.created_at,
                "updated_at": env.updated_at,
                "host_count": env.host_count,
                "datasource_count": env.datasource_count,
                "hosts": env_hosts,
            })
        })
        .collect();

    let count_state = |pred: &dyn Fn(&str) -> bool| hosts.iter().filter(|h| pred(&h.runtime.state)).count();
    let online = count_state(&|s| s == "online" || s == "degraded");
    let degraded = count_state(&|s| s == "degraded");
    let offline = count_state(&|s| s == "offline" || s == "reconnecting");
    let disabled = count_state(&|s| s == "disabled");
    let connecting = count_state(&|s| s == "connecting");
    let disconnected = count_state(&|s| s == "disconnected");

    let count_ds = |pred: &dyn Fn(&str) -> bool| {
        datasources.iter().filter(|d| pred(&d.runtime.state)).count()
    };
    let ds_online = count_ds(&|s| s == "online" || s == "degraded");
    let ds_degraded = count_ds(&|s| s == "degraded");
    let ds_offline = count_ds(&|s| s == "offline" || s == "reconnecting" || s == "connecting");
    let ds_disabled = count_ds(&|s| s == "disabled");

    // "Today" follows the server's local timezone (matching the audit page's
    // local-midnight filter), then converts to UTC for comparison with stored timestamps.
    let midnight = Local::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .and_then(|naive| naive.and_local_timezone(Local).earliest())
        .map(|local| local.with_timezone(&Utc))
        .unwrap_or_else(|| {
            Utc::now()
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .unwrap()
                .and_utc()
        });
    let midnight_iso = format_iso(midnight);
    let exec_stats = state.db().exec_stats_since(&midnight_iso).unwrap_or_default();
    let execs_today = exec_stats.success + exec_stats.failed;
    let events_today = state.db().count_audit_since(&midnight_iso).unwrap_or(0);
    let pending_approvals = state.db().pending_approval_count();

    Ok(Json(json!({
        "stats": {
            "environments": envs.len(),
            "hosts": hosts.len(),
            "online": online,
            "degraded": degraded,
            "offline": offline,
            "disabled": disabled,
            "connecting": connecting,
            "disconnected": disconnected,
            "datasources": datasources.len(),
            "datasources_online": ds_online,
            "datasources_degraded": ds_degraded,
            "datasources_offline": ds_offline,
            "datasources_disabled": ds_disabled,
            "execs_today": execs_today,
            "execs_success_today": exec_stats.success,
            "execs_failed_today": exec_stats.failed,
            "execs_rejected_today": exec_stats.rejected,
            "events_today": events_today,
            "pending_approvals": pending_approvals,
        },
        "environments": envs_with_hosts,
        "datasources": datasources,
    })))
}

// ---------------------------------------------------------------------------
// Environments
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct EnvironmentInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

pub async fn list_environments(State(state): State<AppState>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    let envs = state
        .db()
        .list_environments()
        .map_err(|e| ApiError::internal(format!("读取环境失败：{e}")))?;
    Ok(Json(json!({"environments": envs})))
}

pub async fn create_environment(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<EnvironmentInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let name = validate_environment_name(&input.name).map_err(ApiError::bad_request)?;
    let description = validate_environment_description(input.description.as_deref())
        .map_err(ApiError::bad_request)?;
    let envs = state.db().list_environments().map_err(|e| ApiError::internal(e.to_string()))?;
    if envs.iter().any(|e| e.name.eq_ignore_ascii_case(&name)) {
        return Err(ApiError::conflict(format!("环境名称已存在：{name}")));
    }
    let env = state
        .db()
        .create_environment(&name, description.as_deref())
        .map_err(|e| ApiError::conflict(format!("创建环境失败：{e}")))?;
    audit_event(
        &state,
        "config",
        "environment.created",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"id": env.id, "name": env.name, "description": env.description}),
    );
    Ok((StatusCode::CREATED, Json(json!({"environment": env}))))
}

pub async fn update_environment(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<EnvironmentInput>,
) -> ApiResult<Json<Value>> {
    let Some(existing) = state.db().get_environment(&id).map_err(|e| ApiError::internal(e.to_string()))? else {
        return Err(ApiError::not_found("环境不存在"));
    };
    let name = validate_environment_name(&input.name).map_err(ApiError::bad_request)?;
    let description = validate_environment_description(input.description.as_deref())
        .map_err(ApiError::bad_request)?;
    let envs = state.db().list_environments().map_err(|e| ApiError::internal(e.to_string()))?;
    if envs
        .iter()
        .any(|e| e.id != id && e.name.eq_ignore_ascii_case(&name))
    {
        return Err(ApiError::conflict(format!("环境名称已存在：{name}")));
    }
    let env = state
        .db()
        .update_environment(&id, &name, description.as_deref())
        .map_err(|e| ApiError::conflict(format!("更新环境失败：{e}")))?
        .ok_or_else(|| ApiError::not_found("环境不存在"))?;
    audit_event(
        &state,
        "config",
        "environment.updated",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"id": env.id, "name": env.name, "before": {"name": existing.name, "description": existing.description}}),
    );
    Ok(Json(json!({"environment": env})))
}

pub async fn delete_environment(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let Some(existing) = state.db().get_environment(&id).map_err(|e| ApiError::internal(e.to_string()))? else {
        return Err(ApiError::not_found("环境不存在"));
    };
    if existing.host_count > 0 || existing.datasource_count > 0 {
        return Err(ApiError::conflict(format!(
            "环境 {} 下仍有 {} 台主机、{} 个数据库数据源，请先删除或迁移这些资源",
            existing.name, existing.host_count, existing.datasource_count
        )));
    }
    state
        .db()
        .delete_environment(&id)
        .map_err(|e| ApiError::internal(format!("删除环境失败：{e}")))?;
    audit_event(
        &state,
        "config",
        "environment.deleted",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"id": existing.id, "name": existing.name}),
    );
    Ok(Json(json!({"ok": true})))
}

// ---------------------------------------------------------------------------
// Database datasources (phase 1: config, connection test and keepalive control)
// ---------------------------------------------------------------------------

fn db_error(err: DbError) -> ApiError {
    match err.kind {
        DbErrorKind::Disabled => ApiError::conflict(err.message),
        DbErrorKind::NotFound => ApiError::not_found(err.message),
        DbErrorKind::Config => ApiError::bad_request(err.message),
        DbErrorKind::Connection => ApiError::new(StatusCode::BAD_GATEWAY, "db_error", err.message),
        DbErrorKind::Internal => ApiError::internal(err.message),
    }
}

fn datasource_config_audit(
    state: &AppState,
    action: &str,
    level: &str,
    row: &DataSourceRow,
    source_ip: Option<&str>,
    detail: Value,
) {
    let ev = AuditEvent::new("config", action, "admin")
        .level(level)
        .status("success")
        .source_ip(source_ip.map(str::to_string))
        .datasource(&row.id, &row.name, &row.environment_id, &row.environment_name)
        .detail(detail);
    if let Err(e) = state.db().insert_audit(&ev) {
        tracing::error!("failed to write datasource audit log: {e}");
    }
}

fn build_datasource_row(
    v: &ValidatedDataSourceInput,
    env: &Environment,
    password_enc: Option<String>,
    existing: Option<&DataSourceRow>,
) -> DataSourceRow {
    DataSourceRow {
        id: existing.map(|e| e.id.clone()).unwrap_or_else(new_id),
        environment_id: env.id.clone(),
        environment_name: env.name.clone(),
        name: v.name.clone(),
        db_type: v.db_type.as_str().to_string(),
        host: v.host.clone(),
        port: v.port,
        database_name: v.database_name.clone(),
        username: v.username.clone(),
        password_enc,
        sqlite_path: v.sqlite_path.clone(),
        extra_options: existing
            .map(|e| e.extra_options.clone())
            .unwrap_or_else(|| "{}".into()),
        mode: v.mode.as_str().to_string(),
        max_rows: v.max_rows,
        timeout_seconds: v.timeout_seconds,
        connect_timeout_secs: v.connect_timeout_secs,
        keepalive_enabled: v.keepalive_enabled,
        keepalive_interval_secs: v.keepalive_interval_secs,
        keepalive_max_missed: v.keepalive_max_missed,
        allowed_databases: v.allowed_databases.clone(),
        masked_columns: v.masked_columns.clone(),
        enabled: v.enabled,
        description: v.description.clone(),
        created_at: existing
            .map(|e| e.created_at.clone())
            .unwrap_or_else(now_iso),
        updated_at: now_iso(),
    }
}

pub async fn list_datasources(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    let datasources = list_datasource_views(&state).map_err(ApiError::internal)?;
    Ok(Json(json!({"datasources": datasources})))
}

pub async fn get_datasource(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let row = state
        .db()
        .get_datasource(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("数据源不存在"))?;
    Ok(Json(json!({"datasource": datasource_view(&state, &row)})))
}

pub async fn create_datasource(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<DataSourceInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let v = input.validate().map_err(ApiError::bad_request)?;
    let env = state
        .db()
        .get_environment(&v.environment_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::bad_request("所属环境不存在"))?;
    let existing = state
        .db()
        .list_datasources()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if existing.len() >= MAX_DATA_SOURCES {
        return Err(ApiError::bad_request(format!(
            "最多只能创建 {MAX_DATA_SOURCES} 个数据库数据源"
        )));
    }
    if existing
        .iter()
        .any(|d| d.environment_id == env.id && d.name.eq_ignore_ascii_case(&v.name))
    {
        return Err(ApiError::conflict(format!(
            "环境 {} 中已存在同名数据源：{}",
            env.name, v.name
        )));
    }

    let mut changed_secrets: Vec<&str> = Vec::new();
    let password_enc = match v.password.as_deref() {
        Some(pw) => {
            changed_secrets.push("password");
            Some(
                state
                    .crypto()
                    .encrypt(pw)
                    .map_err(|e| ApiError::internal(format!("加密数据源密码失败：{e}")))?,
            )
        }
        None => None,
    };
    let row = build_datasource_row(&v, &env, password_enc, None);
    state
        .db()
        .insert_datasource(&row)
        .map_err(|e| ApiError::conflict(format!("保存数据源失败：{e}")))?;
    let saved = state
        .db()
        .get_datasource(&row.id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .unwrap_or(row);
    state.db_sources().on_source_created(&saved).await;
    let view = datasource_view(&state, &saved);
    datasource_config_audit(
        &state,
        "datasource.created",
        "info",
        &saved,
        auth.source_ip.as_deref(),
        json!({
            "id": saved.id,
            "name": saved.name,
            "db_type": saved.db_type,
            "environment": saved.environment_name,
            "endpoint": saved.endpoint_label(),
            "mode": saved.mode,
            "keepalive_enabled": saved.keepalive_enabled,
            "keepalive_interval_secs": saved.keepalive_interval_secs,
            "enabled": saved.enabled,
            "secrets_updated": changed_secrets,
            "message": "数据库数据源已创建",
        }),
    );
    Ok((StatusCode::CREATED, Json(json!({"datasource": view}))))
}

pub async fn update_datasource(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<DataSourceInput>,
) -> ApiResult<Json<Value>> {
    let existing = state
        .db()
        .get_datasource(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("数据源不存在"))?;
    let v = input.validate().map_err(ApiError::bad_request)?;
    let env = state
        .db()
        .get_environment(&v.environment_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::bad_request("所属环境不存在"))?;
    let all = state
        .db()
        .list_datasources()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if all
        .iter()
        .any(|d| d.id != id && d.environment_id == env.id && d.name.eq_ignore_ascii_case(&v.name))
    {
        return Err(ApiError::conflict(format!(
            "环境 {} 中已存在同名数据源：{}",
            env.name, v.name
        )));
    }

    let mut changed_secrets: Vec<&str> = Vec::new();
    let password_enc = match v.password.as_deref() {
        Some(pw) => {
            let unchanged = existing
                .password_enc
                .as_ref()
                .and_then(|enc| state.crypto().decrypt(enc).ok())
                .map(|old| old == pw)
                .unwrap_or(false);
            if unchanged {
                existing.password_enc.clone()
            } else {
                changed_secrets.push("password");
                Some(
                    state
                        .crypto()
                        .encrypt(pw)
                        .map_err(|e| ApiError::internal(format!("加密数据源密码失败：{e}")))?,
                )
            }
        }
        None => existing.password_enc.clone(),
    };
    let row = build_datasource_row(&v, &env, password_enc, Some(&existing));
    let updated = state
        .db()
        .update_datasource(&row)
        .map_err(|e| ApiError::conflict(format!("更新数据源失败：{e}")))?;
    if !updated {
        return Err(ApiError::not_found("数据源不存在"));
    }
    let saved = state
        .db()
        .get_datasource(&row.id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::internal("更新后读取数据源失败"))?;
    let connection_pool_reset = state
        .db_sources()
        .on_source_updated(&existing, &saved, "admin")
        .await;
    let view = datasource_view(&state, &saved);
    let message = if connection_pool_reset {
        "数据源配置已更新，连接已按新配置重置"
    } else {
        "数据源配置已更新，现有连接保持不变"
    };
    datasource_config_audit(
        &state,
        "datasource.updated",
        "info",
        &saved,
        auth.source_ip.as_deref(),
        json!({
            "id": saved.id,
            "name": saved.name,
            "db_type": saved.db_type,
            "environment": saved.environment_name,
            "endpoint": saved.endpoint_label(),
            "mode": saved.mode,
            "keepalive_enabled": saved.keepalive_enabled,
            "keepalive_interval_secs": saved.keepalive_interval_secs,
            "enabled": saved.enabled,
            "secrets_updated": changed_secrets,
            "connection_pool_reset": connection_pool_reset,
            "message": message,
        }),
    );
    Ok(Json(json!({
        "datasource": view,
        "connection_pool_reset": connection_pool_reset,
        "message": message,
    })))
}

pub async fn delete_datasource(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let existing = state
        .db()
        .get_datasource(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("数据源不存在"))?;
    state
        .db()
        .delete_datasource(&id)
        .map_err(|e| ApiError::internal(format!("删除数据源失败：{e}")))?;
    state.db_sources().on_source_deleted(&id).await;
    datasource_config_audit(
        &state,
        "datasource.deleted",
        "info",
        &existing,
        auth.source_ip.as_deref(),
        json!({
            "id": existing.id,
            "name": existing.name,
            "db_type": existing.db_type,
            "environment": existing.environment_name,
            "endpoint": existing.endpoint_label(),
            "message": "数据源配置已删除，连接已关闭，相关凭据已从数据库移除",
        }),
    );
    Ok(Json(json!({"ok": true})))
}

pub async fn test_datasource(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let row = state
        .db()
        .get_datasource(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("数据源不存在"))?;
    match state
        .db_sources()
        .test_source(&row, "admin", auth.source_ip.as_deref(), true)
        .await
    {
        Ok(result) => {
            let fresh = state
                .db()
                .get_datasource(&id)
                .ok()
                .flatten()
                .unwrap_or(row);
            Ok(Json(json!({
                "result": result,
                "datasource": datasource_view(&state, &fresh),
            })))
        }
        Err(e) => Err(db_error(e)),
    }
}

/// Test datasource form values before saving (uses the stored secret when editing
/// and the password field is left blank).
pub async fn test_datasource_draft(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(mut body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let existing_id = body
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(obj) = body.as_object_mut() {
        obj.remove("id");
    }
    let input: DataSourceInput = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("请求参数格式不正确：{e}")))?;
    let v = input.validate().map_err(ApiError::bad_request)?;
    let env = state
        .db()
        .get_environment(&v.environment_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::bad_request("所属环境不存在"))?;
    let existing = match &existing_id {
        Some(id) => state
            .db()
            .get_datasource(id)
            .map_err(|e| ApiError::internal(e.to_string()))?,
        None => None,
    };
    let password_enc = match v.password.as_deref() {
        Some(pw) => Some(
            state
                .crypto()
                .encrypt(pw)
                .map_err(|e| ApiError::internal(format!("加密数据源密码失败：{e}")))?,
        ),
        None => existing.as_ref().and_then(|e| e.password_enc.clone()),
    };
    let row = build_datasource_row(&v, &env, password_enc, existing.as_ref());
    match state
        .db_sources()
        .test_source(&row, "admin", auth.source_ip.as_deref(), false)
        .await
    {
        Ok(result) => Ok(Json(json!({"result": result}))),
        Err(e) => Err(db_error(e)),
    }
}

pub async fn connect_datasource(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    match state
        .db_sources()
        .connect_source(&id, false, "admin", auth.source_ip.as_deref())
        .await
    {
        Ok(row) => Ok(Json(json!({"datasource": datasource_view(&state, &row)}))),
        Err(e) => Err(db_error(e)),
    }
}

pub async fn disconnect_datasource(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    match state
        .db_sources()
        .disconnect_source(&id, "admin", auth.source_ip.as_deref())
        .await
    {
        Ok(row) => Ok(Json(json!({"datasource": datasource_view(&state, &row)}))),
        Err(e) => Err(db_error(e)),
    }
}

pub async fn reconnect_datasource(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    match state
        .db_sources()
        .connect_source(&id, true, "admin", auth.source_ip.as_deref())
        .await
    {
        Ok(row) => Ok(Json(json!({"datasource": datasource_view(&state, &row)}))),
        Err(e) => Err(db_error(e)),
    }
}

// ---------------------------------------------------------------------------
// Hosts
// ---------------------------------------------------------------------------

fn validate_private_key(key: &str, passphrase: Option<&str>) -> Result<(), String> {
    match russh::keys::decode_secret_key(key, passphrase) {
        Ok(_) => Ok(()),
        Err(russh::keys::Error::KeyIsEncrypted) => {
            Err("私钥已加密，请填写私钥口令（passphrase）".into())
        }
        Err(e) => Err(format!("无法解析私钥，请检查是否为 OpenSSH/PEM 私钥：{e}")),
    }
}

pub async fn list_hosts(State(state): State<AppState>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    let hosts = list_host_views(&state).map_err(ApiError::internal)?;
    Ok(Json(json!({"hosts": hosts})))
}

pub async fn get_host(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let row = state
        .db()
        .get_host_row(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("主机不存在"))?;
    Ok(Json(json!({"host": host_view(&state, &row)})))
}

pub async fn create_host(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<HostInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let v = input.validate().map_err(ApiError::bad_request)?;
    let env = state
        .db()
        .get_environment(&v.environment_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::bad_request("所属环境不存在"))?;
    let existing_hosts = state.db().list_hosts().map_err(|e| ApiError::internal(e.to_string()))?;
    if existing_hosts
        .iter()
        .any(|h| h.environment_id == env.id && h.name.eq_ignore_ascii_case(&v.name))
    {
        return Err(ApiError::conflict(format!(
            "环境 {} 中已存在同名主机：{}",
            env.name, v.name
        )));
    }

    let mut changed_secrets: Vec<&str> = Vec::new();
    let (password_enc, private_key_enc, passphrase_enc) = match v.auth_type {
        crate::models::AuthType::Password => {
            let pw = v
                .password
                .as_deref()
                .ok_or_else(|| ApiError::bad_request("密码认证需要填写密码"))?;
            changed_secrets.push("password");
            (
                Some(
                    state
                        .crypto()
                        .encrypt(pw)
                        .map_err(|e| ApiError::internal(format!("加密密码失败：{e}")))?,
                ),
                None,
                None,
            )
        }
        crate::models::AuthType::PrivateKey => {
            let key = v
                .private_key
                .as_deref()
                .ok_or_else(|| ApiError::bad_request("私钥认证需要粘贴私钥内容"))?;
            validate_private_key(key, v.passphrase.as_deref()).map_err(ApiError::bad_request)?;
            changed_secrets.push("private_key");
            let pass_enc = match v.passphrase.as_deref() {
                Some(p) => {
                    changed_secrets.push("passphrase");
                    Some(
                        state
                            .crypto()
                            .encrypt(p)
                            .map_err(|e| ApiError::internal(format!("加密私钥口令失败：{e}")))?,
                    )
                }
                None => None,
            };
            (
                None,
                Some(
                    state
                        .crypto()
                        .encrypt(key)
                        .map_err(|e| ApiError::internal(format!("加密私钥失败：{e}")))?,
                ),
                pass_enc,
            )
        }
    };

    if v.host_key_policy == HostKeyPolicy::Strict && v.host_key_fingerprint.is_none() {
        return Err(ApiError::bad_request(
            "strict 策略必须填写主机密钥指纹（SHA256:...）",
        ));
    }

    let now = now_iso();
    let row = HostRow {
        id: new_id(),
        environment_id: env.id.clone(),
        environment_name: env.name.clone(),
        name: v.name.clone(),
        host: v.host.clone(),
        port: v.port,
        username: v.username.clone(),
        auth_type: v.auth_type.as_str().to_string(),
        password_enc,
        private_key_enc,
        passphrase_enc,
        host_key_policy: v.host_key_policy.as_str().to_string(),
        host_key_fingerprint: v.host_key_fingerprint.clone(),
        keepalive_interval_secs: v.keepalive_interval_secs,
        keepalive_max_missed: v.keepalive_max_missed,
        connect_timeout_secs: v.connect_timeout_secs,
        max_sessions: v.max_sessions,
        auto_connect: v.auto_connect,
        enabled: v.enabled,
        description: v.description.clone(),
        created_at: now.clone(),
        updated_at: now,
    };
    state
        .db()
        .insert_host(&row)
        .map_err(|e| ApiError::conflict(format!("保存主机失败：{e}")))?;
    let saved = state
        .db()
        .get_host_row(&row.id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::internal("保存后读取主机失败"))?;

    state.manager().on_host_created(&saved).await;

    let mut detail = json!({
        "id": saved.id,
        "name": saved.name,
        "environment": saved.environment_name,
        "endpoint": format!("{}@{}:{}", saved.username, saved.host, saved.port),
        "auth_type": saved.auth_type,
        "host_key_policy": saved.host_key_policy,
        "host_key_fingerprint": saved.host_key_fingerprint,
        "keepalive_interval_secs": saved.keepalive_interval_secs,
        "keepalive_max_missed": saved.keepalive_max_missed,
        "auto_connect": saved.auto_connect,
        "enabled": saved.enabled,
        "secrets_updated": changed_secrets,
    });
    detail["message"] = json!("已创建主机配置，凭据已加密保存");
    let ev = AuditEvent::new("config", "host.created", "admin")
        .source_ip(auth.source_ip.clone())
        .host(&saved.id, &saved.name, &saved.environment_id, &saved.environment_name)
        .detail(detail);
    let _ = state.db().insert_audit(&ev);

    Ok((StatusCode::CREATED, Json(json!({"host": host_view(&state, &saved)}))))
}

pub async fn update_host(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<HostInput>,
) -> ApiResult<Json<Value>> {
    let existing = state
        .db()
        .get_host_row(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("主机不存在"))?;
    let v = input.validate().map_err(ApiError::bad_request)?;
    let env = state
        .db()
        .get_environment(&v.environment_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::bad_request("所属环境不存在"))?;
    let all_hosts = state.db().list_hosts().map_err(|e| ApiError::internal(e.to_string()))?;
    if all_hosts
        .iter()
        .any(|h| h.id != id && h.environment_id == env.id && h.name.eq_ignore_ascii_case(&v.name))
    {
        return Err(ApiError::conflict(format!(
            "环境 {} 中已存在同名主机：{}",
            env.name, v.name
        )));
    }

    let mut changed_secrets: Vec<&str> = Vec::new();
    let same_auth = existing.auth_type == v.auth_type.as_str();
    let (password_enc, private_key_enc, passphrase_enc) = match v.auth_type {
        crate::models::AuthType::Password => {
            let pw_enc = if let Some(pw) = v.password.as_deref() {
                let unchanged = same_auth
                    && existing
                        .password_enc
                        .as_ref()
                        .and_then(|enc| state.crypto().decrypt(enc).ok())
                        .map(|old| old == pw)
                        .unwrap_or(false);
                if unchanged {
                    existing.password_enc.clone()
                } else {
                    changed_secrets.push("password");
                    Some(
                        state
                            .crypto()
                            .encrypt(pw)
                            .map_err(|e| ApiError::internal(format!("加密密码失败：{e}")))?,
                    )
                }
            } else if same_auth && existing.password_enc.is_some() {
                existing.password_enc.clone()
            } else {
                return Err(ApiError::bad_request(
                    "密码认证需要填写密码（切换认证方式时必须重新填写）",
                ));
            };
            (pw_enc, None, None)
        }
        crate::models::AuthType::PrivateKey => {
            let key_enc = if let Some(key) = v.private_key.as_deref() {
                let unchanged = same_auth
                    && existing
                        .private_key_enc
                        .as_ref()
                        .and_then(|enc| state.crypto().decrypt(enc).ok())
                        .map(|old| old == key)
                        .unwrap_or(false);
                if unchanged {
                    existing.private_key_enc.clone()
                } else {
                    changed_secrets.push("private_key");
                    Some(
                        state
                            .crypto()
                            .encrypt(key)
                            .map_err(|e| ApiError::internal(format!("加密私钥失败：{e}")))?,
                    )
                }
            } else if same_auth && existing.private_key_enc.is_some() {
                existing.private_key_enc.clone()
            } else {
                return Err(ApiError::bad_request(
                    "私钥认证需要粘贴私钥内容（切换认证方式时必须重新填写）",
                ));
            };
            let pass_enc = if let Some(p) = v.passphrase.as_deref() {
                let unchanged = same_auth
                    && existing
                        .passphrase_enc
                        .as_ref()
                        .and_then(|enc| state.crypto().decrypt(enc).ok())
                        .map(|old| old == p)
                        .unwrap_or(false);
                if unchanged {
                    existing.passphrase_enc.clone()
                } else {
                    changed_secrets.push("passphrase");
                    Some(
                        state
                            .crypto()
                            .encrypt(p)
                            .map_err(|e| ApiError::internal(format!("加密私钥口令失败：{e}")))?,
                    )
                }
            } else if v.clear_passphrase {
                changed_secrets.push("passphrase");
                None
            } else if same_auth {
                existing.passphrase_enc.clone()
            } else {
                None
            };
            // Validate the key material that will actually be stored.
            let key_plain = match v.private_key.as_deref() {
                Some(k) => k.to_string(),
                None => state
                    .crypto()
                    .decrypt(key_enc.as_ref().unwrap())
                    .map_err(|_| ApiError::bad_request("无法解密已保存的私钥，请重新粘贴私钥"))?,
            };
            let pass_plain = match v.passphrase.as_deref() {
                Some(p) => Some(p.to_string()),
                None if v.clear_passphrase => None,
                None => pass_enc
                    .as_ref()
                    .and_then(|enc| state.crypto().decrypt(enc).ok()),
            };
            validate_private_key(&key_plain, pass_plain.as_deref()).map_err(ApiError::bad_request)?;
            (None, key_enc, pass_enc)
        }
    };

    let endpoint_changed = existing.host != v.host || existing.port != v.port;
    let fingerprint = if v.fingerprint_supplied {
        v.host_key_fingerprint.clone()
    } else if endpoint_changed {
        if v.host_key_policy == HostKeyPolicy::Strict {
            return Err(ApiError::bad_request(
                "更改主机地址或端口后，strict 策略必须重新填写对应的主机密钥指纹",
            ));
        }
        None
    } else {
        existing.host_key_fingerprint.clone()
    };
    if v.host_key_policy == HostKeyPolicy::Strict && fingerprint.is_none() {
        return Err(ApiError::bad_request(
            "strict 策略必须填写主机密钥指纹（SHA256:...）",
        ));
    }

    let row = HostRow {
        id: existing.id.clone(),
        environment_id: env.id.clone(),
        environment_name: env.name.clone(),
        name: v.name.clone(),
        host: v.host.clone(),
        port: v.port,
        username: v.username.clone(),
        auth_type: v.auth_type.as_str().to_string(),
        password_enc,
        private_key_enc,
        passphrase_enc,
        host_key_policy: v.host_key_policy.as_str().to_string(),
        host_key_fingerprint: fingerprint,
        keepalive_interval_secs: v.keepalive_interval_secs,
        keepalive_max_missed: v.keepalive_max_missed,
        connect_timeout_secs: v.connect_timeout_secs,
        max_sessions: v.max_sessions,
        auto_connect: v.auto_connect,
        enabled: v.enabled,
        description: v.description.clone(),
        created_at: existing.created_at.clone(),
        updated_at: now_iso(),
    };
    let updated = state
        .db()
        .update_host(&row)
        .map_err(|e| ApiError::conflict(format!("更新主机失败：{e}")))?;
    if !updated {
        return Err(ApiError::not_found("主机不存在"));
    }
    let saved = state
        .db()
        .get_host_row(&row.id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::internal("更新后读取主机失败"))?;

    let connection_pool_reset = state
        .manager()
        .on_host_updated(&existing, &saved, "admin")
        .await;
    let message = if connection_pool_reset {
        "主机配置已更新，连接池已按新配置重置"
    } else {
        "主机配置已更新，现有连接保持不变"
    };

    let detail = json!({
        "id": saved.id,
        "name": saved.name,
        "environment": saved.environment_name,
        "endpoint": format!("{}@{}:{}", saved.username, saved.host, saved.port),
        "auth_type": saved.auth_type,
        "host_key_policy": saved.host_key_policy,
        "host_key_fingerprint": saved.host_key_fingerprint,
        "keepalive_interval_secs": saved.keepalive_interval_secs,
        "keepalive_max_missed": saved.keepalive_max_missed,
        "auto_connect": saved.auto_connect,
        "enabled": saved.enabled,
        "secrets_updated": changed_secrets,
        "connection_pool_reset": connection_pool_reset,
        "message": message,
    });
    let ev = AuditEvent::new("config", "host.updated", "admin")
        .source_ip(auth.source_ip.clone())
        .host(&saved.id, &saved.name, &saved.environment_id, &saved.environment_name)
        .detail(detail);
    let _ = state.db().insert_audit(&ev);

    Ok(Json(json!({
        "host": host_view(&state, &saved),
        "connection_pool_reset": connection_pool_reset,
        "message": message,
    })))
}

pub async fn delete_host(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let existing = state
        .db()
        .get_host_row(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("主机不存在"))?;
    state
        .db()
        .delete_host(&id)
        .map_err(|e| ApiError::internal(format!("删除主机失败：{e}")))?;
    state.manager().on_host_deleted(&id).await;
    let ev = AuditEvent::new("config", "host.deleted", "admin")
        .source_ip(auth.source_ip.clone())
        .host(&existing.id, &existing.name, &existing.environment_id, &existing.environment_name)
        .detail(json!({
            "id": existing.id,
            "name": existing.name,
            "endpoint": format!("{}@{}:{}", existing.username, existing.host, existing.port),
            "message": "主机配置已删除，连接已关闭，相关凭据已从数据库移除",
        }));
    let _ = state.db().insert_audit(&ev);
    Ok(Json(json!({"ok": true})))
}

fn host_action_error(state: &AppState, host_id: &str, e: &crate::ssh::SshError) -> ApiError {
    // Read fresh status so the UI can refresh even when an action fails.
    let _ = state.db().get_host_row(host_id);
    match e.kind {
        SshErrorKind::Disabled => ApiError::conflict(e.message.clone()),
        SshErrorKind::NotFound => ApiError::not_found(e.message.clone()),
        SshErrorKind::Config => ApiError::bad_request(e.message.clone()),
        _ => ApiError::bad_gateway(e.message.clone()),
    }
}

pub async fn connect_host(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    match state
        .manager()
        .connect_host(&id, "admin", auth.source_ip.as_deref())
        .await
    {
        Ok(row) => Ok(Json(json!({"host": host_view(&state, &row)}))),
        Err(e) => Err(host_action_error(&state, &id, &e)),
    }
}

pub async fn disconnect_host(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    match state
        .manager()
        .disconnect_host(&id, "admin", auth.source_ip.as_deref())
        .await
    {
        Ok(row) => Ok(Json(json!({"host": host_view(&state, &row)}))),
        Err(e) => Err(host_action_error(&state, &id, &e)),
    }
}

pub async fn reconnect_host(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    match state
        .manager()
        .reconnect_host(&id, "admin", auth.source_ip.as_deref())
        .await
    {
        Ok(row) => Ok(Json(json!({"host": host_view(&state, &row)}))),
        Err(e) => Err(host_action_error(&state, &id, &e)),
    }
}

pub async fn test_host(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let row = state
        .db()
        .get_host_row(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("主机不存在"))?;
    match state
        .manager()
        .test_host(&row, "admin", auth.source_ip.as_deref())
        .await
    {
        Ok(result) => {
            let fresh = state
                .db()
                .get_host_row(&id)
                .ok()
                .flatten()
                .unwrap_or(row);
            Ok(Json(json!({"result": result, "host": host_view(&state, &fresh)})))
        }
        Err(e) => Err(host_action_error(&state, &id, &e)),
    }
}

#[derive(Debug, Deserialize)]
pub struct QuickExecInput {
    pub command: String,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
}

/// Admin console command execution. Applies the same danger rules as MCP:
/// approval rules create an approval request (requester=admin), block rules are denied.
pub async fn quick_exec(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<QuickExecInput>,
) -> ApiResult<Json<Value>> {
    let host = state
        .db()
        .get_host_row(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("主机不存在"))?;
    if !host.enabled {
        return Err(ApiError::conflict("主机已停用，无法执行命令"));
    }
    let command = input.command;
    if command.trim().is_empty() {
        return Err(ApiError::bad_request("命令不能为空"));
    }
    let timeout_secs = input.timeout_secs.unwrap_or(60);
    if !(1..=600).contains(&timeout_secs) {
        return Err(ApiError::bad_request("timeout_secs 必须在 1-600 之间"));
    }
    let max_output_bytes = input.max_output_bytes.unwrap_or(262_144);
    if !(MIN_OUTPUT_BYTES_LIMIT..=MAX_OUTPUT_BYTES_LIMIT).contains(&max_output_bytes) {
        return Err(ApiError::bad_request(format!(
            "max_output_bytes 必须在 {MIN_OUTPUT_BYTES_LIMIT}-{MAX_OUTPUT_BYTES_LIMIT} 之间"
        )));
    }
    let req = ExecRequest {
        command: command.clone(),
        timeout_secs,
        max_output_bytes,
    };

    let matches = policy::evaluate(state.db(), &command).map_err(ApiError::internal)?;
    if !matches.is_empty() {
        let block_rules: Vec<_> = matches
            .iter()
            .filter(|m| m.action == crate::models::RuleAction::Block)
            .collect();
        if !block_rules.is_empty() {
            let names: Vec<String> = block_rules.iter().map(|m| m.rule_name.clone()).collect();
            let ev = AuditEvent::new("policy", "blocked", "admin")
                .level("warn")
                .status("denied")
                .source_ip(auth.source_ip.clone())
                .host(&host.id, &host.name, &host.environment_id, &host.environment_name)
                .command(&command)
                .detail(json!({
                    "outcome": "blocked",
                    "matches": matches,
                    "message": "管理界面快速执行命中直接阻止规则",
                }));
            let _ = state.db().insert_audit(&ev);
            return Err(ApiError::forbidden(format!(
                "命令命中直接阻止规则：{}，无法执行",
                names.join("、")
            )));
        }
        let view = create_approval(
            &state,
            &host,
            &req,
            &matches,
            "admin",
            auth.source_ip.as_deref(),
            Some("来自管理界面「快速执行」，命中危险指令规则，需在审批中心确认"),
        )
        .map_err(ApiError::internal)?;
        return Ok(Json(json!({
            "status": "approval_required",
            "approval": view,
            "matches": matches,
        })));
    }

    match execute_and_audit(
        &state,
        &host,
        &req,
        "admin",
        auth.source_ip.as_deref(),
        json!({"via": "admin_console"}),
    )
    .await
    {
        Ok(outcome) => Ok(Json(json!({
            "status": "executed",
            "outcome": outcome,
        }))),
        Err(e) => Err(host_action_error(&state, &id, &e)),
    }
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

pub async fn list_rules(State(state): State<AppState>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    let catalog = policy::list_catalog(state.db()).map_err(ApiError::internal)?;
    let sql = sqlguard::list_rules(state.db());
    let sql_enabled = sql.iter().filter(|r| r.enabled).count();
    let total_enabled = catalog.total_enabled + sql_enabled;
    let timeout_secs = state.db().approval_timeout_secs();
    Ok(Json(json!({
        "builtin": catalog.builtin,
        "custom": catalog.custom,
        "sql": sql,
        "sql_guardrails": sqlguard::guardrails(),
        "total_enabled": total_enabled,
        "approval_timeout_secs": timeout_secs,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ToggleBuiltinInput {
    pub enabled: bool,
}

pub async fn toggle_builtin_rule(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<ToggleBuiltinInput>,
) -> ApiResult<Json<Value>> {
    let rule = policy::set_builtin_rule_enabled(state.db(), &id, input.enabled)
        .map_err(ApiError::not_found)?;
    audit_event(
        &state,
        "config",
        "rule.builtin_toggled",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"rule_id": rule.id, "rule_name": rule.name, "enabled": rule.enabled}),
    );
    Ok(Json(json!({"rule": rule})))
}

pub async fn toggle_sql_rule(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<ToggleBuiltinInput>,
) -> ApiResult<Json<Value>> {
    let rule = sqlguard::set_rule_enabled(state.db(), &id, input.enabled)
        .map_err(ApiError::not_found)?;
    audit_event(
        &state,
        "config",
        "rule.sql_toggled",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"rule_id": rule.id, "rule_name": rule.name, "enabled": rule.enabled}),
    );
    Ok(Json(json!({"rule": rule})))
}

pub async fn create_custom_rule(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<CustomRuleInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let rule = policy::validate_custom_rule(&input, None).map_err(ApiError::bad_request)?;
    state
        .db()
        .insert_custom_rule(&rule)
        .map_err(|e| ApiError::conflict(format!("保存自定义规则失败：{e}")))?;
    audit_event(
        &state,
        "config",
        "rule.created",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({
            "rule_id": rule.id, "name": rule.name, "match_type": rule.match_type,
            "action": rule.action, "severity": rule.severity, "enabled": rule.enabled,
            "message": "已创建自定义危险指令规则",
        }),
    );
    Ok((StatusCode::CREATED, Json(json!({"rule": rule}))))
}

pub async fn update_custom_rule(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<CustomRuleInput>,
) -> ApiResult<Json<Value>> {
    if state
        .db()
        .get_custom_rule(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .is_none()
    {
        return Err(ApiError::not_found("自定义规则不存在"));
    }
    let rule = policy::validate_custom_rule(&input, Some(id.clone())).map_err(ApiError::bad_request)?;
    let changed = state
        .db()
        .update_custom_rule(&rule)
        .map_err(|e| ApiError::conflict(format!("更新自定义规则失败：{e}")))?;
    if !changed {
        return Err(ApiError::not_found("自定义规则不存在"));
    }
    audit_event(
        &state,
        "config",
        "rule.updated",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({
            "rule_id": rule.id, "name": rule.name, "match_type": rule.match_type,
            "action": rule.action, "severity": rule.severity, "enabled": rule.enabled,
            "message": "已更新自定义危险指令规则",
        }),
    );
    Ok(Json(json!({"rule": rule})))
}

pub async fn delete_custom_rule(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let Some(existing) = state
        .db()
        .get_custom_rule(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
    else {
        return Err(ApiError::not_found("自定义规则不存在"));
    };
    state
        .db()
        .delete_custom_rule(&id)
        .map_err(|e| ApiError::internal(format!("删除自定义规则失败：{e}")))?;
    audit_event(
        &state,
        "config",
        "rule.deleted",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"rule_id": existing.id, "name": existing.name, "message": "已删除自定义危险指令规则"}),
    );
    Ok(Json(json!({"ok": true})))
}

#[derive(Debug, Deserialize)]
pub struct RuleTestInput {
    pub command: String,
}

pub async fn test_rule(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Json(input): Json<RuleTestInput>,
) -> ApiResult<Json<Value>> {
    if input.command.trim().is_empty() {
        return Err(ApiError::bad_request("请输入要检测的命令"));
    }
    let result = policy::test_command(state.db(), &input.command).map_err(ApiError::internal)?;
    Ok(Json(json!(result)))
}

#[derive(Debug, Deserialize)]
pub struct SqlRuleTestInput {
    pub sql: String,
}

pub async fn test_sql_rule(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Json(input): Json<SqlRuleTestInput>,
) -> ApiResult<Json<Value>> {
    if input.sql.trim().is_empty() {
        return Err(ApiError::bad_request("请输入要检测的 SQL"));
    }
    let result = sqlguard::test_sql(state.db(), &input.sql);
    Ok(Json(json!(result)))
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ApprovalQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub async fn list_approvals_api(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Query(query): Query<ApprovalQuery>,
) -> ApiResult<Json<Value>> {
    let page = list_approvals(
        &state,
        query.status.as_deref(),
        query.limit.unwrap_or(30),
        query.offset.unwrap_or(0),
    )
    .map_err(ApiError::internal)?;
    Ok(Json(json!(page)))
}

pub async fn get_approval_api(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<ApprovalView>> {
    let view = refresh_approval(&state, &id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("审批单不存在"))?;
    Ok(Json(view))
}

#[derive(Debug, Default, Deserialize)]
pub struct ApprovalDecisionInput {
    #[serde(default)]
    pub note: Option<String>,
}

fn approval_action_error(err: ApprovalActionError) -> ApiError {
    match err {
        ApprovalActionError::NotFound => ApiError::not_found("审批单不存在"),
        ApprovalActionError::Expired(_) => {
            ApiError::new(StatusCode::CONFLICT, "approval_expired", err.message())
        }
        ApprovalActionError::Conflict(_) => {
            ApiError::new(StatusCode::CONFLICT, "approval_conflict", err.message())
        }
        ApprovalActionError::Internal(m) => ApiError::internal(m),
    }
}

pub async fn approve_approval_api(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<ApprovalDecisionInput>,
) -> ApiResult<Json<ApprovalView>> {
    let view = approve_approval(
        &state,
        &id,
        "admin",
        input.note.as_deref(),
        auth.source_ip.as_deref(),
    )
    .await
    .map_err(approval_action_error)?;
    Ok(Json(view))
}

pub async fn reject_approval_api(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<ApprovalDecisionInput>,
) -> ApiResult<Json<ApprovalView>> {
    let view = reject_approval(
        &state,
        &id,
        "admin",
        input.note.as_deref(),
        auth.source_ip.as_deref(),
    )
    .map_err(approval_action_error)?;
    Ok(Json(view))
}

// ---------------------------------------------------------------------------
// Audit logs
// ---------------------------------------------------------------------------

pub async fn list_audit(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Query(filter): Query<AuditFilter>,
) -> ApiResult<Json<Value>> {
    let page = state
        .db()
        .query_audit(&filter)
        .map_err(|e| ApiError::internal(format!("查询审计日志失败：{e}")))?;
    Ok(Json(json!(page)))
}

pub async fn get_audit(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<AuditLog>> {
    let id_num: i64 = id.parse().map_err(|_| ApiError::bad_request("无效的审计日志 ID"))?;
    let log = state
        .db()
        .get_audit(id_num)
        .map_err(|e| ApiError::internal(format!("读取审计日志失败：{e}")))?
        .ok_or_else(|| ApiError::not_found("审计日志不存在"))?;
    Ok(Json(log))
}

pub async fn export_audit(
    State(state): State<AppState>,
    auth: AdminAuth,
    Query(mut filter): Query<AuditFilter>,
) -> ApiResult<Response> {
    filter.limit = None;
    filter.offset = None;
    let rows = state
        .db()
        .export_audit(&filter, 20_000)
        .map_err(|e| ApiError::internal(format!("导出审计日志失败：{e}")))?;
    let mut csv = String::from("\u{feff}");
    csv.push_str("id,timestamp,level,category,action,actor,source_ip,environment,host,datasource,status,duration_ms,command,exit_code,detail\r\n");
    for log in &rows {
        let fields: Vec<String> = vec![
            log.id.to_string(),
            log.ts.clone(),
            log.level.clone(),
            log.category.clone(),
            log.action.clone(),
            log.actor.clone(),
            log.source_ip.clone().unwrap_or_default(),
            log.environment_name.clone().unwrap_or_default(),
            log.host_name.clone().unwrap_or_default(),
            log.datasource_name.clone().unwrap_or_default(),
            log.status.clone(),
            log.duration_ms.map(|v| v.to_string()).unwrap_or_default(),
            log.command.clone().unwrap_or_default(),
            log.exit_code.map(|v| v.to_string()).unwrap_or_default(),
            log.detail
                .as_ref()
                .map(|d| serde_json::to_string(d).unwrap_or_default())
                .unwrap_or_default(),
        ];
        let line: Vec<String> = fields.iter().map(|f| csv_escape(f)).collect();
        csv.push_str(&line.join(","));
        csv.push_str("\r\n");
    }
    audit_event(
        &state,
        "system",
        "audit.exported",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"rows": rows.len(), "format": "csv", "filter": {
            "category": filter.category, "status": filter.status, "level": filter.level,
            "environment_id": filter.environment_id, "host_id": filter.host_id,
            "q": filter.q, "since": filter.since,
        }}),
    );
    let filename = format!("audit-logs-{}.csv", Utc::now().format("%Y%m%d-%H%M%S"));
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    headers.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .map_err(|_| ApiError::internal("构造下载响应失败"))?,
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, csv).into_response())
}

#[derive(Debug, Deserialize)]
pub struct PruneAuditInput {
    pub days: i64,
}

pub async fn prune_audit(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<PruneAuditInput>,
) -> ApiResult<Json<Value>> {
    if !(1..=3650).contains(&input.days) {
        return Err(ApiError::bad_request("清理天数必须在 1-3650 之间"));
    }
    let deleted = prune_audit_once(&state, input.days, "admin", auth.source_ip.as_deref())
        .map_err(ApiError::internal)?;
    Ok(Json(json!({"deleted": deleted, "days": input.days})))
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

fn settings_json(state: &AppState) -> Value {
    let db = state.db();
    let runtime = state.runtime();
    let now = Utc::now();
    let uptime = (now - state.inner.started_at).num_seconds().max(0);
    json!({
        "base_url": runtime.base_url(),
        "mcp_url": runtime.mcp_url(),
        "ui_enabled": runtime.ui_enabled,
        "version": update::current_version(),
        "data_dir": runtime.data_dir.to_string_lossy(),
        "bind": runtime.bind,
        "started_at": format_iso(state.inner.started_at),
        "uptime_secs": uptime,
        "token_mode": token_mode_str(state),
        "token_rotatable": state.inner.mcp_token_mode == TokenMode::Stored,
        "audit_retention_days": db.audit_retention_days(),
        "approval_timeout_secs": db.approval_timeout_secs(),
        "credentials_file": runtime.data_dir.join(crate::gateway::CREDENTIALS_FILE).to_string_lossy(),
    })
}

pub async fn get_settings(State(state): State<AppState>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    Ok(Json(settings_json(&state)))
}

#[derive(Debug, Deserialize)]
pub struct UpdateSettingsInput {
    #[serde(default)]
    pub audit_retention_days: Option<i64>,
    #[serde(default)]
    pub approval_timeout_secs: Option<u64>,
}

pub async fn update_settings(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<UpdateSettingsInput>,
) -> ApiResult<Json<Value>> {
    if input.audit_retention_days.is_none() && input.approval_timeout_secs.is_none() {
        return Err(ApiError::bad_request("没有需要更新的设置项"));
    }
    let mut changed = serde_json::Map::new();
    if let Some(days) = input.audit_retention_days {
        if !(0..=3650).contains(&days) {
            return Err(ApiError::bad_request(
                "审计日志保留天数必须在 0-3650 之间（0 表示永久保留）",
            ));
        }
        state
            .db()
            .set_setting(SETTING_AUDIT_RETENTION_DAYS, &days.to_string())
            .map_err(|e| ApiError::internal(format!("保存设置失败：{e}")))?;
        changed.insert("audit_retention_days".into(), json!(days));
    }
    if let Some(secs) = input.approval_timeout_secs {
        if !(30..=3600).contains(&secs) {
            return Err(ApiError::bad_request("审批超时时间必须在 30-3600 秒之间"));
        }
        state
            .db()
            .set_setting(SETTING_APPROVAL_TIMEOUT_SECS, &secs.to_string())
            .map_err(|e| ApiError::internal(format!("保存设置失败：{e}")))?;
        changed.insert("approval_timeout_secs".into(), json!(secs));
    }
    audit_event(
        &state,
        "config",
        "settings.updated",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"changed": changed, "message": "系统设置已更新"}),
    );
    Ok(Json(settings_json(&state)))
}

// ---------------------------------------------------------------------------
// LAN MCP access & IP controls
// ---------------------------------------------------------------------------

fn lan_access_json(state: &AppState) -> Value {
    let db = state.db();
    let runtime = state.runtime();
    let bind_addr = runtime.bind.parse::<SocketAddr>().ok();
    let primary_loopback_only = bind_addr.map(|a| a.ip().is_loopback()).unwrap_or(false);
    let port = bind_addr.map(|a| a.port()).unwrap_or(0);
    let listener = state.lan_listener_status();
    let mode = LanIpMode::from_setting(Some(&db.lan_ip_mode_raw()));
    let addresses: Vec<Value> = netaccess::local_ipv4_addresses()
        .into_iter()
        .map(|addr| {
            let base = format!("http://{}:{}", addr.ip, port);
            json!({
                "interface": addr.interface,
                "ip": addr.ip.to_string(),
                "private": addr.private,
                "urls": {
                    "all": format!("{base}/mcp"),
                    "ssh": format!("{base}/mcp/ssh"),
                    "db": format!("{base}/mcp/db"),
                }
            })
        })
        .collect();
    json!({
        "enabled": db.lan_access_enabled(),
        "mode": mode.as_str(),
        "whitelist": db.lan_whitelist(),
        "blacklist": db.lan_blacklist(),
        "primary_bind": runtime.bind,
        "primary_loopback_only": primary_loopback_only,
        "port": port,
        "listener": {
            "active": listener.active,
            "bind": listener.bind,
            "error": listener.error,
        },
        "addresses": addresses,
    })
}

pub async fn get_lan_access(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    Ok(Json(lan_access_json(&state)))
}

#[derive(Debug, Deserialize, Default)]
pub struct LanAccessInput {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub whitelist: Option<Vec<String>>,
    #[serde(default)]
    pub blacklist: Option<Vec<String>>,
}

pub async fn update_lan_access(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<LanAccessInput>,
) -> ApiResult<Json<Value>> {
    if input.enabled.is_none()
        && input.mode.is_none()
        && input.whitelist.is_none()
        && input.blacklist.is_none()
    {
        return Err(ApiError::bad_request("没有需要更新的局域网访问设置"));
    }
    let db = state.db();
    let prev_enabled = db.lan_access_enabled();
    let prev_mode = LanIpMode::from_setting(Some(&db.lan_ip_mode_raw()));
    let prev_whitelist = db.lan_whitelist();
    let prev_blacklist = db.lan_blacklist();

    let mode = match input.mode.as_deref() {
        Some(raw) => LanIpMode::parse(raw).ok_or_else(|| {
            ApiError::bad_request("访问控制模式必须为 all、whitelist 或 blacklist")
        })?,
        None => prev_mode,
    };
    let whitelist = match input.whitelist.as_ref() {
        Some(lines) => netaccess::normalize_rule_list(lines)
            .map_err(|e| ApiError::bad_request(format!("白名单规则无效：{e}")))?,
        None => prev_whitelist.clone(),
    };
    let blacklist = match input.blacklist.as_ref() {
        Some(lines) => netaccess::normalize_rule_list(lines)
            .map_err(|e| ApiError::bad_request(format!("黑名单规则无效：{e}")))?,
        None => prev_blacklist.clone(),
    };
    if mode == LanIpMode::Whitelist && whitelist.is_empty() {
        return Err(ApiError::bad_request(
            "白名单模式下至少需要填写一条允许的 IP、网段或范围",
        ));
    }
    let enabled = input.enabled.unwrap_or(prev_enabled);

    let mut changed: Vec<&str> = Vec::new();
    if enabled != prev_enabled {
        changed.push("enabled");
    }
    if mode != prev_mode {
        changed.push("mode");
    }
    if whitelist != prev_whitelist {
        changed.push("whitelist");
    }
    if blacklist != prev_blacklist {
        changed.push("blacklist");
    }

    let save = || -> ApiResult<()> {
        if input.mode.is_some() {
            db.set_setting(SETTING_LAN_IP_MODE, mode.as_str())
                .map_err(|e| ApiError::internal(format!("保存设置失败：{e}")))?;
        }
        if input.whitelist.is_some() {
            let raw = serde_json::to_string(&whitelist)
                .map_err(|e| ApiError::internal(format!("序列化白名单失败：{e}")))?;
            db.set_setting(SETTING_LAN_WHITELIST, &raw)
                .map_err(|e| ApiError::internal(format!("保存设置失败：{e}")))?;
        }
        if input.blacklist.is_some() {
            let raw = serde_json::to_string(&blacklist)
                .map_err(|e| ApiError::internal(format!("序列化黑名单失败：{e}")))?;
            db.set_setting(SETTING_LAN_BLACKLIST, &raw)
                .map_err(|e| ApiError::internal(format!("保存设置失败：{e}")))?;
        }
        if input.enabled.is_some() {
            db.set_setting(SETTING_LAN_ACCESS_ENABLED, if enabled { "true" } else { "false" })
                .map_err(|e| ApiError::internal(format!("保存设置失败：{e}")))?;
        }
        Ok(())
    };
    save()?;

    if let Err(err) = crate::server::reconcile_lan_listener(&state).await {
        if enabled && !prev_enabled {
            // Do not leave the capability persisted as enabled when the LAN
            // listener could not be bound.
            let _ = db.set_setting(
                SETTING_LAN_ACCESS_ENABLED,
                if prev_enabled { "true" } else { "false" },
            );
            let _ = crate::server::reconcile_lan_listener(&state).await;
        }
        audit_event(
            &state,
            "config",
            "lan.updated",
            "warn",
            "error",
            "admin",
            auth.source_ip.as_deref(),
            json!({
                "enabled": enabled,
                "mode": mode.as_str(),
                "error": err,
                "message": "更新局域网访问设置失败",
            }),
        );
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "lan_listen_failed",
            format!("开启局域网 MCP 监听失败：{err}"),
        ));
    }

    let listener = state.lan_listener_status();
    let message = if enabled {
        if listener.active {
            "局域网 MCP 访问已开启"
        } else {
            "局域网 MCP 访问已开启（监听未就绪）"
        }
    } else {
        "局域网 MCP 访问已关闭"
    };
    audit_event(
        &state,
        "config",
        "lan.updated",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({
            "changed": changed,
            "enabled": enabled,
            "mode": mode.as_str(),
            "whitelist_count": whitelist.len(),
            "blacklist_count": blacklist.len(),
            "listener_active": listener.active,
            "listener_bind": listener.bind,
            "message": message,
        }),
    );
    Ok(Json(lan_access_json(&state)))
}

// ---------------------------------------------------------------------------
// Update check & self-upgrade (GitHub Releases)
// ---------------------------------------------------------------------------

fn update_error(err: UpdateError) -> ApiError {
    let user_msg = err.user_message();
    match err {
        UpdateError::BadRequest(_) => ApiError::bad_request(user_msg),
        UpdateError::Upstream(detail) => {
            tracing::warn!("update upstream failure: {detail}");
            ApiError::new(StatusCode::BAD_GATEWAY, "update_failed", user_msg)
        }
        UpdateError::Internal(detail) => {
            tracing::error!("update internal failure: {detail}");
            ApiError::internal(user_msg)
        }
    }
}

pub async fn get_update(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    Ok(Json(update::status_json(&state)))
}

pub async fn check_update(
    State(state): State<AppState>,
    auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    match update::check_for_update(&state, "manual").await {
        Ok(result) => {
            update::audit_manual_check(&state, "admin", auth.source_ip.as_deref(), &result);
            Ok(Json(result))
        }
        Err(err) => {
            tracing::warn!("manual update check failed: {}", err.message());
            let msg = err.user_message();
            update::audit_check_failed(&state, "admin", auth.source_ip.as_deref(), &msg);
            Err(update_error(err))
        }
    }
}

/// Start downloading & installing the update. The request returns immediately
/// and progress is polled via `GET /api/update/progress` (or `/api/update`).
pub async fn install_update(
    State(state): State<AppState>,
    auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    update::start_install(&state, "admin", auth.source_ip.as_deref())
        .await
        .map(Json)
        .map_err(update_error)
}

pub async fn update_progress(_auth: AdminAuth) -> ApiResult<Json<Value>> {
    Ok(Json(serde_json::to_value(update::current_job()).unwrap_or_else(|_| json!({}))))
}

/// Defer the installed update to the next natural service start.
pub async fn defer_restart(
    State(state): State<AppState>,
    auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    update::defer_restart(&state, "admin", auth.source_ip.as_deref())
        .map(Json)
        .map_err(update_error)
}

/// Restart the gateway process now so the installed update takes effect.
pub async fn restart_restart(
    State(state): State<AppState>,
    auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    update::schedule_restart(&state, "admin", auth.source_ip.as_deref())
        .map(Json)
        .map_err(update_error)
}

#[derive(Debug, Deserialize)]
pub struct UpdatePrefsInput {
    #[serde(default)]
    pub auto_check: Option<bool>,
    #[serde(default)]
    pub preview_channel: Option<bool>,
}

pub async fn update_update_settings(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<UpdatePrefsInput>,
) -> ApiResult<Json<Value>> {
    if input.auto_check.is_none() && input.preview_channel.is_none() {
        return Err(update_error(UpdateError::BadRequest(
            "没有需要更新的更新设置".into(),
        )));
    }
    if let Some(auto_check) = input.auto_check {
        update::set_auto_check(&state, auto_check).map_err(update_error)?;
        update::audit_auto_check_toggled(&state, "admin", auth.source_ip.as_deref(), auto_check);
        if auto_check {
            // If no check happened in the last 24h, run one right away.
            update::kick_background_check(&state);
        }
    }
    if let Some(preview_channel) = input.preview_channel {
        update::set_preview(&state, preview_channel).map_err(update_error)?;
        update::audit_preview_toggled(
            &state,
            "admin",
            auth.source_ip.as_deref(),
            preview_channel,
        );
    }
    Ok(Json(update::status_json(&state)))
}

// ---------------------------------------------------------------------------
// MCP access tokens (one named token per AI client)
// ---------------------------------------------------------------------------

fn token_mode_str(state: &AppState) -> &'static str {
    match state.inner.mcp_token_mode {
        TokenMode::Stored => "stored",
        TokenMode::Override => "override",
    }
}

fn token_error(err: TokenError) -> ApiError {
    match err {
        TokenError::BadRequest(m) => ApiError::bad_request(m),
        TokenError::NotFound(m) => ApiError::not_found(m),
        TokenError::Conflict(m) => ApiError::conflict(m),
        TokenError::Internal(m) => ApiError::internal(m),
    }
}

pub async fn list_tokens(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    let tokens = state.list_mcp_tokens();
    Ok(Json(json!({
        "token_mode": token_mode_str(&state),
        "editable": state.inner.mcp_token_mode == TokenMode::Stored,
        "max_tokens": MAX_MCP_TOKENS,
        "tokens": tokens,
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateTokenInput {
    pub name: String,
    #[serde(default)]
    pub note: Option<String>,
    /// Days until expiry; omitted or 0 means the token never expires.
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    /// Capability scopes (`ssh`, `db:read`, `db:write`); omitted grants all.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
}

pub async fn create_token(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<CreateTokenInput>,
) -> ApiResult<Json<Value>> {
    let (token, view) = state
        .create_mcp_token_scoped(
            &input.name,
            input.note.as_deref(),
            input.expires_in_days,
            input.scopes.as_deref(),
        )
        .map_err(token_error)?;
    audit_event(
        &state,
        "config",
        "mcp_token.created",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({
            "id": view.id,
            "name": view.name,
            "hint": view.hint,
            "expires_at": view.expires_at,
            "scopes": view.scopes,
            "message": format!("已创建 MCP 令牌「{}」", view.name),
        }),
    );
    Ok(Json(json!({
        "token": token,
        "item": view,
        "message": "令牌已创建，明文只显示这一次，请立即复制保存。",
    })))
}

#[derive(Debug, Deserialize)]
pub struct UpdateTokenInput {
    #[serde(default)]
    pub name: Option<String>,
    /// Empty string clears the note.
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// 0 clears the expiry (never expires); omitted keeps the current value.
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    /// Replacement capability scopes; omitted keeps the current value.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
}

pub async fn update_token(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<UpdateTokenInput>,
) -> ApiResult<Json<Value>> {
    if input.name.is_none()
        && input.note.is_none()
        && input.enabled.is_none()
        && input.expires_in_days.is_none()
        && input.scopes.is_none()
    {
        return Err(ApiError::bad_request("没有需要更新的令牌字段"));
    }
    let before = state
        .list_mcp_tokens()
        .into_iter()
        .find(|t| t.id == id);
    let view = state
        .update_mcp_token(
            &id,
            TokenUpdate {
                name: input.name,
                note: input.note,
                enabled: input.enabled,
                expires_in_days: input.expires_in_days,
                scopes: input.scopes,
            },
        )
        .map_err(token_error)?;
    let mut detail = json!({
        "id": view.id,
        "name": view.name,
        "hint": view.hint,
        "enabled": view.enabled,
        "expires_at": view.expires_at,
        "scopes": view.scopes,
    });
    if let Some(before) = before {
        if before.name != view.name {
            detail["before_name"] = json!(before.name);
        }
        if before.enabled != view.enabled {
            detail["before_enabled"] = json!(before.enabled);
        }
        if before.expires_at != view.expires_at {
            detail["before_expires_at"] = json!(before.expires_at);
        }
        if before.scopes != view.scopes {
            detail["before_scopes"] = json!(before.scopes);
        }
    }
    detail["message"] = json!(format!(
        "MCP 令牌「{}」已{}",
        view.name,
        match view.status.as_str() {
            "active" => "更新",
            "disabled" => "停用",
            _ => "更新（已过期）",
        }
    ));
    audit_event(
        &state,
        "config",
        "mcp_token.updated",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        detail,
    );
    Ok(Json(json!({"item": view})))
}

pub async fn rotate_token(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (token, view) = state.rotate_mcp_token(&id).map_err(token_error)?;
    audit_event(
        &state,
        "config",
        "mcp_token.rotated",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({
            "id": view.id,
            "name": view.name,
            "hint": view.hint,
            "message": format!("MCP 令牌「{}」已轮换，旧令牌立即失效", view.name),
        }),
    );
    Ok(Json(json!({
        "token": token,
        "item": view,
        "message": "令牌已轮换，旧令牌立即失效。请立即复制保存，此明文只显示一次。",
    })))
}

pub async fn delete_token(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let view = state.delete_mcp_token(&id).map_err(token_error)?;
    audit_event(
        &state,
        "config",
        "mcp_token.deleted",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({
            "id": view.id,
            "name": view.name,
            "hint": view.hint,
            "message": format!("已删除 MCP 令牌「{}」，使用该令牌的客户端将立即失去访问权限", view.name),
        }),
    );
    Ok(Json(json!({"deleted": view, "message": "令牌已删除，使用该令牌的客户端已无法访问"})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_helpers() {
        assert_eq!(cookie_value(&HeaderMap::new(), SESSION_COOKIE), None);
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_static("foo=bar; smg_session=abc123; other=1"),
        );
        assert_eq!(cookie_value(&headers, SESSION_COOKIE).as_deref(), Some("abc123"));
    }
}

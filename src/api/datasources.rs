//! Database datasource configuration, connectivity and keepalive endpoints.

use crate::audit::AuditEvent;
use crate::db::new_id;
use crate::db::now_iso;
use crate::dbconn::DbError;
use crate::dbconn::DbErrorKind;
use crate::gateway::datasource_view;
use crate::gateway::list_datasource_views;
use crate::gateway::AppState;
use crate::models::DataSourceInput;
use crate::models::DataSourceRow;
use crate::models::Environment;
use crate::models::ValidatedDataSourceInput;
use crate::models::MAX_DATA_SOURCES;
use axum::extract::Path;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde_json::json;
use serde_json::Value;

use super::{AdminAuth, ApiError, ApiResult};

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
        .datasource(
            &row.id,
            &row.name,
            &row.environment_id,
            &row.environment_name,
        )
        .detail(detail);
    if let Err(e) = state.db().insert_audit(&ev) {
        tracing::error!("failed to write datasource audit log: {e}");
    }
}

fn build_datasource_row(
    v: &ValidatedDataSourceInput,
    env: &Environment,
    password_enc: Option<String>,
    lan_password_enc: Option<String>,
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
        lan_enabled: v.lan_enabled,
        lan_port: v.lan_port,
        lan_username: v.lan_username.clone(),
        lan_password_enc,
        lan_pool_size: v.lan_pool_size,
        lan_access_mode: v.lan_access_mode.as_str().to_string(),
        lan_ip_mode: v.lan_ip_mode.as_str().to_string(),
        lan_whitelist: v.lan_whitelist.clone(),
    }
}

/// LAN gateway password is stored separately from both the upstream database
/// password and MCP tokens. Editing a datasource without re-entering the LAN
/// password preserves the stored secret.
fn encrypt_lan_password(
    state: &AppState,
    v: &ValidatedDataSourceInput,
    existing: Option<&DataSourceRow>,
    changed_secrets: &mut Vec<&'static str>,
) -> Result<Option<String>, ApiError> {
    match v.lan_password.as_deref() {
        Some(pw) => {
            let unchanged = existing
                .and_then(|e| e.lan_password_enc.as_deref())
                .and_then(|enc| state.crypto().decrypt(enc).ok())
                .map(|old| old == pw)
                .unwrap_or(false);
            if unchanged {
                Ok(existing.and_then(|e| e.lan_password_enc.clone()))
            } else {
                changed_secrets.push("lan_password");
                state
                    .crypto()
                    .encrypt(pw)
                    .map(Some)
                    .map_err(|e| ApiError::internal(format!("加密局域网网关密码失败：{e}")))
            }
        }
        None => Ok(existing.and_then(|e| e.lan_password_enc.clone())),
    }
}

/// When editing a datasource whose LAN gateway is enabled, an empty LAN
/// password field means "keep the stored one". Populate it from the existing
/// secret before validation so the config remains valid on metadata edits.
fn fill_existing_lan_password(
    state: &AppState,
    input: &mut DataSourceInput,
    existing: Option<&DataSourceRow>,
) {
    let blank = input
        .lan_password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none();
    if !blank {
        return;
    }
    if let Some(enc) = existing.and_then(|e| e.lan_password_enc.as_deref()) {
        if let Ok(pw) = state.crypto().decrypt(enc) {
            input.lan_password = Some(pw);
        }
    }
}

fn check_lan_port_conflict(
    all: &[DataSourceRow],
    exclude_id: Option<&str>,
    candidate: &ValidatedDataSourceInput,
) -> Result<(), ApiError> {
    if !candidate.lan_enabled || candidate.lan_port == 0 {
        return Ok(());
    }
    if let Some(dup) = all.iter().find(|d| {
        exclude_id.map(|id| d.id != id).unwrap_or(true)
            && d.lan_enabled
            && d.lan_port == candidate.lan_port
    }) {
        return Err(ApiError::conflict(format!(
            "局域网网关端口 {} 已被数据源「{}/{}」占用，请改用其他端口",
            candidate.lan_port, dup.environment_name, dup.name
        )));
    }
    Ok(())
}

pub(super) async fn list_datasources(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    let datasources = list_datasource_views(&state).map_err(ApiError::internal)?;
    Ok(Json(json!({"datasources": datasources})))
}

pub(super) async fn get_datasource(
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

pub(super) async fn create_datasource(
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
    check_lan_port_conflict(&existing, None, &v)?;

    let mut changed_secrets: Vec<&'static str> = Vec::new();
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
    let lan_password_enc =
        encrypt_lan_password(&state, &v, None, &mut changed_secrets)?;
    let row = build_datasource_row(&v, &env, password_enc, lan_password_enc, None);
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
    if let Err(e) = state.db_sources().reconcile_lan_listener(&saved).await {
        tracing::warn!(datasource = %saved.name, "failed to start DB LAN listener: {e}");
    }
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
            "lan_enabled": saved.lan_enabled,
            "lan_port": saved.lan_port,
            "lan_access_mode": saved.lan_access_mode,
            "lan_ip_mode": saved.lan_ip_mode,
            "secrets_updated": changed_secrets,
            "message": "数据库数据源已创建",
        }),
    );
    Ok((StatusCode::CREATED, Json(json!({"datasource": view}))))
}

pub(super) async fn update_datasource(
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
    let mut input = input;
    fill_existing_lan_password(&state, &mut input, Some(&existing));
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
    check_lan_port_conflict(&all, Some(&id), &v)?;

    let mut changed_secrets: Vec<&'static str> = Vec::new();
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
    let lan_password_enc =
        encrypt_lan_password(&state, &v, Some(&existing), &mut changed_secrets)?;
    let row = build_datasource_row(
        &v,
        &env,
        password_enc,
        lan_password_enc,
        Some(&existing),
    );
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
    if let Err(e) = state.db_sources().reconcile_lan_listener(&saved).await {
        tracing::warn!(datasource = %saved.name, "failed to reconcile DB LAN listener: {e}");
    }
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
            "lan_enabled": saved.lan_enabled,
            "lan_port": saved.lan_port,
            "lan_access_mode": saved.lan_access_mode,
            "lan_ip_mode": saved.lan_ip_mode,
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

pub(super) async fn delete_datasource(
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

pub(super) async fn test_datasource(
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
            let fresh = state.db().get_datasource(&id).ok().flatten().unwrap_or(row);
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
pub(super) async fn test_datasource_draft(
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
    let mut input: DataSourceInput = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("请求参数格式不正确：{e}")))?;
    let existing = match &existing_id {
        Some(id) => state
            .db()
            .get_datasource(id)
            .map_err(|e| ApiError::internal(e.to_string()))?,
        None => None,
    };
    fill_existing_lan_password(&state, &mut input, existing.as_ref());
    let v = input.validate().map_err(ApiError::bad_request)?;
    let env = state
        .db()
        .get_environment(&v.environment_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::bad_request("所属环境不存在"))?;
    let password_enc = match v.password.as_deref() {
        Some(pw) => Some(
            state
                .crypto()
                .encrypt(pw)
                .map_err(|e| ApiError::internal(format!("加密数据源密码失败：{e}")))?,
        ),
        None => existing.as_ref().and_then(|e| e.password_enc.clone()),
    };
    let mut changed_secrets: Vec<&'static str> = Vec::new();
    let lan_password_enc =
        encrypt_lan_password(&state, &v, existing.as_ref(), &mut changed_secrets)?;
    let row = build_datasource_row(
        &v,
        &env,
        password_enc,
        lan_password_enc,
        existing.as_ref(),
    );
    match state
        .db_sources()
        .test_source(&row, "admin", auth.source_ip.as_deref(), false)
        .await
    {
        Ok(result) => Ok(Json(json!({"result": result}))),
        Err(e) => Err(db_error(e)),
    }
}

pub(super) async fn connect_datasource(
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

pub(super) async fn disconnect_datasource(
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

pub(super) async fn reconnect_datasource(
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

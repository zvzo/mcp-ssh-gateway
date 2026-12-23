//! Audit log query, export and retention endpoints.

use crate::audit::csv_escape;
use crate::audit::AuditFilter;
use crate::audit::AuditLog;
use crate::gateway::prune_audit_once;
use crate::gateway::AppState;
use axum::extract::Path;
use axum::extract::Query;
use axum::extract::State;
use axum::http::header::CACHE_CONTROL;
use axum::http::header::CONTENT_DISPOSITION;
use axum::http::HeaderMap;
use axum::http::HeaderValue;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;

use super::{audit_event, AdminAuth, ApiError, ApiResult};

// ---------------------------------------------------------------------------
// Audit logs
// ---------------------------------------------------------------------------

pub(super) async fn list_audit(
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

pub(super) async fn get_audit(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<AuditLog>> {
    let id_num: i64 = id
        .parse()
        .map_err(|_| ApiError::bad_request("无效的审计日志 ID"))?;
    let log = state
        .db()
        .get_audit(id_num)
        .map_err(|e| ApiError::internal(format!("读取审计日志失败：{e}")))?
        .ok_or_else(|| ApiError::not_found("审计日志不存在"))?;
    Ok(Json(log))
}

pub(super) async fn export_audit(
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
pub(super) struct PruneAuditInput {
    pub days: i64,
}

pub(super) async fn prune_audit(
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

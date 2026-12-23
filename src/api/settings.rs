//! System settings and admin overview settings endpoints.

use crate::db::format_iso;
use crate::db::SETTING_APPROVAL_TIMEOUT_SECS;
use crate::db::SETTING_AUDIT_RETENTION_DAYS;
use crate::gateway::AppState;
use crate::gateway::TokenMode;
use axum::extract::State;
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;

use super::{audit_event, token_mode_str, AdminAuth, ApiError, ApiResult};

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
        "version": crate::APP_VERSION,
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

pub(super) async fn get_settings(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    Ok(Json(settings_json(&state)))
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateSettingsInput {
    #[serde(default)]
    pub audit_retention_days: Option<i64>,
    #[serde(default)]
    pub approval_timeout_secs: Option<u64>,
}

pub(super) async fn update_settings(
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

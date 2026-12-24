//! Dangerous-command rule management and testing endpoints.

use crate::gateway::AppState;
use crate::models::CustomRuleInput;
use crate::policy;
use crate::sqlguard;
use axum::extract::Path;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;

use super::{audit_event, AdminAuth, ApiError, ApiResult};

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

pub(super) async fn list_rules(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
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
        "policy_tiers": catalog.policy_tiers,
        "tier_actions": catalog.tier_actions,
        "non_downgradable_rule_ids": catalog.non_downgradable_rule_ids,
    })))
}

#[derive(Debug, Deserialize)]
pub(super) struct ToggleBuiltinInput {
    pub enabled: bool,
}

pub(super) async fn toggle_builtin_rule(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<ToggleBuiltinInput>,
) -> ApiResult<Json<Value>> {
    if !input.enabled && policy::is_non_downgradable_rule(&id) {
        return Err(ApiError::forbidden(format!("不可禁用安全红线规则：{id}")));
    }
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

pub(super) async fn toggle_sql_rule(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<ToggleBuiltinInput>,
) -> ApiResult<Json<Value>> {
    let rule =
        sqlguard::set_rule_enabled(state.db(), &id, input.enabled).map_err(ApiError::not_found)?;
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

pub(super) async fn create_custom_rule(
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

pub(super) async fn update_custom_rule(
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
    let rule =
        policy::validate_custom_rule(&input, Some(id.clone())).map_err(ApiError::bad_request)?;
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

pub(super) async fn delete_custom_rule(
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
pub(super) struct RuleTestInput {
    pub command: String,
    #[serde(default)]
    pub environment_id: Option<String>,
}

pub(super) async fn test_rule(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Json(input): Json<RuleTestInput>,
) -> ApiResult<Json<Value>> {
    if input.command.trim().is_empty() {
        return Err(ApiError::bad_request("请输入要检测的命令"));
    }
    let environment_id = input
        .environment_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(env_id) = environment_id {
        let exists = state
            .db()
            .get_environment(env_id)
            .map_err(|e| ApiError::internal(e.to_string()))?
            .is_some();
        if !exists {
            return Err(ApiError::bad_request("检测环境不存在"));
        }
    }
    let result = policy::test_command_in_env(state.db(), environment_id, &input.command)
        .map_err(ApiError::internal)?;
    Ok(Json(json!(result)))
}

#[derive(Debug, Deserialize)]
pub(super) struct SqlRuleTestInput {
    pub sql: String,
}

pub(super) async fn test_sql_rule(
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

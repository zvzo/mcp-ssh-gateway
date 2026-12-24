//! Environment CRUD endpoints.

use crate::gateway::AppState;
use crate::models::validate_environment_description;
use crate::models::validate_environment_name;
use crate::models::PolicyTier;
use axum::extract::Path;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;

use super::{audit_event, AdminAuth, ApiError, ApiResult};

// ---------------------------------------------------------------------------
// Environments
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub(super) struct EnvironmentInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Only applied on creation; changes go through the policy endpoint.
    #[serde(default)]
    pub policy_tier: Option<PolicyTier>,
}

pub(super) async fn list_environments(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    let envs = state
        .db()
        .list_environments()
        .map_err(|e| ApiError::internal(format!("读取环境失败：{e}")))?;
    Ok(Json(json!({"environments": envs})))
}

pub(super) async fn create_environment(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<EnvironmentInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let name = validate_environment_name(&input.name).map_err(ApiError::bad_request)?;
    let description = validate_environment_description(input.description.as_deref())
        .map_err(ApiError::bad_request)?;
    let envs = state
        .db()
        .list_environments()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if envs.iter().any(|e| e.name.eq_ignore_ascii_case(&name)) {
        return Err(ApiError::conflict(format!("环境名称已存在：{name}")));
    }
    let policy_tier = input.policy_tier.unwrap_or(PolicyTier::Strict);
    let env = state
        .db()
        .create_environment_with_tier(&name, description.as_deref(), policy_tier)
        .map_err(|e| ApiError::conflict(format!("创建环境失败：{e}")))?;
    audit_event(
        &state,
        "config",
        "environment.created",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"id": env.id, "name": env.name, "description": env.description, "policy_tier": env.policy_tier}),
    );
    Ok((StatusCode::CREATED, Json(json!({"environment": env}))))
}

pub(super) async fn update_environment(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<EnvironmentInput>,
) -> ApiResult<Json<Value>> {
    let Some(existing) = state
        .db()
        .get_environment(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
    else {
        return Err(ApiError::not_found("环境不存在"));
    };
    if let Some(tier) = input.policy_tier {
        if tier != existing.policy_tier {
            return Err(ApiError::bad_request(
                "修改环境策略档位请使用策略档位接口（PUT /api/environments/{id}/policy）",
            ));
        }
    }
    let name = validate_environment_name(&input.name).map_err(ApiError::bad_request)?;
    let description = validate_environment_description(input.description.as_deref())
        .map_err(ApiError::bad_request)?;
    let envs = state
        .db()
        .list_environments()
        .map_err(|e| ApiError::internal(e.to_string()))?;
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

#[derive(Debug, Deserialize)]
pub(super) struct EnvironmentPolicyInput {
    pub policy_tier: PolicyTier,
    #[serde(default)]
    pub confirm: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Change an environment's rule enforcement tier. Downgrading from `strict`
/// requires `confirm: true`; the change is audited with before/after values.
pub(super) async fn update_environment_policy(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<EnvironmentPolicyInput>,
) -> ApiResult<Json<Value>> {
    let Some(existing) = state
        .db()
        .get_environment(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
    else {
        return Err(ApiError::not_found("环境不存在"));
    };
    let reason = input
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(r) = &reason {
        if r.chars().count() > 300 {
            return Err(ApiError::bad_request("变更原因不能超过 300 个字符"));
        }
    }
    let downgrade = input.policy_tier.is_downgrade_from(existing.policy_tier);
    if downgrade && input.confirm != Some(true) {
        return Err(ApiError::bad_request(format!(
            "从「{}」档位下调到「{}」档位需要二次确认（confirm=true）",
            existing.policy_tier.label(),
            input.policy_tier.label()
        )));
    }
    if input.policy_tier != existing.policy_tier {
        state
            .db()
            .update_environment_policy(&id, input.policy_tier)
            .map_err(|e| ApiError::internal(format!("更新环境策略档位失败：{e}")))?
            .ok_or_else(|| ApiError::not_found("环境不存在"))?;
        audit_event(
            &state,
            "config",
            "environment_policy.updated",
            if downgrade { "warn" } else { "info" },
            "success",
            "admin",
            auth.source_ip.as_deref(),
            json!({
                "environment_id": existing.id,
                "environment_name": existing.name,
                "before": existing.policy_tier,
                "after": input.policy_tier,
                "downgrade": downgrade,
                "confirm": input.confirm.unwrap_or(false),
                "reason": reason,
                "message": format!(
                    "环境策略档位由「{}」调整为「{}」",
                    existing.policy_tier.label(),
                    input.policy_tier.label()
                ),
            }),
        );
    }
    let env = state
        .db()
        .get_environment(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("环境不存在"))?;
    Ok(Json(json!({"environment": env})))
}

pub(super) async fn delete_environment(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let Some(existing) = state
        .db()
        .get_environment(&id)
        .map_err(|e| ApiError::internal(e.to_string()))?
    else {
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

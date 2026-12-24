//! MCP access token management endpoints.

use crate::gateway::AppState;
use crate::gateway::TokenError;
use crate::gateway::TokenMode;
use crate::gateway::TokenUpdate;
use crate::models::normalize_token_grants;
use crate::models::CommandMode;
use crate::models::TokenGrantInput;
use crate::models::MAX_MCP_TOKENS;
use axum::extract::Path;
use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;

use super::{audit_event, token_mode_str, AdminAuth, ApiError, ApiResult};

// ---------------------------------------------------------------------------
// MCP access tokens (one named token per AI client)
// ---------------------------------------------------------------------------

fn token_error(err: TokenError) -> ApiError {
    match err {
        TokenError::BadRequest(m) => ApiError::bad_request(m),
        TokenError::NotFound(m) => ApiError::not_found(m),
        TokenError::Conflict(m) => ApiError::conflict(m),
        TokenError::Internal(m) => ApiError::internal(m),
    }
}

pub(super) async fn list_tokens(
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
pub(super) struct CreateTokenInput {
    pub name: String,
    #[serde(default)]
    pub note: Option<String>,
    /// Days until expiry; omitted or 0 means the token never expires.
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    /// Capability scopes (`ssh`, `db:read`, `db:write`); omitted grants all.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// Object-level grants; omitted means no object access (fail-closed).
    #[serde(default)]
    pub grants: Option<Vec<TokenGrantInput>>,
}

pub(super) async fn create_token(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<CreateTokenInput>,
) -> ApiResult<Json<Value>> {
    let grants = normalize_token_grants(input.grants.as_deref()).map_err(ApiError::bad_request)?;
    let (token, view) = state
        .create_mcp_token_with_grants(
            &input.name,
            input.note.as_deref(),
            input.expires_in_days,
            input.scopes.as_deref(),
            Some(&grants),
        )
        .map_err(token_error)?;
    if grants
        .iter()
        .any(|g| g.command_mode == CommandMode::Unrestricted)
    {
        audit_event(
            &state,
            "security",
            "token.grant_unrestricted",
            "warning",
            "success",
            "admin",
            auth.source_ip.as_deref(),
            json!({"token_id": view.id, "name": view.name, "grants": view.grants}),
        );
    }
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
            "grants": view.grants,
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
pub(super) struct UpdateTokenInput {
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
    /// Replacement object-level grants; omitted keeps the current value.
    #[serde(default)]
    pub grants: Option<Vec<TokenGrantInput>>,
}

pub(super) async fn update_token(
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
        && input.grants.is_none()
    {
        return Err(ApiError::bad_request("没有需要更新的令牌字段"));
    }
    let grants = match input.grants.as_deref() {
        Some(raw) => Some(normalize_token_grants(Some(raw)).map_err(ApiError::bad_request)?),
        None => None,
    };
    if let Some(list) = &grants {
        if list
            .iter()
            .any(|g| g.command_mode == CommandMode::Unrestricted)
        {
            audit_event(
                &state,
                "security",
                "token.grant_unrestricted",
                "warning",
                "success",
                "admin",
                auth.source_ip.as_deref(),
                json!({"token_id": id, "grants": list}),
            );
        }
    }
    let before = state.list_mcp_tokens().into_iter().find(|t| t.id == id);
    let view = state
        .update_mcp_token(
            &id,
            TokenUpdate {
                name: input.name,
                note: input.note,
                enabled: input.enabled,
                expires_in_days: input.expires_in_days,
                scopes: input.scopes,
                grants,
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
        "grants": view.grants,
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
        if input.grants.is_some() && before.grants != view.grants {
            detail["before_grants"] = json!(before.grants);
            detail["grants"] = json!(view.grants);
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

pub(super) async fn rotate_token(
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

pub(super) async fn delete_token(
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
    Ok(Json(
        json!({"deleted": view, "message": "令牌已删除，使用该令牌的客户端已无法访问"}),
    ))
}

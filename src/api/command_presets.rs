//! SSH command allowlist preset library endpoints (`/api/command-presets`).
//!
//! Also exposes the built-in read-only command catalog so the management UI
//! can show exactly what `readonly` mode allows; the boundary itself stays in
//! `policy::command_guard` and cannot be widened from the API.

use crate::db::new_id;
use crate::db::now_iso;
use crate::gateway::AppState;
use crate::models::validate_command_preset;
use crate::models::CommandPreset;
use crate::models::CommandPresetInput;
use crate::models::COMMAND_PRESET_CATEGORIES;
use crate::policy;
use axum::extract::Path;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde_json::json;
use serde_json::Value;

use super::audit_event;
use super::AdminAuth;
use super::ApiError;
use super::ApiResult;

fn readonly_catalog() -> Value {
    let subcommands: Vec<Value> = policy::readonly_subcommands()
        .iter()
        .map(|(binary, subs)| json!({"binary": binary, "subcommands": subs}))
        .collect();
    json!({
        "binaries": policy::readonly_binaries(),
        "subcommands": subcommands,
        "sensitive_fragments": policy::sensitive_fragments(),
    })
}

fn categories_json() -> Value {
    Value::Array(
        COMMAND_PRESET_CATEGORIES
            .iter()
            .map(|(id, label)| json!({"id": id, "label": label}))
            .collect(),
    )
}

pub(super) async fn list_command_presets(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    let presets = state
        .db()
        .list_command_presets()
        .map_err(|e| ApiError::internal(format!("读取命令预设失败：{e}")))?;
    Ok(Json(json!({
        "presets": presets,
        "categories": categories_json(),
        "readonly": readonly_catalog(),
    })))
}

pub(super) async fn create_command_preset(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<CommandPresetInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let valid = validate_command_preset(&input).map_err(ApiError::bad_request)?;
    let existing = state
        .db()
        .list_command_presets()
        .map_err(|e| ApiError::internal(format!("读取命令预设失败：{e}")))?;
    if existing
        .iter()
        .any(|p| p.name.trim().eq_ignore_ascii_case(valid.name.trim()))
    {
        return Err(ApiError::conflict(format!(
            "已存在同名命令预设：{}",
            valid.name
        )));
    }
    let now = now_iso();
    let preset = CommandPreset {
        id: new_id(),
        name: valid.name,
        description: valid.description,
        category: valid.category,
        template: valid.template,
        builtin: false,
        enabled: valid.enabled,
        created_at: now.clone(),
        updated_at: now,
    };
    state
        .db()
        .insert_command_preset(&preset)
        .map_err(|e| ApiError::internal(format!("保存命令预设失败：{e}")))?;
    audit_event(
        &state,
        "config",
        "command_preset.created",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({
            "preset_id": preset.id,
            "name": preset.name,
            "category": preset.category,
            "template": preset.template,
            "enabled": preset.enabled,
            "message": format!("已创建命令预设「{}」", preset.name),
        }),
    );
    Ok((StatusCode::CREATED, Json(json!({"preset": preset}))))
}

pub(super) async fn update_command_preset(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<CommandPresetInput>,
) -> ApiResult<Json<Value>> {
    let current = state
        .db()
        .get_command_preset(&id)
        .map_err(|e| ApiError::internal(format!("读取命令预设失败：{e}")))?
        .ok_or_else(|| ApiError::not_found("命令预设不存在"))?;
    let valid = validate_command_preset(&input).map_err(ApiError::bad_request)?;
    let existing = state
        .db()
        .list_command_presets()
        .map_err(|e| ApiError::internal(format!("读取命令预设失败：{e}")))?;
    if existing
        .iter()
        .any(|p| p.id != id && p.name.trim().eq_ignore_ascii_case(valid.name.trim()))
    {
        return Err(ApiError::conflict(format!(
            "已存在同名命令预设：{}",
            valid.name
        )));
    }
    state
        .db()
        .update_command_preset(
            &id,
            &valid.name,
            &valid.description,
            &valid.category,
            &valid.template,
            valid.enabled,
        )
        .map_err(|e| ApiError::internal(format!("更新命令预设失败：{e}")))?;
    let updated = state
        .db()
        .get_command_preset(&id)
        .map_err(|e| ApiError::internal(format!("读取命令预设失败：{e}")))?
        .ok_or_else(|| ApiError::not_found("命令预设不存在"))?;
    let mut detail = json!({
        "preset_id": updated.id,
        "name": updated.name,
        "category": updated.category,
        "template": updated.template,
        "enabled": updated.enabled,
        "message": format!("已更新命令预设「{}」", updated.name),
    });
    if current.template != updated.template {
        detail["before_template"] = json!(current.template);
    }
    if current.enabled != updated.enabled {
        detail["before_enabled"] = json!(current.enabled);
    }
    audit_event(
        &state,
        "config",
        "command_preset.updated",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        detail,
    );
    Ok(Json(json!({"preset": updated})))
}

pub(super) async fn delete_command_preset(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let preset = state
        .db()
        .get_command_preset(&id)
        .map_err(|e| ApiError::internal(format!("读取命令预设失败：{e}")))?
        .ok_or_else(|| ApiError::not_found("命令预设不存在"))?;
    if preset.builtin {
        return Err(ApiError::forbidden(
            "内置命令预设不可删除；可停用、编辑模板，或改为新建自定义预设",
        ));
    }
    state
        .db()
        .delete_command_preset(&id)
        .map_err(|e| ApiError::internal(format!("删除命令预设失败：{e}")))?;
    audit_event(
        &state,
        "config",
        "command_preset.deleted",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({
            "preset_id": preset.id,
            "name": preset.name,
            "template": preset.template,
            "message": format!("已删除命令预设「{}」", preset.name),
        }),
    );
    Ok(Json(
        json!({"deleted": preset, "message": "命令预设已删除（已配置到令牌上的模板不受影响）"}),
    ))
}

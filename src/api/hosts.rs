//! SSH host CRUD, connection control and quick command endpoints.

use crate::audit::AuditEvent;
use crate::db::new_id;
use crate::db::now_iso;
use crate::db::HostRow;
use crate::gateway::audit_policy_alert;
use crate::gateway::create_approval;
use crate::gateway::execute_and_audit;
use crate::gateway::host_view;
use crate::gateway::list_host_views;
use crate::gateway::AppState;
use crate::models::ExecRequest;
use crate::models::HostInput;
use crate::models::HostKeyPolicy;
use crate::models::MAX_OUTPUT_BYTES_LIMIT;
use crate::models::MIN_OUTPUT_BYTES_LIMIT;
use crate::policy;
use crate::ssh::SshErrorKind;
use axum::extract::Path;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;

use super::{AdminAuth, ApiError, ApiResult};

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

pub(super) async fn list_hosts(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    let hosts = list_host_views(&state).map_err(ApiError::internal)?;
    Ok(Json(json!({"hosts": hosts})))
}

pub(super) async fn get_host(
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

pub(super) async fn create_host(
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
    let existing_hosts = state
        .db()
        .list_hosts()
        .map_err(|e| ApiError::internal(e.to_string()))?;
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
        .host(
            &saved.id,
            &saved.name,
            &saved.environment_id,
            &saved.environment_name,
        )
        .detail(detail);
    let _ = state.db().insert_audit(&ev);

    Ok((
        StatusCode::CREATED,
        Json(json!({"host": host_view(&state, &saved)})),
    ))
}

pub(super) async fn update_host(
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
    let all_hosts = state
        .db()
        .list_hosts()
        .map_err(|e| ApiError::internal(e.to_string()))?;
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
            validate_private_key(&key_plain, pass_plain.as_deref())
                .map_err(ApiError::bad_request)?;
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
        .host(
            &saved.id,
            &saved.name,
            &saved.environment_id,
            &saved.environment_name,
        )
        .detail(detail);
    let _ = state.db().insert_audit(&ev);

    Ok(Json(json!({
        "host": host_view(&state, &saved),
        "connection_pool_reset": connection_pool_reset,
        "message": message,
    })))
}

pub(super) async fn delete_host(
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
        .host(
            &existing.id,
            &existing.name,
            &existing.environment_id,
            &existing.environment_name,
        )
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

pub(super) async fn connect_host(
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

pub(super) async fn disconnect_host(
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

pub(super) async fn reconnect_host(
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

pub(super) async fn test_host(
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
            let fresh = state.db().get_host_row(&id).ok().flatten().unwrap_or(row);
            Ok(Json(
                json!({"result": result, "host": host_view(&state, &fresh)}),
            ))
        }
        Err(e) => Err(host_action_error(&state, &id, &e)),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct QuickExecInput {
    pub command: String,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
}

/// Admin console command execution. Applies the same danger rules as MCP:
/// approval rules create an approval request (requester=admin), block rules are denied.
pub(super) async fn quick_exec(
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

    let matches = policy::evaluate_for_env(state.db(), Some(&host.environment_id), &command)
        .map_err(ApiError::internal)?;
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
                .host(
                    &host.id,
                    &host.name,
                    &host.environment_id,
                    &host.environment_name,
                )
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
        let has_approval = matches
            .iter()
            .any(|m| m.action == crate::models::RuleAction::Approval);
        if has_approval {
            let view = create_approval(
                &state,
                &host,
                &req,
                &matches,
                "admin",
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
        // Alert-only matches: record a policy alert and continue execution.
        audit_policy_alert(
            &state,
            &host,
            &command,
            &matches,
            "admin",
            auth.source_ip.as_deref(),
            "admin_console",
        );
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

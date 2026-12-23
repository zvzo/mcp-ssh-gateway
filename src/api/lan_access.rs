//! LAN MCP access and IP allow/deny list endpoints.

use crate::db::SETTING_LAN_ACCESS_ENABLED;
use crate::db::SETTING_LAN_BLACKLIST;
use crate::db::SETTING_LAN_IP_MODE;
use crate::db::SETTING_LAN_WHITELIST;
use crate::gateway::AppState;
use crate::netaccess;
use crate::netaccess::LanIpMode;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;
use std::net::SocketAddr;

use super::{audit_event, AdminAuth, ApiError, ApiResult};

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

pub(super) async fn get_lan_access(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    Ok(Json(lan_access_json(&state)))
}

#[derive(Debug, Deserialize, Default)]
pub(super) struct LanAccessInput {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub whitelist: Option<Vec<String>>,
    #[serde(default)]
    pub blacklist: Option<Vec<String>>,
}

pub(super) async fn update_lan_access(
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
            db.set_setting(
                SETTING_LAN_ACCESS_ENABLED,
                if enabled { "true" } else { "false" },
            )
            .map_err(|e| ApiError::internal(format!("保存设置失败：{e}")))?;
        }
        Ok(())
    };
    save()?;

    if let Err(err) = crate::lan::reconcile_lan_listener(&state).await {
        if enabled && !prev_enabled {
            // Do not leave the capability persisted as enabled when the LAN
            // listener could not be bound.
            let _ = db.set_setting(
                SETTING_LAN_ACCESS_ENABLED,
                if prev_enabled { "true" } else { "false" },
            );
            let _ = crate::lan::reconcile_lan_listener(&state).await;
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

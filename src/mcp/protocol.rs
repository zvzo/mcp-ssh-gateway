//! JSON-RPC protocol primitives, argument validation and request dispatch.

use crate::gateway::AppState;
use crate::gateway::McpAuth;
use serde_json::json;
use serde_json::Value;
use std::time::Instant;

use super::{
    instructions, McpEndpoint, LATEST_PROTOCOL_VERSION, SERVER_NAME, SERVER_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
};

use super::audit::audit_tool_call;
use super::tools::{dispatch_tool, tool_access_denied, tools_json_filtered};

pub(super) const PARSE_ERROR: i64 = -32700;
pub(super) const INVALID_REQUEST: i64 = -32600;
pub(super) const METHOD_NOT_FOUND: i64 = -32601;
pub(super) const INVALID_PARAMS: i64 = -32602;
pub(super) const INTERNAL_ERROR: i64 = -32603;
pub(super) const UNAUTHORIZED: i64 = -32001;

pub(crate) fn rpc_error_body(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message.into()}
    })
}

#[derive(Debug, Clone)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub(crate) fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::new(INVALID_PARAMS, message)
    }
}

pub(crate) fn tool_ok(text: impl Into<String>, structured: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": text.into()}],
        "structuredContent": structured,
        "isError": false
    })
}

pub(crate) fn tool_err(text: impl Into<String>, structured: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": text.into()}],
        "structuredContent": structured,
        "isError": true
    })
}

pub(crate) fn required_string(args: &Value, key: &str) -> Result<String, RpcError> {
    match args.get(key).and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() => Ok(s.to_string()),
        Some(_) => Err(RpcError::invalid(format!("参数 {key} 不能为空"))),
        None => Err(RpcError::invalid(format!("缺少必填参数 {key}"))),
    }
}

pub(crate) fn optional_string(args: &Value, key: &str) -> Result<Option<String>, RpcError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(if s.trim().is_empty() {
            None
        } else {
            Some(s.clone())
        }),
        Some(_) => Err(RpcError::invalid(format!("参数 {key} 必须是字符串"))),
    }
}

pub(crate) fn optional_u64(
    args: &Value,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, RpcError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => match v.as_u64() {
            Some(n) if (min..=max).contains(&n) => Ok(n),
            Some(_) => Err(RpcError::invalid(format!(
                "参数 {key} 必须在 {min}-{max} 之间"
            ))),
            None => Err(RpcError::invalid(format!("参数 {key} 必须是整数"))),
        },
    }
}

/// Dispatch a parsed JSON-RPC request object (not a notification).
pub async fn dispatch_request(
    state: &AppState,
    auth: &McpAuth,
    endpoint: McpEndpoint,
    source_ip: Option<&str>,
    method: &str,
    params: &Value,
) -> Result<Value, RpcError> {
    let actor = auth.actor.as_str();
    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(LATEST_PROTOCOL_VERSION);
            let version = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                LATEST_PROTOCOL_VERSION
            };
            Ok(json!({
                "protocolVersion": version,
                "capabilities": {
                    "tools": {"listChanged": false}
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                    "title": "SSH MCP Gateway"
                },
                "instructions": instructions()
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools_json_filtered(endpoint, &auth.scopes)})),
        "tools/call" => {
            let started = Instant::now();
            let tool_name = match params.get("name").and_then(Value::as_str) {
                Some(n) if !n.trim().is_empty() => n.to_string(),
                _ => {
                    return Err(RpcError::invalid("tools/call 缺少必填参数 name"));
                }
            };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v) if v.is_object() => v.clone(),
                Some(_) => return Err(RpcError::invalid("tools/call 的 arguments 必须是对象")),
            };
            if let Some(msg) = tool_access_denied(endpoint, auth, &tool_name) {
                let value = tool_err(
                    msg.clone(),
                    json!({"status": "forbidden", "executed": false, "error": msg}),
                );
                audit_tool_call(
                    state,
                    actor,
                    source_ip,
                    &tool_name,
                    &args,
                    &Ok(value.clone()),
                    started.elapsed().as_millis() as u64,
                );
                return Ok(value);
            }
            let (result, already_audited) =
                match dispatch_tool(state, actor, source_ip, &tool_name, &args).await {
                    Ok((value, audited)) => (Ok(value), audited),
                    Err(e) => (Err(e), false),
                };
            if !already_audited {
                audit_tool_call(
                    state,
                    actor,
                    source_ip,
                    &tool_name,
                    &args,
                    &result,
                    started.elapsed().as_millis() as u64,
                );
            }
            result
        }
        "notifications/initialized" | "notifications/cancelled" => Ok(json!({})),
        other => Err(RpcError::new(
            METHOD_NOT_FOUND,
            format!("Method not found: {other}"),
        )),
    }
}

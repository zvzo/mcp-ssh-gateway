//! MCP tool-call audit helpers: argument sanitization, summaries and records.

use crate::audit::truncate_chars;
use crate::audit::AuditEvent;
use crate::gateway::AppState;
use serde_json::json;
use serde_json::Value;

use super::protocol::RpcError;
use super::tools::{find_datasource_row, tool_group, ToolGroup};

pub(crate) fn sanitize_arguments(args: &Value) -> Value {
    let mut out = args.clone();
    if let Some(obj) = out.as_object_mut() {
        for (k, v) in obj.iter_mut() {
            let lower = k.to_lowercase();
            if lower.contains("password") || lower.contains("secret") || lower.contains("token") {
                *v = json!("***");
            }
            if lower == "command" {
                if let Some(s) = v.as_str() {
                    *v = json!(truncate_chars(s, 8_000));
                }
            }
            if lower == "justification" {
                if let Some(s) = v.as_str() {
                    *v = json!(truncate_chars(s, 1_000));
                }
            }
            if lower == "sql" {
                if let Some(s) = v.as_str() {
                    *v = json!(truncate_chars(s, 8_000));
                }
            }
        }
    }
    out
}

/// Build a short, human readable description of an MCP tool call so the audit
/// log list shows what the call was about instead of a blank dash.
pub(crate) fn mcp_tool_summary(tool: &str, args: &Value) -> String {
    let get = |key: &str| -> Option<String> {
        match args.get(key) {
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            Some(Value::Number(n)) => Some(n.to_string()),
            Some(Value::Bool(b)) => Some(b.to_string()),
            _ => None,
        }
    };
    let mut parts: Vec<String> = Vec::new();
    if let Some(env) = get("environment") {
        parts.push(format!("environment={env}"));
    }
    if let Some(host) = get("host") {
        parts.push(format!("host={host}"));
    }
    if let Some(cmd) = get("command") {
        parts.push(format!("command={}", truncate_chars(&cmd, 120)));
    }
    if let Some(id) = get("approval_id") {
        parts.push(format!("approval_id={id}"));
    }
    if let Some(ds) = get("datasource") {
        parts.push(format!("datasource={ds}"));
    }
    if let Some(db) = get("database") {
        parts.push(format!("database={db}"));
    }
    if let Some(table) = get("table") {
        parts.push(format!("table={table}"));
    }
    if let Some(schema) = get("schema") {
        parts.push(format!("schema={schema}"));
    }
    if let Some(sql) = get("sql") {
        parts.push(format!("sql={}", truncate_chars(&sql, 120)));
    }
    for key in ["category", "status", "level", "q", "since"] {
        if let Some(v) = get(key) {
            parts.push(format!("{key}={v}"));
        }
    }
    if tool == "list_audit_logs" {
        for key in ["limit", "offset"] {
            if let Some(v) = get(key) {
                parts.push(format!("{key}={v}"));
            }
        }
    }
    if parts.is_empty() {
        match tool {
            "list_environments" => "列出全部环境".to_string(),
            "list_hosts" => "列出全部主机".to_string(),
            "list_audit_logs" => "查询审计日志".to_string(),
            "list_datasources" => "列出全部数据库数据源".to_string(),
            other => other.to_string(),
        }
    } else {
        parts.join(" ")
    }
}

pub(crate) fn audit_tool_call(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    tool: &str,
    args: &Value,
    result: &Result<Value, RpcError>,
    duration_ms: u64,
) {
    let mut detail = json!({
        "tool": tool,
        "arguments": sanitize_arguments(args),
        "duration_ms": duration_ms,
    });
    let (status, level, outcome) = match result {
        Ok(res) => {
            let is_err = res.get("isError").and_then(Value::as_bool).unwrap_or(false);
            let inner = res
                .pointer("/structuredContent/status")
                .and_then(Value::as_str)
                .unwrap_or("");
            match inner {
                "blocked" => {
                    detail["outcome"] = json!("blocked");
                    ("denied", "warn", "blocked")
                }
                "forbidden" => {
                    detail["outcome"] = json!("forbidden");
                    ("denied", "warn", "forbidden")
                }
                "approval_required" => {
                    detail["outcome"] = json!("approval_required");
                    detail["approval_id"] = res
                        .pointer("/structuredContent/approval_id")
                        .cloned()
                        .unwrap_or(Value::Null);
                    ("pending", "warn", "approval_required")
                }
                _ if is_err => {
                    detail["outcome"] = json!(if inner.is_empty() {
                        "tool_error"
                    } else {
                        inner
                    });
                    detail["error"] = res
                        .pointer("/structuredContent/error")
                        .cloned()
                        .unwrap_or(Value::Null);
                    ("error", "warn", "tool_error")
                }
                _ => {
                    detail["outcome"] = json!(if inner.is_empty() { "ok" } else { inner });
                    ("success", "info", "ok")
                }
            }
        }
        Err(e) => {
            detail["outcome"] = json!("invalid_request");
            detail["error"] = json!(e.message);
            ("error", "warn", "invalid_request")
        }
    };
    detail["result"] = json!(outcome);

    // Human readable one-line summary for the audit list / detail drawer.
    let mut summary = mcp_tool_summary(tool, args);
    if let Some(err_text) = detail.get("error").and_then(Value::as_str) {
        if !err_text.is_empty() {
            summary = format!("{summary} · 失败：{}", truncate_chars(err_text, 80));
        }
    }
    detail["summary"] = json!(summary);

    let mut ev = AuditEvent::new("mcp", "tools/call", actor)
        .level(level)
        .status(status)
        .source_ip(source_ip.map(str::to_string))
        .duration_ms(duration_ms);
    // Resolve target host / environment for tools that reference a host, so the
    // "对象" column is filled in (falls back to the requested names).
    let host_arg = args
        .get("host")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let env_arg = args
        .get("environment")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(host_arg) = host_arg {
        match state.db().find_host(host_arg, env_arg) {
            Ok(row) => {
                ev = ev.host(
                    &row.id,
                    &row.name,
                    &row.environment_id,
                    &row.environment_name,
                );
            }
            Err(_) => {
                ev.host_name = Some(host_arg.to_string());
                if let Some(env) = env_arg {
                    ev.environment_name = Some(env.to_string());
                }
            }
        }
    } else if let Some(env) = env_arg {
        ev.environment_name = Some(env.to_string());
    }
    if tool == "ssh_exec" {
        if let Some(cmd) = args.get("command").and_then(Value::as_str) {
            if !cmd.trim().is_empty() {
                ev = ev.command(cmd);
            }
        }
    }
    // Database tools: attribute the audit record to the datasource and store
    // the SQL statement as the command for easy scanning.
    if tool_group(tool) == Some(ToolGroup::Db) {
        if let Some(ds_arg) = args
            .get("datasource")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match find_datasource_row(state, ds_arg, env_arg) {
                Ok(row) => {
                    ev = ev.datasource(
                        &row.id,
                        &row.name,
                        &row.environment_id,
                        &row.environment_name,
                    );
                }
                Err(_) => {
                    ev.datasource_name = Some(ds_arg.to_string());
                }
            }
        }
        if let Some(sql) = args.get("sql").and_then(Value::as_str) {
            if !sql.trim().is_empty() {
                ev = ev.command(sql);
            }
        }
    }
    ev = ev.detail(detail);
    if let Err(e) = state.db().insert_audit(&ev) {
        tracing::error!("failed to write mcp audit log: {e}");
    }
}

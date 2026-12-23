//! MCP tool registry: single source of truth for tool names, endpoint groups,
//! required scopes and dispatch. Add a capability by registering its
//! `ToolSpec`, adding its schema in `schema.rs` and routing it in
//! `dispatch_tool`.

use super::protocol::RpcError;
use super::McpEndpoint;
use crate::gateway::AppState;
use crate::gateway::McpAuth;
use crate::models::SCOPE_DB_READ;
use crate::models::SCOPE_DB_WRITE;
use crate::models::SCOPE_SSH;
use serde_json::Value;

mod db;
mod schema;
mod shared;
mod ssh;

pub(crate) use db::find_datasource_row;
pub use schema::tools_json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolGroup {
    Ssh,
    Db,
    Shared,
}

/// Static metadata for one MCP tool.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ToolSpec {
    pub name: &'static str,
    pub group: ToolGroup,
    /// Scope required to invoke the tool (`None` = any authenticated token).
    pub scope: Option<&'static str>,
}

pub(crate) const TOOL_SPECS: &[ToolSpec] = &[
    ToolSpec {
        name: "list_environments",
        group: ToolGroup::Ssh,
        scope: Some(SCOPE_SSH),
    },
    ToolSpec {
        name: "list_hosts",
        group: ToolGroup::Ssh,
        scope: Some(SCOPE_SSH),
    },
    ToolSpec {
        name: "host_status",
        group: ToolGroup::Ssh,
        scope: Some(SCOPE_SSH),
    },
    ToolSpec {
        name: "ssh_exec",
        group: ToolGroup::Ssh,
        scope: Some(SCOPE_SSH),
    },
    ToolSpec {
        name: "reconnect_host",
        group: ToolGroup::Ssh,
        scope: Some(SCOPE_SSH),
    },
    ToolSpec {
        name: "list_audit_logs",
        group: ToolGroup::Ssh,
        scope: Some(SCOPE_SSH),
    },
    ToolSpec {
        name: "list_datasources",
        group: ToolGroup::Db,
        scope: Some(SCOPE_DB_READ),
    },
    ToolSpec {
        name: "list_databases",
        group: ToolGroup::Db,
        scope: Some(SCOPE_DB_READ),
    },
    ToolSpec {
        name: "list_tables",
        group: ToolGroup::Db,
        scope: Some(SCOPE_DB_READ),
    },
    ToolSpec {
        name: "describe_table",
        group: ToolGroup::Db,
        scope: Some(SCOPE_DB_READ),
    },
    ToolSpec {
        name: "query_readonly",
        group: ToolGroup::Db,
        scope: Some(SCOPE_DB_READ),
    },
    ToolSpec {
        name: "execute_write",
        group: ToolGroup::Db,
        scope: Some(SCOPE_DB_WRITE),
    },
    ToolSpec {
        name: "get_approval",
        group: ToolGroup::Shared,
        scope: None,
    },
];

pub(crate) fn tool_spec(name: &str) -> Option<&'static ToolSpec> {
    TOOL_SPECS.iter().find(|spec| spec.name == name)
}

pub(crate) fn tool_group(name: &str) -> Option<ToolGroup> {
    tool_spec(name).map(|spec| spec.group)
}

fn endpoint_allows(endpoint: McpEndpoint, group: ToolGroup) -> bool {
    matches!(
        (endpoint, group),
        (McpEndpoint::All, _)
            | (_, ToolGroup::Shared)
            | (McpEndpoint::Ssh, ToolGroup::Ssh)
            | (McpEndpoint::Db, ToolGroup::Db)
    )
}

/// Check whether a token may use an endpoint at all.
pub(crate) fn endpoint_authorized(endpoint: McpEndpoint, auth: &McpAuth) -> bool {
    match endpoint {
        McpEndpoint::All => true,
        McpEndpoint::Ssh => auth.has_scope(SCOPE_SSH),
        McpEndpoint::Db => auth.has_scope(SCOPE_DB_READ) || auth.has_scope(SCOPE_DB_WRITE),
    }
}

/// Return a human readable denial reason when the token/endpoint may not call
/// `name`, otherwise `None`.
pub(crate) fn tool_access_denied(
    endpoint: McpEndpoint,
    auth: &McpAuth,
    name: &str,
) -> Option<String> {
    let Some(spec) = tool_spec(name) else {
        return None; // unknown tools are reported by dispatch_tool
    };
    if !endpoint_allows(endpoint, spec.group) {
        return Some(format!(
            "当前端点 {} 不提供工具 {name}；SSH 工具请使用 /mcp 或 /mcp/ssh，数据库工具请使用 /mcp 或 /mcp/db",
            endpoint.label()
        ));
    }
    if let Some(scope) = spec.scope {
        if !auth.has_scope(scope) {
            let label = crate::models::scope_label(scope);
            return Some(format!(
                "当前令牌「{}」没有调用 {name} 所需的权限 {scope}（{label}）；请管理员在「MCP 接入」页面为该令牌授予相应权限",
                auth.token_name
            ));
        }
    }
    None
}

/// Tools visible on `endpoint` for a token with `scopes`.
pub fn tools_json_filtered(endpoint: McpEndpoint, scopes: &[String]) -> Value {
    let all = tools_json();
    let filtered: Vec<Value> = all
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|t| {
            let Some(name) = t.get("name").and_then(Value::as_str) else {
                return false;
            };
            let Some(spec) = tool_spec(name) else {
                return false;
            };
            if !endpoint_allows(endpoint, spec.group) {
                return false;
            }
            match spec.scope {
                Some(scope) => scopes.iter().any(|s| s == scope),
                None => true,
            }
        })
        .collect();
    Value::Array(filtered)
}

/// Dispatch a tool call. The boolean in the result is `true` when the tool
/// already wrote its own dedicated audit record (for example `ssh.exec`,
/// `policy.blocked` or `approval.requested`), in which case the generic
/// `mcp / tools/call` record is skipped so a single command does not appear
/// twice in the audit log.
pub(crate) async fn dispatch_tool(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    name: &str,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    match name {
        "list_environments" => ssh::tool_list_environments(state).map(|v| (v, false)),
        "list_hosts" => ssh::tool_list_hosts(state, args).map(|v| (v, false)),
        "host_status" => ssh::tool_host_status(state, args).map(|v| (v, false)),
        "ssh_exec" => ssh::tool_ssh_exec(state, actor, source_ip, args).await,
        "get_approval" => shared::tool_get_approval(state, args).map(|v| (v, false)),
        "reconnect_host" => ssh::tool_reconnect_host(state, actor, source_ip, args)
            .await
            .map(|v| (v, false)),
        "list_audit_logs" => ssh::tool_list_audit_logs(state, args).map(|v| (v, false)),
        "list_datasources" => db::tool_list_datasources(state, args).map(|v| (v, false)),
        "list_databases" => db::tool_list_databases(state, args).await,
        "list_tables" => db::tool_list_tables(state, args).await,
        "describe_table" => db::tool_describe_table(state, args).await,
        "query_readonly" => db::tool_query_readonly(state, actor, source_ip, args).await,
        "execute_write" => db::tool_execute_write(state, actor, source_ip, args).await,
        other => Err(RpcError::invalid(format!("未知工具：{other}"))),
    }
}

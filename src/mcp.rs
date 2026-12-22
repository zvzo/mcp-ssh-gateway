//! MCP server (Streamable HTTP, stateless) and a small stdio <-> HTTP bridge.
//!
//! Supported JSON-RPC methods: initialize, ping, tools/list, tools/call and
//! notifications (accepted with 202). Tool calls are audited; dangerous
//! commands are routed through policy evaluation and the approval workflow.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

use crate::audit::{truncate_chars, AuditEvent, AuditFilter};
use crate::db::HostRow;
use crate::dbconn::DbErrorKind;
use crate::gateway::{
    create_approval, create_db_approval, datasource_view, execute_and_audit, host_view,
    list_host_views, refresh_approval, AppState, ClientIp, McpAuth,
};
use crate::models::{
    ApprovalStatus, ApprovalView, DataSourceRow, DbAccessMode, DbQueryResult, DbTableInfo,
    ExecOutcome, ExecRequest, HostView, RuleAction, RuleMatch, MAX_OUTPUT_BYTES_LIMIT,
    MIN_OUTPUT_BYTES_LIMIT, SCOPE_DB_READ, SCOPE_DB_WRITE, SCOPE_SSH,
};
use crate::netaccess::{self, IpDenyReason, LanIpMode};
use crate::policy;
use crate::sqlguard;
use crate::ssh::SshErrorKind;

pub const SERVER_NAME: &str = "ssh-mcp-gateway";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const LATEST_PROTOCOL_VERSION: &str = "2025-11-25";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;
const UNAUTHORIZED: i64 = -32001;

pub const INSTRUCTIONS: &str = "SSH MCP Gateway 提供多环境、多主机的持久 SSH 连接与远程命令执行，\
以及受控的数据库只读查询与写入。\
SSH：使用 ssh_exec 执行命令：host 传主机名或主机 ID（跨环境重名时用 environment 指定环境，或写成 \"环境/主机\"）。\
所有命令都会经过危险指令规则引擎：命中人工审批规则时 ssh_exec 不会执行命令，而是返回 status=approval_required 与 approval_id；\
请稍后调用 get_approval 查询，人工在管理界面批准后系统会自动执行原命令并返回 stdout/stderr/exit_code，超时未处理将自动拒绝（status=expired）；\
命中直接阻止规则时返回 status=blocked，不要尝试绕过。\
数据库：先用 list_datasources 查看数据源（只读/读写模式、允许的数据库、脱敏列），再按需调用 list_databases、list_tables、describe_table。\
query_readonly 只允许单条只读查询（SELECT / SHOW / DESCRIBE / EXPLAIN），有行数上限、超时与脱敏保护。\
execute_write 仅对读写模式（readwrite）的数据源开放；危险写操作（DDL、权限变更、无有效 WHERE 的 UPDATE/DELETE、MERGE 等）默认不会立即执行，\
而是返回 status=approval_required 与 approval_id，请用 get_approval 查询，管理员批准后由网关执行；被拒绝或超时则不会执行，不要假设已执行，也不要重复提交。\
SSH 工具需要令牌具备 ssh 权限，只读数据库工具需要 db:read，写入工具需要 db:write；也可使用 /mcp/ssh 或 /mcp/db 端点。\
可用工具：list_environments、list_hosts、host_status、ssh_exec、reconnect_host、list_audit_logs、list_datasources、list_databases、list_tables、describe_table、query_readonly、execute_write、get_approval。";

/// MCP endpoint variant. `/mcp` exposes every tool the token is allowed to
/// call, `/mcp/ssh` only SSH tools and `/mcp/db` only database tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpEndpoint {
    All,
    Ssh,
    Db,
}

impl McpEndpoint {
    pub fn label(self) -> &'static str {
        match self {
            McpEndpoint::All => "/mcp",
            McpEndpoint::Ssh => "/mcp/ssh",
            McpEndpoint::Db => "/mcp/db",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolGroup {
    Ssh,
    Db,
    Shared,
}

fn tool_group(name: &str) -> Option<ToolGroup> {
    match name {
        "list_environments" | "list_hosts" | "host_status" | "ssh_exec" | "reconnect_host"
        | "list_audit_logs" => Some(ToolGroup::Ssh),
        "list_datasources" | "list_databases" | "list_tables" | "describe_table"
        | "query_readonly" | "execute_write" => Some(ToolGroup::Db),
        "get_approval" => Some(ToolGroup::Shared),
        _ => None,
    }
}

/// Scope required to call a tool (`None` = any authenticated token).
fn required_scope(name: &str) -> Option<&'static str> {
    match name {
        "ssh_exec" | "reconnect_host" | "host_status" | "list_hosts" | "list_environments"
        | "list_audit_logs" => Some(SCOPE_SSH),
        "list_datasources" | "list_databases" | "list_tables" | "describe_table"
        | "query_readonly" => Some(SCOPE_DB_READ),
        "execute_write" => Some(SCOPE_DB_WRITE),
        _ => None,
    }
}

fn endpoint_allows(endpoint: McpEndpoint, group: ToolGroup) -> bool {
    match (endpoint, group) {
        (McpEndpoint::All, _) => true,
        (_, ToolGroup::Shared) => true,
        (McpEndpoint::Ssh, ToolGroup::Ssh) => true,
        (McpEndpoint::Db, ToolGroup::Db) => true,
        _ => false,
    }
}

/// Check whether a token may use an endpoint at all.
fn endpoint_authorized(endpoint: McpEndpoint, auth: &McpAuth) -> bool {
    match endpoint {
        McpEndpoint::All => true,
        McpEndpoint::Ssh => auth.has_scope(SCOPE_SSH),
        McpEndpoint::Db => auth.has_scope(SCOPE_DB_READ) || auth.has_scope(SCOPE_DB_WRITE),
    }
}

/// Return a human readable denial reason when the token/endpoint may not call
/// `name`, otherwise `None`.
fn tool_access_denied(endpoint: McpEndpoint, auth: &McpAuth, name: &str) -> Option<String> {
    let Some(group) = tool_group(name) else {
        return None; // unknown tools are reported by dispatch_tool
    };
    if !endpoint_allows(endpoint, group) {
        return Some(format!(
            "当前端点 {} 不提供工具 {name}；SSH 工具请使用 /mcp 或 /mcp/ssh，数据库工具请使用 /mcp 或 /mcp/db",
            endpoint.label()
        ));
    }
    if let Some(scope) = required_scope(name) {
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
            let Some(group) = tool_group(name) else {
                return false;
            };
            if !endpoint_allows(endpoint, group) {
                return false;
            }
            match required_scope(name) {
                Some(scope) => scopes.iter().any(|s| s == scope),
                None => true,
            }
        })
        .collect();
    Value::Array(filtered)
}

#[derive(Debug, Clone)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new(INVALID_PARAMS, message)
    }
}

// ---------------------------------------------------------------------------
// Tool definitions
// ---------------------------------------------------------------------------

pub fn tools_json() -> Value {
    json!([
        {
            "name": "list_environments",
            "title": "列出环境",
            "description": "列出所有 SSH 环境及其主机数量与在线概况。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": {
                "title": "列出环境",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "list_hosts",
            "title": "列出主机",
            "description": "列出已配置的 SSH 主机（不含任何密码或私钥），包含所属环境、连接状态、最近保活时间与错误信息。可用 environment 过滤。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "environment": {
                        "type": "string",
                        "description": "环境名称或环境 ID；省略则返回所有环境的主机"
                    }
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "列出主机",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "host_status",
            "title": "查询主机状态",
            "description": "查询单个主机的详细连接状态、保活心跳、重连次数与最近错误。host 可传主机名、主机 ID 或 \"环境/主机\"。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "主机名、主机 ID 或 \"环境/主机\""},
                    "environment": {"type": "string", "description": "环境名称或 ID，用于消除重名歧义"}
                },
                "required": ["host"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "查询主机状态",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "ssh_exec",
            "title": "SSH 执行命令",
            "description": "在目标主机上执行一条 shell 命令并返回 stdout、stderr、退出码、耗时。使用持久连接池（带保活）。危险命令会被拦截：命中人工审批规则时不执行并返回 status=approval_required 与 approval_id（随后用 get_approval 查询结果）；命中直接阻止规则时返回 status=blocked。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "主机名、主机 ID 或 \"环境/主机\""},
                    "environment": {"type": "string", "description": "环境名称或 ID，用于消除重名歧义"},
                    "command": {"type": "string", "description": "要在远程主机上执行的 shell 命令（原样交给远程 shell）"},
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 600,
                        "default": 60,
                        "description": "命令执行超时秒数，默认 60，范围 1-600"
                    },
                    "max_output_bytes": {
                        "type": "integer",
                        "minimum": MIN_OUTPUT_BYTES_LIMIT,
                        "maximum": MAX_OUTPUT_BYTES_LIMIT,
                        "default": 262144,
                        "description": "stdout 与 stderr 各自的捕获上限（字节），默认 262144，范围 64-4194304；超出部分被丢弃并标记截断"
                    },
                    "justification": {
                        "type": "string",
                        "description": "可选。命中审批规则时展示给审批人的操作说明/原因（最多 1000 字符），强烈建议填写"
                    }
                },
                "required": ["host", "command"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "SSH 执行命令",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "get_approval",
            "title": "查询审批单",
            "description": "查询危险命令审批单的状态与执行结果。状态：pending（等待人工处理）、approving（已批准，执行中）、approved（已批准并执行，result 内含 stdout/stderr/exit_code）、failed（批准后执行失败）、rejected（人工拒绝）、expired（超时未处理，系统自动拒绝）。命令未执行前不会产生副作用。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "approval_id": {"type": "string", "description": "ssh_exec 返回的 approval_id"}
                },
                "required": ["approval_id"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "查询审批单",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "reconnect_host",
            "title": "重连主机",
            "description": "主动断开并重新建立指定主机的 SSH 连接（使用最新配置与凭据），返回最新连接状态。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "主机名、主机 ID 或 \"环境/主机\""},
                    "environment": {"type": "string", "description": "环境名称或 ID"}
                },
                "required": ["host"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "重连主机",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        },
        {
            "name": "list_audit_logs",
            "title": "查询审计日志",
            "description": "按条件查询网关审计日志（命令执行、连接事件、审批、配置变更等）。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                    "offset": {"type": "integer", "minimum": 0, "default": 0},
                    "category": {"type": "string", "description": "ssh / approval / policy / mcp / config / auth / security / system"},
                    "status": {"type": "string", "description": "success / error / denied / pending"},
                    "environment": {"type": "string", "description": "环境名称或 ID"},
                    "host": {"type": "string", "description": "主机名、主机 ID 或 \"环境/主机\""}
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "查询审计日志",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "list_datasources",
            "title": "列出数据库数据源",
            "description": "列出已配置的数据库数据源（不含密码），包含所属环境、类型、访问模式（readonly/readwrite）、连接状态、允许访问的数据库、脱敏列与查询限制。可用 environment 过滤。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "environment": {"type": "string", "description": "环境名称或环境 ID；省略则返回所有环境的数据源"}
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "列出数据库数据源",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "list_databases",
            "title": "列出数据库",
            "description": "列出指定数据源可访问的数据库（已按 allowed_databases 过滤）。支持 PostgreSQL / MySQL / SQL Server / SQLite。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源名称、ID 或 \"环境/数据源\""},
                    "environment": {"type": "string", "description": "环境名称或 ID，用于消除重名歧义"}
                },
                "required": ["datasource"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "列出数据库",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        },
        {
            "name": "list_tables",
            "title": "列出表",
            "description": "列出指定数据源/数据库中的表与视图（包含 schema 与类型）。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源名称、ID 或 \"环境/数据源\""},
                    "database": {"type": "string", "description": "数据库名称；省略使用数据源默认数据库"},
                    "schema": {"type": "string", "description": "schema 名称（PostgreSQL / SQL Server，可选）"},
                    "environment": {"type": "string", "description": "环境名称或 ID"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 500, "description": "最多返回的表数量，默认 500"}
                },
                "required": ["datasource"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "列出表",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        },
        {
            "name": "describe_table",
            "title": "查看表结构",
            "description": "查看指定表的列定义（名称、类型、可空、默认值、主键）与索引。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源名称、ID 或 \"环境/数据源\""},
                    "table": {"type": "string", "description": "表名或视图名"},
                    "database": {"type": "string", "description": "数据库名称；省略使用数据源默认数据库"},
                    "schema": {"type": "string", "description": "schema 名称（PostgreSQL / SQL Server，可选）"},
                    "environment": {"type": "string", "description": "环境名称或 ID"}
                },
                "required": ["datasource", "table"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "查看表结构",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        },
        {
            "name": "query_readonly",
            "title": "数据库只读查询",
            "description": "在指定数据源上执行单条只读 SQL（SELECT / SHOW / DESCRIBE / EXPLAIN），返回列名、行数据、是否截断与耗时。受数据源的 max_rows、超时、脱敏列与 allowed_databases 限制；不允许写语句、多语句、EXPLAIN ANALYZE 与锁/过程调用。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源名称、ID 或 \"环境/数据源\""},
                    "sql": {"type": "string", "description": "单条只读 SQL 语句"},
                    "database": {"type": "string", "description": "数据库名称；省略使用数据源默认数据库"},
                    "environment": {"type": "string", "description": "环境名称或 ID"},
                    "max_rows": {"type": "integer", "minimum": 1, "maximum": 10000, "description": "本次最多返回行数；不能超过数据源配置的上限"},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 300, "description": "超时秒数；不能超过数据源配置的超时"},
                    "justification": {"type": "string", "description": "可选，操作说明/原因（写入审计日志，最多 1000 字符）"}
                },
                "required": ["datasource", "sql"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "数据库只读查询",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        },
        {
            "name": "execute_write",
            "title": "数据库写入",
            "description": "在读写模式（readwrite）的数据源上执行单条写入 SQL（INSERT / UPDATE / DELETE 及 DDL）。危险操作（DDL、权限变更、无有效 WHERE 的 UPDATE/DELETE、WHERE 恒真、MERGE/CALL/COPY 等）默认不执行，而是返回 status=approval_required 与 approval_id，需管理员在审批中心批准后由网关执行，随后用 get_approval 查询结果；被拒绝或超时不会执行。只读模式数据源一律拒绝写入。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源名称、ID 或 \"环境/数据源\""},
                    "sql": {"type": "string", "description": "单条写入 SQL 语句"},
                    "database": {"type": "string", "description": "数据库名称；省略使用数据源默认数据库"},
                    "environment": {"type": "string", "description": "环境名称或 ID"},
                    "justification": {"type": "string", "description": "可选。命中危险操作需要审批时展示给审批人的操作说明/原因（最多 1000 字符），建议填写"}
                },
                "required": ["datasource", "sql"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "数据库写入",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            }
        }
    ])
}

// ---------------------------------------------------------------------------
// JSON-RPC dispatch
// ---------------------------------------------------------------------------

fn tool_ok(text: impl Into<String>, structured: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": text.into()}],
        "structuredContent": structured,
        "isError": false
    })
}

fn tool_err(text: impl Into<String>, structured: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": text.into()}],
        "structuredContent": structured,
        "isError": true
    })
}

fn required_string(args: &Value, key: &str) -> Result<String, RpcError> {
    match args.get(key).and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() => Ok(s.to_string()),
        Some(_) => Err(RpcError::invalid(format!("参数 {key} 不能为空"))),
        None => Err(RpcError::invalid(format!("缺少必填参数 {key}"))),
    }
}

fn optional_string(args: &Value, key: &str) -> Result<Option<String>, RpcError> {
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

fn optional_u64(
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

fn host_brief(host: &HostRow) -> Value {
    json!({
        "id": host.id,
        "name": host.name,
        "environment_id": host.environment_id,
        "environment_name": host.environment_name,
        "address": format!("{}@{}:{}", host.username, host.host, host.port),
    })
}

fn format_exec_text(outcome: &ExecOutcome) -> String {
    let mut s = format!(
        "exit_code={} duration_ms={}{}{}\n",
        outcome
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "null".into()),
        outcome.duration_ms,
        if outcome.timed_out { " timed_out=true" } else { "" },
        outcome
            .signal
            .as_ref()
            .map(|sig| format!(" signal={sig}"))
            .unwrap_or_default()
    );
    if !outcome.stdout.is_empty() {
        s.push_str("--- stdout ---\n");
        s.push_str(&outcome.stdout);
        if !s.ends_with('\n') {
            s.push('\n');
        }
        if outcome.stdout_truncated {
            s.push_str("[stdout truncated]\n");
        }
    }
    if !outcome.stderr.is_empty() {
        s.push_str("--- stderr ---\n");
        s.push_str(&outcome.stderr);
        if !s.ends_with('\n') {
            s.push('\n');
        }
        if outcome.stderr_truncated {
            s.push_str("[stderr truncated]\n");
        }
    }
    if outcome.timed_out {
        s.push_str("[command timed out; remote process was interrupted with SIGINT where supported]\n");
    }
    s
}

fn sanitize_arguments(args: &Value) -> Value {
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
fn mcp_tool_summary(tool: &str, args: &Value) -> String {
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

fn audit_tool_call(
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
                    detail["outcome"] = json!(if inner.is_empty() { "tool_error" } else { inner });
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
                ev = ev.host(&row.id, &row.name, &row.environment_id, &row.environment_name);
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
                    ev = ev.datasource(&row.id, &row.name, &row.environment_id, &row.environment_name);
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

fn lookup_error_text(err: crate::db::HostLookupError) -> String {
    match err {
        crate::db::HostLookupError::NotFound(id) => format!("未找到主机：{id}"),
        crate::db::HostLookupError::Ambiguous(name, candidates) => {
            format!("主机名 {name} 在多个环境中存在，请通过 environment 参数指定（候选：{candidates}）")
        }
    }
}

/// Dispatch a tool call. The boolean in the result is `true` when the tool
/// already wrote its own dedicated audit record (for example `ssh.exec`,
/// `policy.blocked` or `approval.requested`), in which case the generic
/// `mcp / tools/call` record is skipped so a single command does not appear
/// twice in the audit log.
async fn dispatch_tool(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    name: &str,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    match name {
        "list_environments" => tool_list_environments(state).map(|v| (v, false)),
        "list_hosts" => tool_list_hosts(state, args).map(|v| (v, false)),
        "host_status" => tool_host_status(state, args).map(|v| (v, false)),
        "ssh_exec" => tool_ssh_exec(state, actor, source_ip, args).await,
        "get_approval" => tool_get_approval(state, args).map(|v| (v, false)),
        "reconnect_host" => tool_reconnect_host(state, actor, source_ip, args)
            .await
            .map(|v| (v, false)),
        "list_audit_logs" => tool_list_audit_logs(state, args).map(|v| (v, false)),
        "list_datasources" => tool_list_datasources(state, args).map(|v| (v, false)),
        "list_databases" => tool_list_databases(state, args).await,
        "list_tables" => tool_list_tables(state, args).await,
        "describe_table" => tool_describe_table(state, args).await,
        "query_readonly" => tool_query_readonly(state, actor, source_ip, args).await,
        "execute_write" => tool_execute_write(state, actor, source_ip, args).await,
        other => Err(RpcError::invalid(format!("未知工具：{other}"))),
    }
}

fn tool_list_environments(state: &AppState) -> Result<Value, RpcError> {
    let envs = state
        .db()
        .list_environments()
        .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("读取环境失败：{e}")))?;
    let hosts = list_host_views(state).unwrap_or_default();
    let mut out_envs = Vec::new();
    let mut lines = Vec::new();
    for env in envs {
        let env_hosts: Vec<Value> = hosts
            .iter()
            .filter(|h| h.environment_id == env.id)
            .map(|h| {
                json!({
                    "id": h.id,
                    "name": h.name,
                    "state": h.runtime.state,
                    "enabled": h.enabled,
                })
            })
            .collect();
        lines.push(format!(
            "- {} (id={}): {} 台主机{}",
            env.name,
            env.id,
            env.host_count,
            env.description
                .as_ref()
                .map(|d| format!(" — {d}"))
                .unwrap_or_default()
        ));
        out_envs.push(json!({
            "id": env.id,
            "name": env.name,
            "description": env.description,
            "host_count": env.host_count,
            "hosts": env_hosts,
        }));
    }
    let text = if lines.is_empty() {
        "尚未配置任何环境。".to_string()
    } else {
        lines.join("\n")
    };
    Ok(tool_ok(text, json!({"environments": out_envs})))
}

fn tool_list_hosts(state: &AppState, args: &Value) -> Result<Value, RpcError> {
    let env_filter = optional_string(args, "environment")?;
    let hosts = list_host_views(state).map_err(|e| RpcError::new(INTERNAL_ERROR, e))?;
    let filtered: Vec<HostView> = if let Some(env_q) = env_filter {
        let envs = state
            .db()
            .list_environments()
            .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("读取环境失败：{e}")))?;
        let Some(env) = envs
            .into_iter()
            .find(|e| e.id == env_q || e.name.eq_ignore_ascii_case(env_q.trim()))
        else {
            let msg = format!("未找到环境：{env_q}");
            return Ok(tool_err(
                &msg,
                json!({"status": "error", "error": msg, "hosts": []}),
            ));
        };
        hosts
            .into_iter()
            .filter(|h| h.environment_id == env.id)
            .collect()
    } else {
        hosts
    };
    let mut lines = Vec::new();
    for h in &filtered {
        lines.push(format!(
            "- [{}/{}] {} (id={}) state={}{} last_keepalive={}{}",
            h.environment_name,
            h.name,
            format!("{}@{}:{}", h.username, h.host, h.port),
            h.id,
            h.runtime.state,
            if h.enabled { "" } else { " (disabled)" },
            h.runtime.last_keepalive_at.as_deref().unwrap_or("never"),
            h.runtime
                .last_error
                .as_ref()
                .map(|e| format!(" last_error={e}"))
                .unwrap_or_default()
        ));
    }
    let text = if lines.is_empty() {
        "没有符合条件的主机。".to_string()
    } else {
        lines.join("\n")
    };
    Ok(tool_ok(text, json!({"hosts": filtered})))
}

fn tool_host_status(state: &AppState, args: &Value) -> Result<Value, RpcError> {
    let host_ident = required_string(args, "host")?;
    let env = optional_string(args, "environment")?;
    match state.db().find_host(&host_ident, env.as_deref()) {
        Ok(row) => {
            let view = host_view(state, &row);
            let text = format!(
                "[{}/{}] {} state={} connected_at={} last_keepalive_at={} keepalive_failures={} reconnect_attempts={} active_sessions={}{}",
                view.environment_name,
                view.name,
                format!("{}@{}:{}", view.username, view.host, view.port),
                view.runtime.state,
                view.runtime.connected_at.as_deref().unwrap_or("-"),
                view.runtime.last_keepalive_at.as_deref().unwrap_or("-"),
                view.runtime.keepalive_failures,
                view.runtime.reconnect_attempts,
                view.runtime.active_sessions,
                view.runtime
                    .last_error
                    .as_ref()
                    .map(|e| format!(" last_error={e}"))
                    .unwrap_or_default()
            );
            Ok(tool_ok(text, json!({"status": "ok", "host": view})))
        }
        Err(e) => {
            let msg = lookup_error_text(e);
            Ok(tool_err(
                &msg,
                json!({"status": "error", "error": msg, "executed": false}),
            ))
        }
    }
}

async fn tool_ssh_exec(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let host_ident = required_string(args, "host")?;
    let env = optional_string(args, "environment")?;
    let command = required_string(args, "command")?;
    let timeout_secs = optional_u64(args, "timeout_secs", 60, 1, 600)?;
    let max_output_bytes = optional_u64(
        args,
        "max_output_bytes",
        262_144,
        MIN_OUTPUT_BYTES_LIMIT as u64,
        MAX_OUTPUT_BYTES_LIMIT as u64,
    )? as usize;
    let justification = optional_string(args, "justification")?;
    if let Some(j) = &justification {
        if j.chars().count() > 1000 {
            return Err(RpcError::invalid("参数 justification 不能超过 1000 个字符"));
        }
    }

    let host = match state.db().find_host(&host_ident, env.as_deref()) {
        Ok(h) => h,
        Err(e) => {
            let msg = lookup_error_text(e);
            return Ok((
                tool_err(
                    &msg,
                    json!({"status": "error", "error": msg, "executed": false}),
                ),
                false,
            ));
        }
    };
    if !host.enabled {
        let msg = format!("主机 {}/{} 已停用，无法执行命令", host.environment_name, host.name);
        return Ok((
            tool_err(
                &msg,
                json!({"status": "error", "error": msg, "executed": false, "host": host_brief(&host)}),
            ),
            false,
        ));
    }
    if command.trim().is_empty() {
        return Err(RpcError::invalid("参数 command 不能为空"));
    }

    // --- Policy evaluation (dangerous command interception) ---
    let matches = policy::evaluate(state.db(), &command)
        .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("危险指令规则评估失败：{e}")))?;
    if !matches.is_empty() {
        return Ok(handle_dangerous_match(
            state,
            actor,
            source_ip,
            &host,
            &command,
            timeout_secs,
            max_output_bytes,
            justification.as_deref(),
            matches,
        ));
    }

    // --- Normal execution ---
    let req = ExecRequest {
        command: command.clone(),
        timeout_secs,
        max_output_bytes,
    };
    // Provenance recorded on the ssh.exec audit record (the generic mcp
    // tools/call record is skipped for ssh_exec to avoid one command showing
    // up twice in the audit log).
    let extra = json!({
        "via": "mcp",
        "justification": justification,
    });
    match execute_and_audit(state, &host, &req, actor, source_ip, extra).await {
        Ok(outcome) => {
            let structured = json!({
                "status": "executed",
                "executed": true,
                "approval_required": false,
                "host": host_brief(&host),
                "command": command,
                "exit_code": outcome.exit_code,
                "signal": outcome.signal,
                "timed_out": outcome.timed_out,
                "duration_ms": outcome.duration_ms,
                "stdout": outcome.stdout,
                "stderr": outcome.stderr,
                "stdout_truncated": outcome.stdout_truncated,
                "stderr_truncated": outcome.stderr_truncated,
            });
            let text = format!(
                "命令已在 {}/{} 上执行。\n{}",
                host.environment_name,
                host.name,
                format_exec_text(&outcome)
            );
            // execute_and_audit already wrote the ssh.exec record.
            Ok((tool_ok(text, structured), true))
        }
        Err(e) => {
            let msg = format!(
                "在 {}/{} 上执行命令失败：{}",
                host.environment_name, host.name, e.message
            );
            // execute_and_audit wrote an ssh.exec failure record.
            Ok((
                tool_err(
                    &msg,
                    json!({
                        "status": "error",
                        "executed": false,
                        "error": e.message,
                        "error_kind": format!("{:?}", e.kind).to_lowercase(),
                        "host": host_brief(&host),
                        "command": command,
                    }),
                ),
                true,
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_dangerous_match(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    host: &HostRow,
    command: &str,
    timeout_secs: u64,
    max_output_bytes: usize,
    justification: Option<&str>,
    matches: Vec<RuleMatch>,
) -> (Value, bool) {
    let block_rules: Vec<&RuleMatch> = matches
        .iter()
        .filter(|m| m.action == RuleAction::Block)
        .collect();

    if !block_rules.is_empty() {
        let rule_names: Vec<String> = block_rules
            .iter()
            .map(|m| format!("{}（{}）", m.rule_name, m.rule_id))
            .collect();
        let message = format!(
            "命令已被直接阻止规则拦截，不会执行，也不能通过审批绕过。命中规则：{}",
            rule_names.join("、")
        );
        let detail = json!({
            "outcome": "blocked",
            "host": host_brief(host),
            "matches": matches,
            "message": message,
        });
        let ev = AuditEvent::new("policy", "blocked", actor)
            .level("warn")
            .status("denied")
            .source_ip(source_ip.map(str::to_string))
            .host(&host.id, &host.name, &host.environment_id, &host.environment_name)
            .command(command)
            .detail(detail);
        let _ = state.db().insert_audit(&ev);
        return (
            tool_err(
                format!(
                    "未执行（已阻止）：在 {}/{} 上运行该命令命中直接阻止规则：{}。请改用安全的替代方案，不要尝试绕过规则。",
                    host.environment_name,
                    host.name,
                    rule_names.join("、")
                ),
                json!({
                    "status": "blocked",
                    "executed": false,
                    "approval_allowed": false,
                    "host": host_brief(host),
                    "command": command,
                    "matches": matches,
                    "message": message,
                }),
            ),
            true,
        );
    }

    // Approval flow: never execute now; create a pending request instead.
    let timeout_secs = timeout_secs.max(1);
    let req = ExecRequest {
        command: command.to_string(),
        timeout_secs,
        max_output_bytes,
    };
    match create_approval(state, host, &req, &matches, actor, source_ip, justification) {
        Ok(view) => {
            let rule_names: Vec<String> = matches
                .iter()
                .map(|m| format!("{}（{}）", m.rule_name, m.rule_id))
                .collect();
            let text = format!(
                "未执行：命令命中危险指令规则，已被拦截并创建人工审批单。\n\
                 approval_id: {}\n\
                 目标主机: {}/{}\n\
                 命中规则: {}\n\
                 过期时间: {}（超时 {} 秒；超时未处理将自动拒绝，命令不会执行）\n\
                 接下来请调用 get_approval(approval_id=\"{}\") 查询结果：人工批准后系统会自动执行原命令并返回 stdout/stderr/exit_code；被拒绝或超时则不会执行。不要假设命令已执行，也不要重复提交同一命令。",
                view.id,
                host.environment_name,
                host.name,
                rule_names.join("、"),
                view.expires_at,
                view.timeout_secs,
                view.id
            );
            (
                tool_ok(
                    text,
                    json!({
                        "status": "approval_required",
                        "executed": false,
                        "approval_required": true,
                        "approval_id": view.id,
                        "expires_at": view.expires_at,
                        "timeout_secs": view.timeout_secs,
                        "host": host_brief(host),
                        "command": command,
                        "justification": view.justification,
                        "matches": matches,
                        "message": "命中危险指令规则，命令未执行；等待人工在管理界面批准后由网关自动执行，超时未处理自动拒绝。",
                    }),
                ),
                true,
            )
        }
        Err(e) => (
            tool_err(
                format!("创建审批单失败，命令未执行：{e}"),
                json!({
                    "status": "error",
                    "executed": false,
                    "error": e,
                    "host": host_brief(host),
                    "command": command,
                    "matches": matches,
                }),
            ),
            false,
        ),
    }
}

fn approval_structured(view: &ApprovalView) -> Value {
    let is_db = view.kind == "db";
    let db_result_json = view
        .db_result
        .as_ref()
        .and_then(|r| serde_json::to_value(r).ok());
    let ssh_result_json = view
        .result
        .as_ref()
        .and_then(|r| serde_json::to_value(r).ok());
    let mut structured = json!({
        "status": view.status.as_str(),
        "kind": view.kind,
        "approval_id": view.id,
        "command": view.command,
        "sql": if is_db { Value::String(view.command.clone()) } else { Value::Null },
        "host": {
            "id": view.host_id,
            "name": view.host_name,
            "environment_id": view.environment_id,
            "environment_name": view.environment_name,
        },
        "datasource": if is_db {
            json!({
                "id": view.datasource_id,
                "name": view.datasource_name,
                "environment_id": view.environment_id,
                "environment_name": view.environment_name,
            })
        } else {
            Value::Null
        },
        "database": view.database,
        "requester": view.requester,
        "source_ip": view.source_ip,
        "justification": view.justification,
        "created_at": view.created_at,
        "expires_at": view.expires_at,
        "timeout_secs": view.timeout_secs,
        "matches": view.matches,
        "decided_at": view.decided_at,
        "decided_by": view.decided_by,
        "decision_note": view.decision_note,
        "executed": view.status == ApprovalStatus::Approved,
        "result": if is_db { db_result_json.clone() } else { ssh_result_json },
        "db_result": db_result_json,
        "error": view.error,
    });
    let message = match view.status {
        ApprovalStatus::Pending => "等待人工审批；超时未处理将自动拒绝。",
        ApprovalStatus::Approving => "人工已批准，正在执行，请稍后再次查询。",
        ApprovalStatus::Approved => "人工已批准并已执行。",
        ApprovalStatus::Failed => "人工已批准，但执行失败。",
        ApprovalStatus::Rejected => "审批已被人工拒绝，未执行。",
        ApprovalStatus::Expired => "超时未处理，系统已自动拒绝，未执行。",
    };
    structured["message"] = json!(message);
    structured
}

fn tool_get_approval(state: &AppState, args: &Value) -> Result<Value, RpcError> {
    let id = required_string(args, "approval_id")?;
    let view = match refresh_approval(state, id.trim()) {
        Ok(Some(v)) => v,
        Ok(None) => {
            let msg = format!("审批单不存在：{id}");
            return Ok(tool_err(
                &msg,
                json!({"status": "not_found", "approval_id": id, "error": msg, "executed": false}),
            ));
        }
        Err(e) => {
            return Err(RpcError::new(INTERNAL_ERROR, e));
        }
    };
    let structured = approval_structured(&view);
    let is_db = view.kind == "db";
    let target_line = if is_db {
        format!(
            "目标数据源：{}/{}{}\nSQL：{}",
            view.environment_name.as_deref().unwrap_or("-"),
            view.datasource_name.as_deref().unwrap_or("-"),
            view.database
                .as_ref()
                .map(|d| format!("（数据库：{d}）"))
                .unwrap_or_default(),
            truncate_chars(&view.command, 800)
        )
    } else {
        format!(
            "目标主机：{}/{}\n命令：{}",
            view.environment_name.as_deref().unwrap_or("-"),
            view.host_name,
            truncate_chars(&view.command, 500)
        )
    };
    let header = format!(
        "审批单 {}（{}）状态：{}（{}）\n{}\n",
        view.id,
        if is_db { "数据库写入" } else { "SSH 命令" },
        view.status.as_str(),
        crate::gateway::status_label(view.status),
        target_line
    );
    match view.status {
        ApprovalStatus::Pending => Ok(tool_ok(
            format!(
                "{header}尚未处理。审批截止时间 {}{}。请稍后再次调用 get_approval 查询；超时未处理会自动拒绝且不会执行命令。",
                view.expires_at,
                view.justification
                    .as_ref()
                    .map(|j| format!("\n申请说明：{j}"))
                    .unwrap_or_default()
            ),
            structured,
        )),
        ApprovalStatus::Approving => Ok(tool_ok(
            format!("{header}人工已批准，命令正在执行，请稍后再次查询。"),
            structured,
        )),
        ApprovalStatus::Approved => {
            if let Some(res) = &view.db_result {
                return Ok(tool_ok(
                    format!(
                        "{header}人工已批准并执行（批准人：{}，时间：{}）。\n{}（{}，影响 {} 行，耗时 {} ms）",
                        view.decided_by.as_deref().unwrap_or("-"),
                        view.decided_at.as_deref().unwrap_or("-"),
                        res.statement_kind,
                        res.message,
                        res.affected_rows,
                        res.duration_ms
                    ),
                    structured,
                ));
            }
            let outcome = view.result.clone().unwrap_or_default();
            Ok(tool_ok(
                format!(
                    "{header}人工已批准并执行（批准人：{}，时间：{}）。\n{}",
                    view.decided_by.as_deref().unwrap_or("-"),
                    view.decided_at.as_deref().unwrap_or("-"),
                    format_exec_text(&outcome)
                ),
                structured,
            ))
        }
        ApprovalStatus::Failed => Ok(tool_err(
            format!(
                "{header}人工已批准，但命令执行失败：{}",
                view.error.as_deref().unwrap_or("未知错误")
            ),
            structured,
        )),
        ApprovalStatus::Rejected => Ok(tool_err(
            format!(
                "{header}已被人工拒绝，命令未执行。拒绝人：{}，时间：{}，备注：{}",
                view.decided_by.as_deref().unwrap_or("-"),
                view.decided_at.as_deref().unwrap_or("-"),
                view.decision_note.as_deref().unwrap_or("无")
            ),
            structured,
        )),
        ApprovalStatus::Expired => Ok(tool_err(
            format!(
                "{header}超时未处理，系统已于 {} 自动拒绝（deadline {}），命令未执行。",
                view.decided_at.as_deref().unwrap_or("-"),
                view.expires_at
            ),
            structured,
        )),
    }
}

async fn tool_reconnect_host(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    args: &Value,
) -> Result<Value, RpcError> {
    let host_ident = required_string(args, "host")?;
    let env = optional_string(args, "environment")?;
    let host = match state.db().find_host(&host_ident, env.as_deref()) {
        Ok(h) => h,
        Err(e) => {
            let msg = lookup_error_text(e);
            return Ok(tool_err(
                &msg,
                json!({"status": "error", "error": msg}),
            ));
        }
    };
    match state.manager().reconnect_host(&host.id, actor, source_ip).await {
        Ok(row) => {
            let view = host_view(state, &row);
            let text = format!(
                "主机 {}/{} 重连成功，当前状态：{}。",
                view.environment_name, view.name, view.runtime.state
            );
            Ok(tool_ok(
                text,
                json!({"status": "connected", "host": view}),
            ))
        }
        Err(e) => {
            let msg = format!(
                "重连 {}/{} 失败：{}",
                host.environment_name, host.name, e.message
            );
            Ok(tool_err(
                &msg,
                json!({
                    "status": "error",
                    "error": e.message,
                    "error_kind": match e.kind {
                        SshErrorKind::Disabled => "disabled",
                        SshErrorKind::NotFound => "not_found",
                        SshErrorKind::Config => "config",
                        SshErrorKind::Connection => "connection",
                        SshErrorKind::Busy => "busy",
                        SshErrorKind::Internal => "internal",
                    },
                    "host": host_brief(&host),
                }),
            ))
        }
    }
}

fn tool_list_audit_logs(state: &AppState, args: &Value) -> Result<Value, RpcError> {
    let limit = optional_u64(args, "limit", 20, 1, 100)?;
    let offset = optional_u64(args, "offset", 0, 0, 1_000_000)?;
    let category = optional_string(args, "category")?;
    let status = optional_string(args, "status")?;
    let environment = optional_string(args, "environment")?;
    let host = optional_string(args, "host")?;

    let env_row = if let Some(env_q) = environment.as_deref() {
        let envs = state
            .db()
            .list_environments()
            .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("读取环境失败：{e}")))?;
        match envs
            .into_iter()
            .find(|e| e.id == env_q || e.name.eq_ignore_ascii_case(env_q.trim()))
        {
            Some(e) => Some(e),
            None => {
                let msg = format!("未找到环境：{env_q}");
                return Ok(tool_err(
                    &msg,
                    json!({"status": "error", "error": msg, "logs": []}),
                ));
            }
        }
    } else {
        None
    };

    let mut host_id = None;
    if let Some(host_q) = host.as_deref() {
        let env_name = env_row.as_ref().map(|e| e.name.as_str());
        match state.db().find_host(host_q, env_name) {
            Ok(h) => host_id = Some(h.id),
            Err(e) => {
                let msg = lookup_error_text(e);
                return Ok(tool_err(
                    &msg,
                    json!({"status": "error", "error": msg, "logs": []}),
                ));
            }
        }
    }

    let filter = AuditFilter {
        category,
        status,
        level: None,
        environment_id: env_row.map(|e| e.id),
        host_id,
        q: None,
        since: None,
        limit: Some(limit as i64),
        offset: Some(offset as i64),
    };
    let page = state
        .db()
        .query_audit(&filter)
        .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("查询审计日志失败：{e}")))?;
    let mut lines = Vec::new();
    for log in &page.items {
        lines.push(format!(
            "#{} {} [{}] {}.{} status={} actor={} host={}{}",
            log.id,
            log.ts,
            log.level,
            log.category,
            log.action,
            log.status,
            log.actor,
            log.host_name.as_deref().unwrap_or("-"),
            log.command
                .as_ref()
                .map(|c| format!(" cmd={}", truncate_chars(c, 120)))
                .unwrap_or_default()
        ));
    }
    let text = if lines.is_empty() {
        "没有符合条件的审计日志。".to_string()
    } else {
        format!(
            "共 {} 条，返回第 {} 条起 {} 条：\n{}",
            page.total,
            offset + 1,
            page.items.len(),
            lines.join("\n")
        )
    };
    Ok(tool_ok(
        text,
        json!({
            "total": page.total,
            "limit": page.limit,
            "offset": page.offset,
            "logs": page.items,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Database tools
// ---------------------------------------------------------------------------

fn find_datasource_row(
    state: &AppState,
    ident: &str,
    environment: Option<&str>,
) -> Result<DataSourceRow, String> {
    let rows = state
        .db()
        .list_datasources()
        .map_err(|e| format!("读取数据源失败：{e}"))?;
    let ident = ident.trim();
    if let Some(row) = rows.iter().find(|r| r.id == ident) {
        return Ok(row.clone());
    }
    // Accept "环境/数据源" notation as well as a plain name.
    let (env_part, name_part) = match ident.split_once('/') {
        Some((e, n)) if !e.trim().is_empty() && !n.trim().is_empty() => (Some(e.trim()), n.trim()),
        _ => (environment.map(str::trim).filter(|s| !s.is_empty()), ident),
    };
    let matched: Vec<DataSourceRow> = rows
        .into_iter()
        .filter(|r| {
            r.name.eq_ignore_ascii_case(name_part)
                && match env_part {
                    Some(e) => {
                        r.environment_name.eq_ignore_ascii_case(e) || r.environment_id == e
                    }
                    None => true,
                }
        })
        .collect();
    match matched.len() {
        0 => Err(format!("未找到数据源：{ident}")),
        1 => Ok(matched.into_iter().next().unwrap()),
        _ => {
            let names: Vec<String> = matched
                .iter()
                .map(|r| format!("{}/{}", r.environment_name, r.name))
                .collect();
            Err(format!(
                "数据源名称 {ident} 在多个环境中存在，请通过 environment 参数指定（候选：{}）",
                names.join("、")
            ))
        }
    }
}

fn ds_brief(row: &DataSourceRow) -> Value {
    json!({
        "id": row.id,
        "name": row.name,
        "environment_id": row.environment_id,
        "environment_name": row.environment_name,
        "db_type": row.db_type,
        "mode": row.mode().as_str(),
        "enabled": row.enabled,
    })
}

/// Build a structured tool error for database tools.
fn ds_tool_err(msg: String, extra: Value) -> (Value, bool) {
    let mut structured = json!({"status": "error", "executed": false, "error": msg});
    if let (Some(obj), Some(extra_obj)) = (structured.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    (tool_err(msg, structured), false)
}

fn db_error_kind_label(kind: &DbErrorKind) -> &'static str {
    match kind {
        DbErrorKind::Disabled => "disabled",
        DbErrorKind::NotFound => "not_found",
        DbErrorKind::Config => "config",
        DbErrorKind::Connection => "connection",
        DbErrorKind::Internal => "internal",
    }
}

fn tool_list_datasources(state: &AppState, args: &Value) -> Result<Value, RpcError> {
    let env_filter = optional_string(args, "environment")?;
    let env_q = env_filter.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let rows = state
        .db()
        .list_datasources()
        .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("读取数据源失败：{e}")))?;
    let mut items: Vec<Value> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    for row in &rows {
        if let Some(q) = env_q {
            if !(row.environment_id == q || row.environment_name.eq_ignore_ascii_case(q)) {
                continue;
            }
        }
        let view = datasource_view(state, row);
        let endpoint = row.endpoint_label();
        let allowed = if row.allowed_databases.is_empty() {
            "all".to_string()
        } else {
            row.allowed_databases.join(",")
        };
        lines.push(format!(
            "- [{}/{}] {} (id={}) type={} mode={} state={}{} endpoint={} allowed_databases=[{}] max_rows={} timeout={}s masked={}{}{}",
            row.environment_name,
            row.name,
            row.db_type,
            row.id,
            row.db_type,
            row.mode().as_str(),
            view.runtime.state,
            if row.enabled { "" } else { " (disabled)" },
            endpoint,
            allowed,
            row.max_rows,
            row.timeout_seconds,
            if row.masked_columns.is_empty() {
                "-".to_string()
            } else {
                row.masked_columns.join(",")
            },
            row.description
                .as_ref()
                .map(|d| format!(" desc={d}"))
                .unwrap_or_default(),
            view.runtime
                .last_error
                .as_ref()
                .map(|e| format!(" last_error={e}"))
                .unwrap_or_default()
        ));
        items.push(json!({
            "id": row.id,
            "name": row.name,
            "environment_id": row.environment_id,
            "environment_name": row.environment_name,
            "db_type": row.db_type,
            "mode": row.mode().as_str(),
            "enabled": row.enabled,
            "endpoint": endpoint,
            "database_name": row.database_name,
            "state": view.runtime.state,
            "connected_at": view.runtime.connected_at,
            "last_keepalive_at": view.runtime.last_keepalive_at,
            "last_error": view.runtime.last_error,
            "allowed_databases": row.allowed_databases,
            "masked_columns": row.masked_columns,
            "max_rows": row.max_rows,
            "timeout_seconds": row.timeout_seconds,
            "description": row.description,
        }));
    }
    let text = if lines.is_empty() {
        "没有符合条件的数据库数据源。".to_string()
    } else {
        format!("共 {} 个数据源：\n{}", lines.len(), lines.join("\n"))
    };
    Ok(tool_ok(text, json!({"datasources": items})))
}

fn resolve_ds_or_err(
    state: &AppState,
    args: &Value,
) -> Result<DataSourceRow, (Value, bool)> {
    let ident = match required_string(args, "datasource") {
        Ok(v) => v,
        Err(e) => return Err(ds_tool_err(e.message, json!({}))),
    };
    let env = optional_string(args, "environment").ok().flatten();
    match find_datasource_row(state, &ident, env.as_deref()) {
        Ok(row) => Ok(row),
        Err(msg) => Err(ds_tool_err(msg, json!({"datasource": ident}))),
    }
}

async fn tool_list_databases(
    state: &AppState,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let row = match resolve_ds_or_err(state, args) {
        Ok(r) => r,
        Err(e) => return Ok(e),
    };
    if !row.enabled {
        return Ok(ds_tool_err(
            format!(
                "数据源 {}/{} 已停用，无法访问",
                row.environment_name, row.name
            ),
            json!({"datasource": ds_brief(&row)}),
        ));
    }
    match state.db_sources().list_databases(&row).await {
        Ok(dbs) => {
            let text = format!(
                "数据源 {}/{}（{}）可访问的数据库（{} 个）：\n{}",
                row.environment_name,
                row.name,
                row.db_type,
                dbs.len(),
                if dbs.is_empty() {
                    "-".to_string()
                } else {
                    dbs.join("\n")
                }
            );
            Ok((
                tool_ok(
                    text,
                    json!({
                        "status": "ok",
                        "datasource": ds_brief(&row),
                        "databases": dbs,
                    }),
                ),
                false,
            ))
        }
        Err(e) => Ok(ds_tool_err(
            format!("列出数据库失败：{}", e.message),
            json!({
                "error_kind": db_error_kind_label(&e.kind),
                "datasource": ds_brief(&row),
            }),
        )),
    }
}

async fn tool_list_tables(
    state: &AppState,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let row = match resolve_ds_or_err(state, args) {
        Ok(r) => r,
        Err(e) => return Ok(e),
    };
    let database = optional_string(args, "database")?;
    let schema = optional_string(args, "schema")?;
    let limit = optional_u64(args, "limit", 500, 1, 2000)? as usize;
    if !row.enabled {
        return Ok(ds_tool_err(
            format!(
                "数据源 {}/{} 已停用，无法访问",
                row.environment_name, row.name
            ),
            json!({"datasource": ds_brief(&row)}),
        ));
    }
    match state
        .db_sources()
        .list_tables(&row, database.as_deref(), schema.as_deref())
        .await
    {
        Ok(all) => {
            let total = all.len();
            let truncated = total > limit;
            let tables: Vec<DbTableInfo> = all.into_iter().take(limit).collect();
            let mut lines = Vec::new();
            for t in &tables {
                let full = match (&t.schema, &t.database) {
                    (Some(s), Some(d)) => format!("{d}.{s}.{}", t.name),
                    (Some(s), None) => format!("{s}.{}", t.name),
                    (None, Some(d)) => format!("{d}.{}", t.name),
                    (None, None) => t.name.clone(),
                };
                lines.push(format!("- {full} ({})", t.kind));
            }
            let text = if lines.is_empty() {
                "没有找到任何表或视图。".to_string()
            } else {
                format!(
                    "共 {total} 个表/视图{}：\n{}",
                    if truncated {
                        format!("（仅返回前 {limit} 个）")
                    } else {
                        String::new()
                    },
                    lines.join("\n")
                )
            };
            Ok((
                tool_ok(
                    text,
                    json!({
                        "status": "ok",
                        "datasource": ds_brief(&row),
                        "database": row.resolve_database(database.as_deref()).ok().flatten(),
                        "schema": schema,
                        "total": total,
                        "truncated": truncated,
                        "tables": tables,
                    }),
                ),
                false,
            ))
        }
        Err(e) => Ok(ds_tool_err(
            format!("列出表失败：{}", e.message),
            json!({
                "error_kind": db_error_kind_label(&e.kind),
                "datasource": ds_brief(&row),
            }),
        )),
    }
}

async fn tool_describe_table(
    state: &AppState,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let row = match resolve_ds_or_err(state, args) {
        Ok(r) => r,
        Err(e) => return Ok(e),
    };
    let table = required_string(args, "table")?;
    let database = optional_string(args, "database")?;
    let schema = optional_string(args, "schema")?;
    if !row.enabled {
        return Ok(ds_tool_err(
            format!(
                "数据源 {}/{} 已停用，无法访问",
                row.environment_name, row.name
            ),
            json!({"datasource": ds_brief(&row), "table": table}),
        ));
    }
    match state
        .db_sources()
        .describe_table(&row, database.as_deref(), schema.as_deref(), &table)
        .await
    {
        Ok(desc) => {
            let mut lines = Vec::new();
            lines.push(format!(
                "表 {}（{}）：{} 列{}",
                desc.table,
                desc.database.as_deref().unwrap_or("-"),
                desc.columns.len(),
                if desc.indexes.is_empty() {
                    String::new()
                } else {
                    format!("，{} 个索引", desc.indexes.len())
                }
            ));
            for c in &desc.columns {
                lines.push(format!(
                    "- {}{} {}{}{}",
                    c.name,
                    if c.primary_key { " [PK]" } else { "" },
                    c.data_type,
                    if c.nullable { " NULL" } else { " NOT NULL" },
                    c.default
                        .as_ref()
                        .map(|d| format!(" DEFAULT {d}"))
                        .unwrap_or_default()
                ));
            }
            for idx in &desc.indexes {
                lines.push(format!("索引: {idx}"));
            }
            let text = lines.join("\n");
            let table_name = desc.table.clone();
            Ok((
                tool_ok(
                    text,
                    json!({
                        "status": "ok",
                        "datasource": ds_brief(&row),
                        "table": table_name,
                        "description": desc,
                    }),
                ),
                false,
            ))
        }
        Err(e) => Ok(ds_tool_err(
            format!("查看表结构失败：{}", e.message),
            json!({
                "error_kind": db_error_kind_label(&e.kind),
                "datasource": ds_brief(&row),
                "table": table,
            }),
        )),
    }
}

fn format_query_text(r: &DbQueryResult) -> String {
    let mut out = format!(
        "只读查询成功（{}，耗时 {} ms，返回 {} 行{}）。\n",
        r.statement_kind,
        r.duration_ms,
        r.row_count,
        if r.truncated {
            "，已达到上限：还有更多行未返回"
        } else {
            ""
        }
    );
    if !r.masked_columns.is_empty() {
        out.push_str(&format!("已脱敏列：{}\n", r.masked_columns.join(", ")));
    }
    if r.columns.is_empty() {
        return out;
    }
    out.push_str(&format!("列: {}\n", r.columns.join(", ")));
    const MAX_TEXT_ROWS: usize = 50;
    for (idx, row) in r.rows.iter().enumerate().take(MAX_TEXT_ROWS) {
        let mut obj = serde_json::Map::new();
        for (i, col) in r.columns.iter().enumerate() {
            obj.insert(col.clone(), row.get(i).cloned().unwrap_or(Value::Null));
        }
        out.push_str(&format!(
            "{}: {}\n",
            idx + 1,
            truncate_chars(&Value::Object(obj).to_string(), 800)
        ));
    }
    if r.rows.len() > MAX_TEXT_ROWS {
        out.push_str(&format!(
            "... 其余 {} 行见 structuredContent.rows\n",
            r.rows.len() - MAX_TEXT_ROWS
        ));
    }
    out
}

async fn tool_query_readonly(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let row = match resolve_ds_or_err(state, args) {
        Ok(r) => r,
        Err(e) => return Ok(e),
    };
    let sql = required_string(args, "sql")?;
    let database = optional_string(args, "database")?;
    let justification = optional_string(args, "justification")?;
    if let Some(j) = &justification {
        if j.chars().count() > 1000 {
            return Err(RpcError::invalid("参数 justification 不能超过 1000 个字符"));
        }
    }
    let max_rows = match args.get("max_rows") {
        None | Some(Value::Null) => None,
        _ => Some(optional_u64(args, "max_rows", 100, 1, 10_000)? as u32),
    };
    let timeout_secs = match args.get("timeout_secs") {
        None | Some(Value::Null) => None,
        _ => Some(optional_u64(args, "timeout_secs", 15, 1, 300)? as u32),
    };
    if !row.enabled {
        return Ok(ds_tool_err(
            format!(
                "数据源 {}/{} 已停用，无法查询",
                row.environment_name, row.name
            ),
            json!({"datasource": ds_brief(&row)}),
        ));
    }
    let effective_db = match row.resolve_database(database.as_deref()) {
        Ok(v) => v,
        Err(e) => return Ok(ds_tool_err(e, json!({"datasource": ds_brief(&row)}))),
    };
    let extra = json!({
        "via": "mcp",
        "tool": "query_readonly",
        "justification": justification,
    });
    match state
        .db_sources()
        .query_readonly_audited(
            &row,
            effective_db.as_deref(),
            &sql,
            max_rows,
            timeout_secs,
            actor,
            source_ip,
            extra,
        )
        .await
    {
        Ok(res) => {
            let text = format!(
                "{} / {}（数据库：{}）\n{}",
                row.environment_name,
                row.name,
                effective_db.as_deref().unwrap_or("-"),
                format_query_text(&res)
            );
            Ok((
                tool_ok(
                    text,
                    json!({
                        "status": "ok",
                        "executed": true,
                        "datasource": ds_brief(&row),
                        "database": effective_db,
                        "sql": sql,
                        "columns": res.columns,
                        "rows": res.rows,
                        "row_count": res.row_count,
                        "truncated": res.truncated,
                        "duration_ms": res.duration_ms,
                        "statement_kind": res.statement_kind,
                        "masked_columns": res.masked_columns,
                    }),
                ),
                true,
            ))
        }
        Err(e) => Ok((
            tool_err(
                format!("只读查询失败：{}", e.message),
                json!({
                    "status": "error",
                    "executed": false,
                    "error": e.message,
                    "error_kind": db_error_kind_label(&e.kind),
                    "datasource": ds_brief(&row),
                    "database": effective_db,
                }),
            ),
            true,
        )),
    }
}

async fn tool_execute_write(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let row = match resolve_ds_or_err(state, args) {
        Ok(r) => r,
        Err(e) => return Ok(e),
    };
    let sql = required_string(args, "sql")?;
    let database = optional_string(args, "database")?;
    let justification = optional_string(args, "justification")?;
    if let Some(j) = &justification {
        if j.chars().count() > 1000 {
            return Err(RpcError::invalid("参数 justification 不能超过 1000 个字符"));
        }
    }
    if !row.enabled {
        return Ok(ds_tool_err(
            format!(
                "数据源 {}/{} 已停用，无法执行写入",
                row.environment_name, row.name
            ),
            json!({"datasource": ds_brief(&row), "sql": sql}),
        ));
    }
    let assessment = match sqlguard::assess_with_disabled(&sql, &state.db().disabled_sql_rules()) {
        Ok(a) => a,
        Err(e) => {
            return Ok(ds_tool_err(
                format!("SQL 校验失败，未执行：{e}"),
                json!({"datasource": ds_brief(&row), "sql": sql}),
            ))
        }
    };
    if !assessment.is_write {
        return Ok(ds_tool_err(
            "execute_write 仅用于写入语句（INSERT / UPDATE / DELETE 及 DDL）；只读查询请使用 query_readonly"
                .to_string(),
            json!({"datasource": ds_brief(&row), "sql": sql}),
        ));
    }
    if row.mode() != DbAccessMode::Readwrite {
        return Ok(ds_tool_err(
            format!(
                "数据源「{}」为只读模式（readonly），禁止执行写操作；请管理员在「数据库」页将其切换为读写模式",
                row.name
            ),
            json!({"datasource": ds_brief(&row), "sql": sql}),
        ));
    }
    let effective_db = match row.resolve_database(database.as_deref()) {
        Ok(v) => v,
        Err(e) => return Ok(ds_tool_err(e, json!({"datasource": ds_brief(&row), "sql": sql}))),
    };

    // Dangerous write — never execute here; create an approval request.
    if assessment.requires_approval {
        let matches = assessment.reasons.clone();
        return Ok(match create_db_approval(
            state,
            &row,
            effective_db.as_deref(),
            &sql,
            actor,
            source_ip,
            justification.as_deref(),
            &matches,
        ) {
            Ok(view) => {
                let rule_names: Vec<String> = matches
                    .iter()
                    .map(|m| format!("{}（{}）", m.rule_name, m.rule_id))
                    .collect();
                let text = format!(
                    "未执行：SQL 命中危险操作规则，已拦截并创建人工审批单。\n\
                     approval_id: {}\n\
                     目标数据源: {}/{}{}\n\
                     命中规则: {}\n\
                     过期时间: {}（超时 {} 秒；超时未处理将自动拒绝，SQL 不会执行）\n\
                     接下来请调用 get_approval(approval_id=\"{}\") 查询结果：人工批准后系统会自动执行原 SQL；被拒绝或超时则不会执行。不要假设已执行，也不要重复提交。",
                    view.id,
                    row.environment_name,
                    row.name,
                    effective_db
                        .as_ref()
                        .map(|d| format!("（数据库：{d}）"))
                        .unwrap_or_default(),
                    if rule_names.is_empty() {
                        "-".to_string()
                    } else {
                        rule_names.join("、")
                    },
                    view.expires_at,
                    view.timeout_secs,
                    view.id
                );
                (
                    tool_ok(
                        text,
                        json!({
                            "status": "approval_required",
                            "executed": false,
                            "approval_required": true,
                            "approval_id": view.id,
                            "expires_at": view.expires_at,
                            "timeout_secs": view.timeout_secs,
                            "kind": "db",
                            "datasource": ds_brief(&row),
                            "database": effective_db,
                            "sql": sql,
                            "justification": view.justification,
                            "matches": matches,
                            "message": "SQL 命中危险操作规则，未执行；等待人工在管理界面批准后由网关执行，超时未处理自动拒绝。",
                        }),
                    ),
                    true,
                )
            }
            Err(e) => (
                tool_err(
                    format!("创建审批单失败，SQL 未执行：{e}"),
                    json!({
                        "status": "error",
                        "executed": false,
                        "error": e,
                        "datasource": ds_brief(&row),
                        "database": effective_db,
                        "sql": sql,
                        "matches": matches,
                    }),
                ),
                false,
            ),
        });
    }

    let extra = json!({
        "via": "mcp",
        "tool": "execute_write",
        "justification": justification,
    });
    match state
        .db_sources()
        .execute_write_audited(
            &row,
            effective_db.as_deref(),
            &sql,
            actor,
            source_ip,
            extra,
        )
        .await
    {
        Ok(res) => {
            let text = format!(
                "写入成功：{} / {}（数据库：{}）\n{}（耗时 {} ms，影响 {} 行）",
                row.environment_name,
                row.name,
                effective_db.as_deref().unwrap_or("-"),
                res.message,
                res.duration_ms,
                res.affected_rows
            );
            Ok((
                tool_ok(
                    text,
                    json!({
                        "status": "executed",
                        "executed": true,
                        "approval_required": false,
                        "datasource": ds_brief(&row),
                        "database": effective_db,
                        "sql": sql,
                        "statement_kind": res.statement_kind,
                        "affected_rows": res.affected_rows,
                        "duration_ms": res.duration_ms,
                        "message": res.message,
                    }),
                ),
                true,
            ))
        }
        Err(e) => Ok((
            tool_err(
                format!("写入失败：{}", e.message),
                json!({
                    "status": "error",
                    "executed": false,
                    "error": e.message,
                    "error_kind": db_error_kind_label(&e.kind),
                    "datasource": ds_brief(&row),
                    "database": effective_db,
                    "sql": sql,
                }),
            ),
            true,
        )),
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
                "instructions": INSTRUCTIONS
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

// ---------------------------------------------------------------------------
// Streamable HTTP endpoint (/mcp)
// ---------------------------------------------------------------------------

fn json_response(status: StatusCode, headers: HeaderMap, value: &Value) -> Response {
    let body = serde_json::to_string(value).unwrap_or_else(|_| "{}".into());
    let mut headers = headers;
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    (status, headers, body).into_response()
}

fn rpc_error_body(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message.into()}
    })
}

fn audit_mcp_unauthorized(state: &AppState, source_ip: Option<&str>, path: &str, reason: &str) {
    let ev = AuditEvent::new("security", "mcp.unauthorized", "anonymous")
        .level("warn")
        .status("denied")
        .source_ip(source_ip.map(str::to_string))
        .detail(json!({"path": path, "reason": reason}));
    let _ = state.db().insert_audit(&ev);
}

fn audit_mcp_forbidden(
    state: &AppState,
    source_ip: Option<&str>,
    path: &str,
    actor: &str,
    reason: &str,
) {
    let ev = AuditEvent::new("security", "mcp.forbidden", actor)
        .level("warn")
        .status("denied")
        .source_ip(source_ip.map(str::to_string))
        .detail(json!({"path": path, "reason": reason}));
    let _ = state.db().insert_audit(&ev);
}

fn mcp_ip_blocked_response(
    state: &AppState,
    source_ip: Option<&str>,
    endpoint: McpEndpoint,
    reason: IpDenyReason,
) -> Response {
    let ip = source_ip.unwrap_or("").to_string();
    let ev = AuditEvent::new("security", "mcp.ip_blocked", "anonymous")
        .level("warn")
        .status("denied")
        .source_ip(Some(ip.clone()))
        .detail(json!({
            "path": endpoint.label(),
            "ip": ip,
            "reason": reason.as_str(),
        }));
    let _ = state.db().insert_audit(&ev);
    json_response(
        StatusCode::FORBIDDEN,
        HeaderMap::new(),
        &rpc_error_body(
            Value::Null,
            -32003,
            format!(
                "Forbidden: {}（来源 {}，端点 {}）",
                reason.message(),
                ip,
                endpoint.label()
            ),
        ),
    )
}

/// Enforce the LAN access capability and IP allow/deny lists for MCP requests
/// arriving from non-loopback peers. Loopback (and test/embedded calls without
/// peer information) always pass.
fn mcp_lan_gate(
    state: &AppState,
    source_ip: Option<&str>,
    endpoint: McpEndpoint,
) -> Option<Response> {
    let raw = source_ip?;
    let Ok(parsed) = raw.trim().parse::<IpAddr>() else {
        return Some(mcp_ip_blocked_response(
            state,
            source_ip,
            endpoint,
            IpDenyReason::InvalidIp,
        ));
    };
    let ip = netaccess::canonical_ip(parsed);
    if ip.is_loopback() {
        return None;
    }
    if !state.db().lan_access_enabled() {
        return Some(mcp_ip_blocked_response(
            state,
            source_ip,
            endpoint,
            IpDenyReason::LanDisabled,
        ));
    }
    let mode = LanIpMode::from_setting(Some(&state.db().lan_ip_mode_raw()));
    let whitelist = state.db().lan_whitelist();
    let blacklist = state.db().lan_blacklist();
    if let Err(reason) = netaccess::check_ip_policy(mode, &whitelist, &blacklist, ip) {
        return Some(mcp_ip_blocked_response(state, source_ip, endpoint, reason));
    }
    None
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let token = token.trim();
        if !token.is_empty() {
            return Some(token);
        }
    }
    None
}

fn unauthorized_response(
    state: &AppState,
    source_ip: Option<&str>,
    path: &str,
    reason: &str,
) -> Response {
    audit_mcp_unauthorized(state, source_ip, path, reason);
    let mut headers = HeaderMap::new();
    headers.insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"ssh-mcp-gateway\""),
    );
    json_response(
        StatusCode::UNAUTHORIZED,
        headers,
        &rpc_error_body(Value::Null, UNAUTHORIZED, "Unauthorized: invalid or missing MCP bearer token"),
    )
}

fn forbidden_response(
    state: &AppState,
    source_ip: Option<&str>,
    endpoint: McpEndpoint,
    actor: &str,
    reason: &str,
) -> Response {
    audit_mcp_forbidden(state, source_ip, endpoint.label(), actor, reason);
    json_response(
        StatusCode::FORBIDDEN,
        HeaderMap::new(),
        &rpc_error_body(
            Value::Null,
            -32003,
            format!(
                "Forbidden: {}（端点 {}）",
                reason,
                endpoint.label()
            ),
        ),
    )
}

/// POST /mcp — stateless Streamable HTTP JSON-RPC endpoint (all tools the
/// token's scopes allow).
pub async fn mcp_post(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp_post_endpoint(state, client_ip, headers, body, McpEndpoint::All).await
}

/// POST /mcp/ssh — SSH-only endpoint (requires the `ssh` scope).
pub async fn mcp_post_ssh(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp_post_endpoint(state, client_ip, headers, body, McpEndpoint::Ssh).await
}

/// POST /mcp/db — database-only endpoint (requires `db:read` or `db:write`).
pub async fn mcp_post_db(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp_post_endpoint(state, client_ip, headers, body, McpEndpoint::Db).await
}

async fn mcp_post_endpoint(
    state: AppState,
    client_ip: ClientIp,
    headers: HeaderMap,
    body: Bytes,
    endpoint: McpEndpoint,
) -> Response {
    let source_ip = client_ip.0;
    if let Some(resp) = mcp_lan_gate(&state, source_ip.as_deref(), endpoint) {
        return resp;
    }

    let Some(token) = bearer_token(&headers) else {
        return unauthorized_response(&state, source_ip.as_deref(), endpoint.label(), "missing bearer token");
    };
    let auth = match state.authenticate_mcp_token(token, source_ip.as_deref()) {
        Ok(auth) => auth,
        Err(reason) => return unauthorized_response(&state, source_ip.as_deref(), endpoint.label(), reason),
    };
    if !endpoint_authorized(endpoint, &auth) {
        return forbidden_response(
            &state,
            source_ip.as_deref(),
            endpoint,
            &auth.actor,
            "当前令牌的权限范围不允许访问该端点",
        );
    }
    tracing::debug!(token = %auth.token_name, actor = %auth.actor, endpoint = endpoint.label(), "authenticated MCP request");

    if let Some(ct) = headers.get(CONTENT_TYPE) {
        let ct = ct.to_str().unwrap_or("").to_ascii_lowercase();
        if !ct.starts_with("application/json") {
            return json_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                HeaderMap::new(),
                &rpc_error_body(Value::Null, INVALID_REQUEST, "Content-Type must be application/json"),
            );
        }
    }

    let message: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                HeaderMap::new(),
                &rpc_error_body(Value::Null, PARSE_ERROR, format!("Parse error: {e}")),
            );
        }
    };

    if message.is_array() {
        return json_response(
            StatusCode::BAD_REQUEST,
            HeaderMap::new(),
            &rpc_error_body(
                Value::Null,
                INVALID_REQUEST,
                "JSON-RPC batching is not supported; send one request per POST",
            ),
        );
    }

    let Some(obj) = message.as_object() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            HeaderMap::new(),
            &rpc_error_body(Value::Null, INVALID_REQUEST, "Invalid Request: expected a JSON object"),
        );
    };

    let id = obj.get("id").cloned();
    let id_for_error = id.clone().unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return json_response(
            StatusCode::OK,
            HeaderMap::new(),
            &rpc_error_body(id_for_error, INVALID_REQUEST, "Invalid Request: jsonrpc must be \"2.0\""),
        );
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return json_response(
            StatusCode::OK,
            HeaderMap::new(),
            &rpc_error_body(id_for_error, INVALID_REQUEST, "Invalid Request: method must be a string"),
        );
    };

    // Notifications (no id) are acknowledged with 202 and produce no body.
    if id.is_none() {
        return (StatusCode::ACCEPTED, HeaderMap::new(), String::new()).into_response();
    }
    let id = id.unwrap_or(Value::Null);
    if !(id.is_null() || id.is_string() || id.is_number()) {
        return json_response(
            StatusCode::OK,
            HeaderMap::new(),
            &rpc_error_body(Value::Null, INVALID_REQUEST, "Invalid Request: id must be a string, number or null"),
        );
    }

    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    // Attribute the call to the token's client (e.g. `mcp:Cursor`) so audit
    // records and approval requests show which AI client performed the action.
    let response =
        match dispatch_request(&state, &auth, endpoint, source_ip.as_deref(), method, &params).await {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(e) => rpc_error_body(id, e.code, e.message),
    };
    json_response(StatusCode::OK, HeaderMap::new(), &response)
}

fn require_bearer(
    state: &AppState,
    headers: &HeaderMap,
    source_ip: Option<&str>,
    endpoint: McpEndpoint,
) -> Result<McpAuth, Response> {
    if let Some(resp) = mcp_lan_gate(state, source_ip, endpoint) {
        return Err(resp);
    }
    let Some(token) = bearer_token(headers) else {
        return Err(unauthorized_response(state, source_ip, endpoint.label(), "missing bearer token"));
    };
    let auth = state
        .authenticate_mcp_token(token, source_ip)
        .map_err(|reason| unauthorized_response(state, source_ip, endpoint.label(), reason))?;
    if !endpoint_authorized(endpoint, &auth) {
        return Err(forbidden_response(
            state,
            source_ip,
            endpoint,
            &auth.actor,
            "当前令牌的权限范围不允许访问该端点",
        ));
    }
    Ok(auth)
}

async fn mcp_get_endpoint(
    state: AppState,
    client_ip: ClientIp,
    headers: HeaderMap,
    endpoint: McpEndpoint,
) -> Response {
    let source_ip = client_ip.0;
    if let Err(resp) = require_bearer(&state, &headers, source_ip.as_deref(), endpoint) {
        return resp;
    }
    let mut h = HeaderMap::new();
    h.insert(axum::http::header::ALLOW, HeaderValue::from_static("POST"));
    json_response(
        StatusCode::METHOD_NOT_ALLOWED,
        h,
        &rpc_error_body(
            Value::Null,
            INVALID_REQUEST,
            format!(
                "Method Not Allowed: this stateless MCP server does not provide a GET SSE stream; POST JSON-RPC requests to {}",
                endpoint.label()
            ),
        ),
    )
}

async fn mcp_delete_endpoint(
    state: AppState,
    client_ip: ClientIp,
    headers: HeaderMap,
    endpoint: McpEndpoint,
) -> Response {
    let source_ip = client_ip.0;
    if let Err(resp) = require_bearer(&state, &headers, source_ip.as_deref(), endpoint) {
        return resp;
    }
    let mut h = HeaderMap::new();
    h.insert(axum::http::header::ALLOW, HeaderValue::from_static("POST"));
    json_response(
        StatusCode::METHOD_NOT_ALLOWED,
        h,
        &rpc_error_body(
            Value::Null,
            INVALID_REQUEST,
            "Method Not Allowed: sessions are not used; nothing to terminate",
        ),
    )
}

/// GET /mcp (and /mcp/ssh, /mcp/db) — stateless, no standalone SSE stream.
pub async fn mcp_get(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_get_endpoint(state, client_ip, headers, McpEndpoint::All).await
}

pub async fn mcp_get_ssh(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_get_endpoint(state, client_ip, headers, McpEndpoint::Ssh).await
}

pub async fn mcp_get_db(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_get_endpoint(state, client_ip, headers, McpEndpoint::Db).await
}

/// DELETE /mcp (and /mcp/ssh, /mcp/db) — nothing to terminate.
pub async fn mcp_delete(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_delete_endpoint(state, client_ip, headers, McpEndpoint::All).await
}

pub async fn mcp_delete_ssh(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_delete_endpoint(state, client_ip, headers, McpEndpoint::Ssh).await
}

pub async fn mcp_delete_db(
    State(state): State<AppState>,
    client_ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    mcp_delete_endpoint(state, client_ip, headers, McpEndpoint::Db).await
}

// ---------------------------------------------------------------------------
// stdio <-> Streamable HTTP bridge (`ssh-mcp-gateway mcp`)
// ---------------------------------------------------------------------------

/// Parsed `http://host[:port][/path]` endpoint for the stdio bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpEndpoint {
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub path: String,
}

pub fn parse_http_endpoint(endpoint: &str) -> Result<HttpEndpoint, String> {
    let trimmed = endpoint.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Err(
            "stdio 代理仅支持 http:// 端点（用于连接本机网关）。如需通过 HTTPS 访问远程网关，请让 MCP 客户端直接使用 Streamable HTTP 连接"
                .into(),
        );
    }
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("MCP 端点格式无效（需要 http://host:port/mcp）：{endpoint}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/mcp"),
    };
    if authority.is_empty() {
        return Err("MCP 端点缺少主机名".into());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal: [::1]:8787
        let end = stripped
            .find(']')
            .ok_or_else(|| "IPv6 地址格式无效".to_string())?;
        let host = &stripped[..end];
        let rest = &stripped[end + 1..];
        let port = match rest.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "端口无效".to_string())?,
            None => 80,
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| format!("端口无效：{p}"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err("MCP 端点缺少主机名".into());
    }
    Ok(HttpEndpoint {
        host,
        port,
        authority: authority.to_string(),
        path: path.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_mcp_auth() -> McpAuth {
        McpAuth {
            token_name: "test".into(),
            actor: "mcp".into(),
            scopes: crate::models::ALL_TOKEN_SCOPES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }

    #[test]
    fn parses_http_endpoints() {
        let ep = parse_http_endpoint("http://127.0.0.1:8787/mcp").unwrap();
        assert_eq!(ep.host, "127.0.0.1");
        assert_eq!(ep.port, 8787);
        assert_eq!(ep.path, "/mcp");
        let ep = parse_http_endpoint("http://localhost").unwrap();
        assert_eq!(ep.port, 80);
        assert_eq!(ep.path, "/mcp");
        let ep = parse_http_endpoint("http://[::1]:9000/custom").unwrap();
        assert_eq!(ep.host, "::1");
        assert_eq!(ep.port, 9000);
        assert_eq!(ep.path, "/custom");
        assert!(parse_http_endpoint("https://example.com/mcp").is_err());
        assert!(parse_http_endpoint("ftp://x").is_err());
    }

    #[test]
    fn tools_list_has_unique_names_and_required_exec_fields() {
        let tools = tools_json();
        let arr = tools.as_array().unwrap();
        let names: Vec<&str> = arr.iter().map(|t| t["name"].as_str().unwrap()).collect();
        for name in ["ssh_exec", "get_approval", "list_hosts", "list_environments", "host_status", "reconnect_host", "list_audit_logs"] {
            assert!(names.contains(&name), "missing tool {name}");
        }
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len());
        let exec = arr.iter().find(|t| t["name"] == "ssh_exec").unwrap();
        assert_eq!(exec["inputSchema"]["required"], json!(["host", "command"]));
    }

    #[test]
    fn argument_helpers_validate_ranges() {
        let args = json!({"host":"web-1","command":"uname -a","timeout_secs": 30});
        assert_eq!(required_string(&args, "host").unwrap(), "web-1");
        assert_eq!(optional_u64(&args, "timeout_secs", 60, 1, 600).unwrap(), 30);
        assert!(optional_u64(&args, "timeout_secs", 60, 1, 600).is_ok());
        let bad = json!({"timeout_secs": 0});
        assert!(optional_u64(&bad, "timeout_secs", 60, 1, 600).is_err());
        let bad = json!({"timeout_secs": "30"});
        assert!(optional_u64(&bad, "timeout_secs", 60, 1, 600).is_err());
        assert!(required_string(&json!({"host":"  "}), "host").is_err());
    }

    fn sample_host(env_id: &str) -> HostRow {
        HostRow {
            id: crate::db::new_id(),
            environment_id: env_id.into(),
            environment_name: "prod".into(),
            name: "web-1".into(),
            host: "127.0.0.1".into(),
            port: 1,
            username: "root".into(),
            auth_type: "password".into(),
            password_enc: None,
            private_key_enc: None,
            passphrase_enc: None,
            host_key_policy: "accept_new".into(),
            host_key_fingerprint: None,
            keepalive_interval_secs: 30,
            keepalive_max_missed: 3,
            connect_timeout_secs: 1,
            max_sessions: 4,
            auto_connect: false,
            enabled: true,
            description: None,
            created_at: crate::db::now_iso(),
            updated_at: crate::db::now_iso(),
        }
    }

    fn audit_page(state: &AppState, category: &str) -> crate::audit::AuditPage {
        state
            .db()
            .query_audit(&AuditFilter {
                category: Some(category.into()),
                limit: Some(100),
                ..Default::default()
            })
            .unwrap()
    }

    #[test]
    fn tool_summary_describes_arguments() {
        assert_eq!(
            mcp_tool_summary("host_status", &json!({"environment": "uat", "host": "app-1"})),
            "environment=uat host=app-1"
        );
        assert_eq!(
            mcp_tool_summary("list_hosts", &json!({"environment": "uat"})),
            "environment=uat"
        );
        assert_eq!(mcp_tool_summary("list_environments", &json!({})), "列出全部环境");
        assert_eq!(
            mcp_tool_summary("get_approval", &json!({"approval_id": "apr_123"})),
            "approval_id=apr_123"
        );
        assert_eq!(mcp_tool_summary("list_audit_logs", &json!({})), "查询审计日志");
        let with_cmd = mcp_tool_summary("ssh_exec", &json!({"host": "app-1", "command": "uname -a"}));
        assert_eq!(with_cmd, "host=app-1 command=uname -a");
    }

    #[tokio::test]
    async fn mcp_tool_calls_are_audited_with_meaningful_summary_and_target() {
        let dir = tempfile::TempDir::new().unwrap();
        let runtime = crate::gateway::RuntimeConfig {
            data_dir: dir.path().to_path_buf(),
            bind: "127.0.0.1:0".into(),
            ui_enabled: true,
            public_url: None,
            cookie_secure: false,
        };
        let gw = crate::gateway::Gateway::init(crate::gateway::InitOptions {
            runtime,
            startup_admin_password: Some("test-password-123".into()),
            mcp_token_override: Some("test-token-1234567890".into()),
        })
        .await
        .unwrap();
        let state = gw.state;
        let env = state.db().create_environment("UAT", None).unwrap();
        let host = sample_host(&env.id);
        state.db().insert_host(&host).unwrap();

        // Read-only tool: one mcp/tools/call record with tool, summary and resolved target.
        let params = json!({"name": "host_status", "arguments": {"host": "web-1"}});
        dispatch_request(&state, &test_mcp_auth(), McpEndpoint::All, Some("127.0.0.1"), "tools/call", &params)
            .await
            .unwrap();
        let page = audit_page(&state, "mcp");
        assert_eq!(page.total, 1, "expected exactly one mcp audit record");
        let item = &page.items[0];
        assert_eq!(item.action, "tools/call");
        assert_eq!(item.category, "mcp");
        assert_eq!(item.host_name.as_deref(), Some("web-1"));
        assert_eq!(item.environment_name.as_deref(), Some("UAT"));
        let detail = item.detail.as_ref().unwrap();
        assert_eq!(detail["tool"], json!("host_status"));
        assert_eq!(detail["summary"], json!("host=web-1"));

        // ssh_exec that hits a dangerous-rule (approval flow): only the dedicated
        // approval record is written, no duplicate generic tools/call record.
        let params = json!({
            "name": "ssh_exec",
            "arguments": {"host": "web-1", "command": "rm -rf /"}
        });
        dispatch_request(&state, &test_mcp_auth(), McpEndpoint::All, Some("127.0.0.1"), "tools/call", &params)
            .await
            .unwrap();
        assert_eq!(
            audit_page(&state, "mcp").total,
            1,
            "ssh_exec must not add a duplicate mcp tools/call record"
        );
        let approvals = audit_page(&state, "approval");
        assert_eq!(approvals.total, 1);
        assert_eq!(approvals.items[0].action, "requested");
        assert_eq!(approvals.items[0].command.as_deref(), Some("rm -rf /"));

        // ssh_exec targeting an unknown host: no ssh.exec record exists, so the
        // generic record is kept and filled with tool/command/target/summary.
        let params = json!({
            "name": "ssh_exec",
            "arguments": {"host": "ghost-host", "command": "uptime"}
        });
        dispatch_request(&state, &test_mcp_auth(), McpEndpoint::All, Some("127.0.0.1"), "tools/call", &params)
            .await
            .unwrap();
        let page = audit_page(&state, "mcp");
        assert_eq!(page.total, 2);
        let latest = &page.items[0];
        assert_eq!(latest.host_name.as_deref(), Some("ghost-host"));
        assert_eq!(latest.command.as_deref(), Some("uptime"));
        let detail = latest.detail.as_ref().unwrap();
        assert_eq!(detail["tool"], json!("ssh_exec"));
        assert!(detail["summary"].as_str().unwrap().contains("uptime"));
        assert!(detail["summary"].as_str().unwrap().contains("失败"));

        state.shutdown().await;
    }

    #[test]
    fn tools_and_access_are_scoped_by_endpoint_and_token_scopes() {
        let all: Vec<String> = crate::models::ALL_TOKEN_SCOPES.iter().map(|s| s.to_string()).collect();
        let names = |v: Value| -> Vec<String> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_string())
                .collect()
        };
        let ssh_tools = names(tools_json_filtered(McpEndpoint::Ssh, &all));
        assert!(ssh_tools.contains(&"ssh_exec".to_string()));
        assert!(ssh_tools.contains(&"get_approval".to_string()));
        assert!(!ssh_tools.contains(&"query_readonly".to_string()));
        assert!(!ssh_tools.contains(&"execute_write".to_string()));
        let db_tools = names(tools_json_filtered(McpEndpoint::Db, &all));
        assert!(db_tools.contains(&"query_readonly".to_string()));
        assert!(db_tools.contains(&"execute_write".to_string()));
        assert!(!db_tools.contains(&"ssh_exec".to_string()));

        let read_only: Vec<String> = vec![SCOPE_DB_READ.to_string()];
        let read_tools = names(tools_json_filtered(McpEndpoint::Db, &read_only));
        assert!(read_tools.contains(&"query_readonly".to_string()));
        assert!(!read_tools.contains(&"execute_write".to_string()));

        let db_auth = McpAuth {
            token_name: "reader".into(),
            actor: "mcp:reader".into(),
            scopes: read_only,
        };
        assert!(tool_access_denied(McpEndpoint::All, &db_auth, "query_readonly").is_none());
        assert!(tool_access_denied(McpEndpoint::All, &db_auth, "execute_write").is_some());
        assert!(tool_access_denied(McpEndpoint::All, &db_auth, "ssh_exec").is_some());
        assert!(tool_access_denied(McpEndpoint::Ssh, &db_auth, "get_approval").is_none());
        assert!(tool_access_denied(McpEndpoint::Db, &db_auth, "get_approval").is_none());
        assert!(!endpoint_authorized(McpEndpoint::Ssh, &db_auth));
        assert!(endpoint_authorized(McpEndpoint::Db, &db_auth));
    }

    fn sqlite_ds_row(id: &str, env_id: &str, path: &str, mode: DbAccessMode) -> DataSourceRow {
        DataSourceRow {
            id: id.into(),
            environment_id: env_id.into(),
            environment_name: "dev".into(),
            name: if mode == DbAccessMode::Readwrite { "rw-sqlite" } else { "ro-sqlite" }.into(),
            db_type: "sqlite".into(),
            host: String::new(),
            port: 0,
            database_name: String::new(),
            username: String::new(),
            password_enc: None,
            sqlite_path: path.into(),
            extra_options: "{}".into(),
            mode: mode.as_str().into(),
            max_rows: 50,
            timeout_seconds: 10,
            connect_timeout_secs: 5,
            keepalive_enabled: false,
            keepalive_interval_secs: 30,
            keepalive_max_missed: 3,
            allowed_databases: vec![],
            masked_columns: vec![],
            enabled: true,
            description: None,
            created_at: crate::db::now_iso(),
            updated_at: crate::db::now_iso(),
        }
    }

    #[tokio::test]
    async fn sqlite_db_tools_query_write_scope_and_approval_flow() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("shop.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE orders (id INTEGER PRIMARY KEY, name TEXT NOT NULL, amount REAL);
                 INSERT INTO orders (id, name, amount) VALUES (1, 'alpha', 10.5), (2, 'beta', 20.0);",
            )
            .unwrap();
        }
        let runtime = crate::gateway::RuntimeConfig {
            data_dir: dir.path().join("gateway"),
            bind: "127.0.0.1:0".into(),
            ui_enabled: true,
            public_url: None,
            cookie_secure: false,
        };
        std::fs::create_dir_all(&runtime.data_dir).unwrap();
        let gw = crate::gateway::Gateway::init(crate::gateway::InitOptions {
            runtime,
            startup_admin_password: Some("test-password-123".into()),
            mcp_token_override: None,
        })
        .await
        .unwrap();
        let state = gw.state;
        let env = state.db().create_environment("dev", None).unwrap();
        let path_str = db_path.to_string_lossy().to_string();
        let ro = sqlite_ds_row("ds-ro", &env.id, &path_str, DbAccessMode::Readonly);
        let rw = sqlite_ds_row("ds-rw", &env.id, &path_str, DbAccessMode::Readwrite);
        state.db().insert_datasource(&ro).unwrap();
        state.db().insert_datasource(&rw).unwrap();

        let call = |name: &'static str, args: Value| {
            let state = state.clone();
            async move {
                let params = json!({"name": name, "arguments": args});
                let value = dispatch_request(&state, &test_mcp_auth(), McpEndpoint::All, Some("127.0.0.1"), "tools/call", &params)
                    .await
                    .unwrap();
                value
            }
        };

        // list_datasources / list_tables / describe_table
        let res = call("list_datasources", json!({})).await;
        assert_eq!(res["structuredContent"]["datasources"].as_array().unwrap().len(), 2);
        let res = call("list_tables", json!({"datasource": "ro-sqlite"})).await;
        assert_eq!(res["structuredContent"]["total"], json!(1));
        assert_eq!(res["structuredContent"]["tables"][0]["name"], json!("orders"));
        let res = call("describe_table", json!({"datasource": "ro-sqlite", "table": "orders"})).await;
        assert_eq!(res["structuredContent"]["description"]["columns"].as_array().unwrap().len(), 3);

        // query_readonly works on the readonly datasource and returns rows.
        let res = call("query_readonly", json!({
            "datasource": "ro-sqlite",
            "sql": "SELECT id, name FROM orders ORDER BY id"
        })).await;
        assert_eq!(res["isError"], json!(false));
        assert_eq!(res["structuredContent"]["row_count"], json!(2));
        assert_eq!(res["structuredContent"]["rows"][0][1], json!("alpha"));
        // A write statement is rejected by query_readonly.
        let res = call("query_readonly", json!({
            "datasource": "ro-sqlite",
            "sql": "DELETE FROM orders"
        })).await;
        assert_eq!(res["isError"], json!(true));
        assert!(res["structuredContent"]["error"].as_str().unwrap().contains("只读"));

        // execute_write is refused on the readonly datasource.
        let res = call("execute_write", json!({
            "datasource": "ro-sqlite",
            "sql": "INSERT INTO orders (id, name, amount) VALUES (3, 'gamma', 1.0)"
        })).await;
        assert_eq!(res["isError"], json!(true));
        assert!(res["structuredContent"]["error"].as_str().unwrap().contains("只读模式"));

        // Simple INSERT on the readwrite datasource executes immediately.
        let res = call("execute_write", json!({
            "datasource": "rw-sqlite",
            "sql": "INSERT INTO orders (id, name, amount) VALUES (3, 'gamma', 1.0)"
        })).await;
        assert_eq!(res["isError"], json!(false));
        assert_eq!(res["structuredContent"]["status"], json!("executed"));
        assert_eq!(res["structuredContent"]["affected_rows"], json!(1));

        // DELETE without WHERE needs approval and must NOT execute yet.
        let res = call("execute_write", json!({
            "datasource": "rw-sqlite",
            "sql": "DELETE FROM orders",
            "justification": "cleanup test rows"
        })).await;
        assert_eq!(res["isError"], json!(false));
        assert_eq!(res["structuredContent"]["status"], json!("approval_required"));
        let approval_id = res["structuredContent"]["approval_id"].as_str().unwrap().to_string();
        {
            let page = state.db().list_approvals(Some("pending"), 10, 0).unwrap();
            assert_eq!(page.items.len(), 1);
            assert_eq!(page.items[0].kind, "db");
            assert_eq!(page.items[0].datasource_name.as_deref(), Some("rw-sqlite"));
        }
        // Table still has 3 rows.
        let res = call("query_readonly", json!({
            "datasource": "rw-sqlite",
            "sql": "SELECT COUNT(*) AS n FROM orders"
        })).await;
        assert_eq!(res["structuredContent"]["rows"][0][0], json!(3));

        // Approving runs the stored SQL once and stores the DbExecResult.
        let view = crate::gateway::approve_approval(&state, &approval_id, "admin", Some("ok"), None)
            .await
            .unwrap();
        assert_eq!(view.status, ApprovalStatus::Approved);
        let db_res = view.db_result.expect("db result recorded");
        assert_eq!(db_res.affected_rows, 3);
        let res = call("get_approval", json!({"approval_id": approval_id})).await;
        assert_eq!(res["structuredContent"]["kind"], json!("db"));
        assert_eq!(res["structuredContent"]["executed"], json!(true));
        assert_eq!(res["structuredContent"]["db_result"]["affected_rows"], json!(3));

        let res = call("query_readonly", json!({
            "datasource": "rw-sqlite",
            "sql": "SELECT COUNT(*) AS n FROM orders"
        })).await;
        assert_eq!(res["structuredContent"]["rows"][0][0], json!(0));

        // A token with only db:read cannot call execute_write.
        let reader = McpAuth {
            token_name: "reader".into(),
            actor: "mcp:reader".into(),
            scopes: vec![SCOPE_DB_READ.to_string()],
        };
        let params = json!({"name": "execute_write", "arguments": {
            "datasource": "rw-sqlite",
            "sql": "INSERT INTO orders (id, name, amount) VALUES (9, 'x', 0)"
        }});
        let res = dispatch_request(&state, &reader, McpEndpoint::All, Some("127.0.0.1"), "tools/call", &params)
            .await
            .unwrap();
        assert_eq!(res["isError"], json!(true));
        assert_eq!(res["structuredContent"]["status"], json!("forbidden"));

        // Audit trail: db/query, db/exec and approval records exist.
        let db_logs = audit_page(&state, "db");
        assert!(db_logs.items.iter().any(|l| l.action == "query"));
        assert!(db_logs.items.iter().any(|l| l.action == "exec"));
        let approvals = audit_page(&state, "approval");
        assert!(approvals.items.iter().any(|l| l.action == "requested"));
        assert!(approvals.items.iter().any(|l| l.action == "approved"));
        state.shutdown().await;
    }

}

/// Read a file's lines and POST each JSON-RPC message to the gateway, writing
/// responses to stdout. Used by `ssh-mcp-gateway mcp`.
pub async fn run_stdio_proxy(endpoint: &str, token: &str) -> anyhow::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let ep = parse_http_endpoint(endpoint).map_err(|e| anyhow::anyhow!(e))?;
    if token.trim().is_empty() {
        anyhow::bail!("缺少 MCP 令牌：请通过 --token 或环境变量 SSH_MCP_TOKEN 提供");
    }
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin).lines();
    let mut out = tokio::io::stdout();

    while let Some(line) = reader.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                let err = rpc_error_body(Value::Null, PARSE_ERROR, format!("Parse error: {e}"));
                out.write_all(format!("{}\n", serde_json::to_string(&err)?).as_bytes()).await?;
                out.flush().await?;
                continue;
            }
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let body = serde_json::to_string(&request)?;
        match http_post_json(&ep, token, &body).await {
            Ok((status, resp_body)) => {
                if status == 202 || resp_body.trim().is_empty() {
                    continue;
                }
                if (200..300).contains(&status) {
                    out.write_all(format!("{}\n", resp_body.trim()).as_bytes()).await?;
                } else {
                    let err = rpc_error_body(
                        id,
                        -32000,
                        format!(
                            "gateway returned HTTP {status}: {}",
                            truncate_chars(resp_body.trim(), 1000)
                        ),
                    );
                    out.write_all(format!("{}\n", serde_json::to_string(&err)?).as_bytes()).await?;
                }
            }
            Err(e) => {
                let err = rpc_error_body(
                    id,
                    -32000,
                    format!("无法连接网关 {endpoint}：{e}"),
                );
                out.write_all(format!("{}\n", serde_json::to_string(&err)?).as_bytes()).await?;
            }
        }
        out.flush().await?;
    }
    Ok(())
}

async fn http_post_json(
    ep: &HttpEndpoint,
    token: &str,
    body: &str,
) -> anyhow::Result<(u16, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((ep.host.as_str(), ep.port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("连接超时"))??;

    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ep.path,
        ep.authority,
        token,
        body.as_bytes().len(),
        body
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(660), stream.read_to_end(&mut raw))
        .await
        .map_err(|_| anyhow::anyhow!("等待网关响应超时"))??;
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("网关响应格式无效"))?;
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let body_raw = &raw[header_end + 4..];
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("无法解析 HTTP 状态行：{status_line}"))?;

    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if k == "content-length" {
                content_length = v.parse::<usize>().ok();
            }
        }
    }

    let body_out: Vec<u8> = if chunked {
        decode_chunked(body_raw)?
    } else if let Some(len) = content_length {
        body_raw[..len.min(body_raw.len())].to_vec()
    } else {
        body_raw.to_vec()
    };
    Ok((status, String::from_utf8_lossy(&body_out).into_owned()))

}

fn decode_chunked(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let Some(rel_end) = find_crlf(bytes, pos) else {
            break;
        };
        let size_line = std::str::from_utf8(&bytes[pos..rel_end]).unwrap_or("");
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| anyhow::anyhow!("无效的 chunk 长度：{size_hex}"))?;
        pos = rel_end + 2;
        if size == 0 {
            break;
        }
        let end = (pos + size).min(bytes.len());
        out.extend_from_slice(&bytes[pos..end]);
        pos = (end + 2).min(bytes.len());
    }
    Ok(out)
}

fn find_crlf(bytes: &[u8], from: usize) -> Option<usize> {
    bytes
        .get(from..)?
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| p + from)
}

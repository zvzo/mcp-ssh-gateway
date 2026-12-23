//! MCP interface: JSON-RPC protocol, tool registry, Streamable HTTP transport
//! (stateless) and a small stdio <-> HTTP bridge.
//!
//! Supported JSON-RPC methods: initialize, ping, tools/list, tools/call and
//! notifications (accepted with 202). Tool calls are audited; dangerous
//! commands are routed through policy evaluation and the approval workflow.
//!
//! Layout: `protocol` (transport-agnostic JSON-RPC dispatch), `tools` (tool
//! specs, schemas, handlers and the single `dispatch_tool` entry point),
//! `audit` (tool-call audit records), `http` (Streamable HTTP endpoints and
//! router) and `stdio` (the local bridge). Adding a capability only requires
//! touching `tools` and, when needed, a service in `gateway`/`dbconn`/`ssh`.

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
    list_host_views, refresh_approval, AppState, McpAuth,
};
use crate::http::ClientIp;
use crate::models::{
    ApprovalStatus, ApprovalView, DataSourceRow, DbAccessMode, DbQueryResult, DbTableInfo,
    ExecOutcome, ExecRequest, HostView, RuleAction, RuleMatch, MAX_OUTPUT_BYTES_LIMIT,
    MIN_OUTPUT_BYTES_LIMIT,
};
use crate::netaccess::{self, IpDenyReason, LanIpMode};
use crate::policy;
use crate::sqlguard;
use crate::ssh::SshErrorKind;

pub const SERVER_NAME: &str = crate::APP_NAME;
pub const SERVER_VERSION: &str = crate::APP_VERSION;
pub const LATEST_PROTOCOL_VERSION: &str = "2025-11-25";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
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

mod audit;
mod http;
mod protocol;
mod stdio;
mod tools;

pub use http::router;
pub use protocol::dispatch_request;
pub use stdio::{parse_http_endpoint, run_stdio_proxy, HttpEndpoint};
pub use tools::{tools_json, tools_json_filtered};

#[cfg(test)]
pub(crate) use audit::mcp_tool_summary;
#[cfg(test)]
pub(crate) use protocol::{optional_u64, required_string};
#[cfg(test)]
pub(crate) use tools::{endpoint_authorized, tool_access_denied, TOOL_SPECS};
#[cfg(test)]
use crate::models::SCOPE_DB_READ;

#[cfg(test)]
mod tests;

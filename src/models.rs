//! Shared domain models for hosts, rules, approvals and command execution.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::normalize_fingerprint;

pub const DEFAULT_KEEPALIVE_INTERVAL_SECS: u32 = 30;
pub const DEFAULT_KEEPALIVE_MAX_MISSED: u32 = 3;
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u32 = 10;
pub const DEFAULT_MAX_SESSIONS: u32 = 4;
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const MAX_OUTPUT_BYTES_LIMIT: usize = 4 * 1024 * 1024;
pub const MIN_OUTPUT_BYTES_LIMIT: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthType {
    Password,
    PrivateKey,
}

impl AuthType {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthType::Password => "password",
            AuthType::PrivateKey => "private_key",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "password" => Ok(AuthType::Password),
            "private_key" => Ok(AuthType::PrivateKey),
            other => Err(format!("unsupported auth_type: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyPolicy {
    Strict,
    AcceptNew,
    Insecure,
}

impl HostKeyPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            HostKeyPolicy::Strict => "strict",
            HostKeyPolicy::AcceptNew => "accept_new",
            HostKeyPolicy::Insecure => "insecure",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "strict" => Ok(HostKeyPolicy::Strict),
            "accept_new" => Ok(HostKeyPolicy::AcceptNew),
            "insecure" => Ok(HostKeyPolicy::Insecure),
            other => Err(format!("unsupported host_key_policy: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Environment {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub host_count: i64,
    pub datasource_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostView {
    pub id: String,
    pub environment_id: String,
    pub environment_name: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_type: AuthType,
    pub has_password: bool,
    pub has_private_key: bool,
    pub has_passphrase: bool,
    pub host_key_policy: HostKeyPolicy,
    pub host_key_fingerprint: Option<String>,
    pub keepalive_interval_secs: u32,
    pub keepalive_max_missed: u32,
    pub connect_timeout_secs: u32,
    pub max_sessions: u32,
    pub auto_connect: bool,
    pub enabled: bool,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub runtime: HostRuntime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRuntime {
    /// disabled | disconnected | connecting | online | degraded | reconnecting | offline
    pub state: String,
    pub connected_at: Option<String>,
    pub last_keepalive_at: Option<String>,
    pub last_error: Option<String>,
    pub keepalive_failures: u32,
    pub reconnect_attempts: u32,
    pub active_sessions: u32,
}

impl Default for HostRuntime {
    fn default() -> Self {
        Self {
            state: "disconnected".into(),
            connected_at: None,
            last_keepalive_at: None,
            last_error: None,
            keepalive_failures: 0,
            reconnect_attempts: 0,
            active_sessions: 0,
        }
    }
}

impl HostRuntime {
    pub fn disabled() -> Self {
        Self {
            state: "disabled".into(),
            ..Default::default()
        }
    }
}

/// Raw host payload accepted by the admin API.
#[derive(Debug, Clone, Deserialize)]
pub struct HostInput {
    pub environment_id: String,
    pub name: String,
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    pub username: String,
    pub auth_type: AuthType,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub clear_passphrase: bool,
    #[serde(default)]
    pub host_key_policy: Option<HostKeyPolicy>,
    #[serde(default)]
    pub host_key_fingerprint: Option<String>,
    #[serde(default)]
    pub keepalive_interval_secs: Option<u32>,
    #[serde(default)]
    pub keepalive_max_missed: Option<u32>,
    #[serde(default)]
    pub connect_timeout_secs: Option<u32>,
    #[serde(default)]
    pub max_sessions: Option<u32>,
    #[serde(default)]
    pub auto_connect: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
}

/// Validated host payload with concrete defaults.
#[derive(Debug, Clone)]
pub struct ValidatedHostInput {
    pub environment_id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_type: AuthType,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
    pub clear_passphrase: bool,
    pub host_key_policy: HostKeyPolicy,
    /// `None` means "not supplied"; `Some("")` is normalized to `Some(None)` via `fingerprint_supplied`.
    pub host_key_fingerprint: Option<String>,
    pub fingerprint_supplied: bool,
    pub keepalive_interval_secs: u32,
    pub keepalive_max_missed: u32,
    pub connect_timeout_secs: u32,
    pub max_sessions: u32,
    pub auto_connect: bool,
    pub enabled: bool,
    pub description: Option<String>,
}

fn validate_identifier(value: &str, label: &str, max_len: usize) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{label}不能为空"));
    }
    if trimmed.chars().count() > max_len {
        return Err(format!("{label}长度不能超过 {max_len} 个字符"));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '\\')
    {
        return Err(format!("{label}不能包含空白、斜杠或控制字符"));
    }
    Ok(trimmed.to_string())
}

pub fn validate_environment_name(name: &str) -> Result<String, String> {
    validate_identifier(name, "环境名称", 64)
}

impl HostInput {
    pub fn validate(&self) -> Result<ValidatedHostInput, String> {
        let environment_id = self.environment_id.trim().to_string();
        if environment_id.is_empty() {
            return Err("必须选择所属环境".into());
        }
        let name = validate_identifier(&self.name, "主机别名", 64)?;

        let host = self.host.trim().to_string();
        if host.is_empty() {
            return Err("主机地址不能为空".into());
        }
        if host.len() > 253 {
            return Err("主机地址过长".into());
        }
        if host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/')
        {
            return Err("主机地址不能包含空白、斜杠或控制字符".into());
        }

        let port = self.port.unwrap_or(22);
        if port == 0 {
            return Err("端口必须在 1-65535 之间".into());
        }

        let username = self.username.trim().to_string();
        if username.is_empty() {
            return Err("用户名不能为空".into());
        }
        if username.chars().count() > 64
            || username
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("用户名格式不合法".into());
        }

        let password = self
            .password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let private_key = self
            .private_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let passphrase = self
            .passphrase
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let keepalive_interval_secs = self
            .keepalive_interval_secs
            .unwrap_or(DEFAULT_KEEPALIVE_INTERVAL_SECS);
        if !(1..=3600).contains(&keepalive_interval_secs) {
            return Err("保活间隔必须在 1-3600 秒之间".into());
        }
        let keepalive_max_missed = self
            .keepalive_max_missed
            .unwrap_or(DEFAULT_KEEPALIVE_MAX_MISSED);
        if !(1..=10).contains(&keepalive_max_missed) {
            return Err("最大连续失败次数必须在 1-10 之间".into());
        }
        let connect_timeout_secs = self
            .connect_timeout_secs
            .unwrap_or(DEFAULT_CONNECT_TIMEOUT_SECS);
        if !(1..=60).contains(&connect_timeout_secs) {
            return Err("连接超时必须在 1-60 秒之间".into());
        }
        let max_sessions = self.max_sessions.unwrap_or(DEFAULT_MAX_SESSIONS);
        if !(1..=32).contains(&max_sessions) {
            return Err("最大并发会话数必须在 1-32 之间".into());
        }

        let description = self
            .description
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(desc) = &description {
            if desc.chars().count() > 500 {
                return Err("备注不能超过 500 个字符".into());
            }
        }

        let fingerprint_supplied = self.host_key_fingerprint.is_some();
        let host_key_fingerprint = self
            .host_key_fingerprint
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(normalize_fingerprint);

        Ok(ValidatedHostInput {
            environment_id,
            name,
            host,
            port,
            username,
            auth_type: self.auth_type,
            password,
            private_key,
            passphrase,
            clear_passphrase: self.clear_passphrase,
            host_key_policy: self.host_key_policy.unwrap_or(HostKeyPolicy::AcceptNew),
            host_key_fingerprint,
            fingerprint_supplied,
            keepalive_interval_secs,
            keepalive_max_missed,
            connect_timeout_secs,
            max_sessions,
            auto_connect: self.auto_connect.unwrap_or(true),
            enabled: self.enabled.unwrap_or(true),
            description,
        })
    }
}

pub fn validate_environment_description(description: Option<&str>) -> Result<Option<String>, String> {
    let trimmed = description.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(desc) = &trimmed {
        if desc.chars().count() > 500 {
            return Err("环境描述不能超过 500 个字符".into());
        }
    }
    Ok(trimmed)
}

// ---------------------------------------------------------------------------
// Command execution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ExecRequest {
    pub command: String,
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
}

impl ExecRequest {
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExecOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i64>,
    pub signal: Option<String>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequirement {
    pub approval_id: String,
    pub expires_at: String,
    pub timeout_secs: u64,
    pub matches: Vec<RuleMatch>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedInfo {
    pub message: String,
    pub matches: Vec<RuleMatch>,
}

// ---------------------------------------------------------------------------
// Dangerous command rules
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Approval,
    Block,
}

impl RuleAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleAction::Approval => "approval",
            RuleAction::Block => "block",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "approval" => Ok(RuleAction::Approval),
            "block" => Ok(RuleAction::Block),
            other => Err(format!("unsupported rule action: {other}")),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            RuleAction::Approval => "人工审批",
            RuleAction::Block => "直接阻止",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl RuleSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleSeverity::Low => "low",
            RuleSeverity::Medium => "medium",
            RuleSeverity::High => "high",
            RuleSeverity::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "low" => Ok(RuleSeverity::Low),
            "medium" => Ok(RuleSeverity::Medium),
            "high" => Ok(RuleSeverity::High),
            "critical" => Ok(RuleSeverity::Critical),
            other => Err(format!("unsupported rule severity: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub pattern: String,
    /// builtin | keyword | regex
    pub match_type: String,
    pub action: RuleAction,
    pub severity: RuleSeverity,
    pub category: String,
    pub enabled: bool,
    pub builtin: bool,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlRuleView {
    pub id: String,
    pub name: String,
    pub description: String,
    /// Representative SQL statement that triggers this rule.
    pub example: String,
    pub severity: RuleSeverity,
    pub action: RuleAction,
    pub category: String,
    pub enabled: bool,
    pub builtin: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CustomRuleInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// keyword | regex
    pub match_type: String,
    pub pattern: String,
    #[serde(default)]
    pub action: Option<RuleAction>,
    #[serde(default)]
    pub severity: Option<RuleSeverity>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub description: String,
    pub severity: RuleSeverity,
    pub action: RuleAction,
    /// Short snippet around the matched text (never contains credentials).
    pub matched_text: String,
    pub builtin: bool,
}

// ---------------------------------------------------------------------------
// Approval workflow
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approving,
    Approved,
    Failed,
    Rejected,
    Expired,
}

impl ApprovalStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ApprovalStatus::Pending => "pending",
            ApprovalStatus::Approving => "approving",
            ApprovalStatus::Approved => "approved",
            ApprovalStatus::Failed => "failed",
            ApprovalStatus::Rejected => "rejected",
            ApprovalStatus::Expired => "expired",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "pending" => Ok(ApprovalStatus::Pending),
            "approving" => Ok(ApprovalStatus::Approving),
            "approved" => Ok(ApprovalStatus::Approved),
            "failed" => Ok(ApprovalStatus::Failed),
            "rejected" => Ok(ApprovalStatus::Rejected),
            "expired" => Ok(ApprovalStatus::Expired),
            other => Err(format!("unsupported approval status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalView {
    pub id: String,
    /// `ssh` (remote command) or `db` (database write statement).
    pub kind: String,
    pub created_at: String,
    pub expires_at: String,
    pub status: ApprovalStatus,
    pub host_id: String,
    pub host_name: String,
    pub environment_id: Option<String>,
    pub environment_name: Option<String>,
    /// Target datasource for `kind = "db"` approvals.
    pub datasource_id: Option<String>,
    pub datasource_name: Option<String>,
    /// Target database / schema for `kind = "db"` approvals (optional).
    pub database: Option<String>,
    pub requester: String,
    pub source_ip: Option<String>,
    pub justification: Option<String>,
    pub command: String,
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
    pub matches: Vec<RuleMatch>,
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
    /// SSH execution outcome (`kind = "ssh"`).
    pub result: Option<ExecOutcome>,
    /// Database write outcome (`kind = "db"`).
    pub db_result: Option<DbExecResult>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalPage {
    pub items: Vec<ApprovalView>,
    pub total: i64,
    pub pending_count: i64,
    pub limit: i64,
    pub offset: i64,
}

/// A parsed row from the `approvals` table.
#[derive(Debug, Clone)]
pub struct ApprovalRow {
    pub id: String,
    pub kind: String,
    pub created_at: String,
    pub expires_at: String,
    pub status: String,
    pub host_id: String,
    pub host_name: String,
    pub environment_id: Option<String>,
    pub environment_name: Option<String>,
    pub datasource_id: Option<String>,
    pub datasource_name: Option<String>,
    pub database: Option<String>,
    pub requester: String,
    pub source_ip: Option<String>,
    pub justification: Option<String>,
    pub command: String,
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
    pub matches: Value,
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
    pub result: Option<Value>,
    pub error: Option<String>,
}

impl ApprovalRow {
    pub fn into_view(self) -> ApprovalView {
        let status = ApprovalStatus::parse(&self.status).unwrap_or(ApprovalStatus::Pending);
        let matches: Vec<RuleMatch> = serde_json::from_value(self.matches).unwrap_or_default();
        let (result, db_result) = if self.kind == "db" {
            let db_result = self
                .result
                .and_then(|v| serde_json::from_value::<DbExecResult>(v).ok());
            (None, db_result)
        } else {
            let result = self
                .result
                .and_then(|v| serde_json::from_value::<ExecOutcome>(v).ok());
            (result, None)
        };
        ApprovalView {
            id: self.id,
            kind: self.kind,
            created_at: self.created_at,
            expires_at: self.expires_at,
            status,
            host_id: self.host_id,
            host_name: self.host_name,
            environment_id: self.environment_id,
            environment_name: self.environment_name,
            datasource_id: self.datasource_id,
            datasource_name: self.datasource_name,
            database: self.database,
            requester: self.requester,
            source_ip: self.source_ip,
            justification: self.justification,
            command: self.command,
            timeout_secs: self.timeout_secs,
            max_output_bytes: self.max_output_bytes,
            matches,
            decided_at: self.decided_at,
            decided_by: self.decided_by,
            decision_note: self.decision_note,
            result,
            db_result,
            error: self.error,
        }
    }
}

// ---------------------------------------------------------------------------
// MCP access tokens (one per AI client, so audit logs and approvals can tell
// them apart)
// ---------------------------------------------------------------------------

pub const MAX_MCP_TOKENS: usize = 50;
/// Name given to the token auto-created on first run (or migrated from the
/// legacy single-token setting).
pub const DEFAULT_TOKEN_NAME: &str = "默认令牌";
pub const MAX_TOKEN_NAME_CHARS: usize = 48;
pub const MAX_TOKEN_NOTE_CHARS: usize = 200;
pub const MAX_TOKEN_TTL_DAYS: i64 = 3650;

/// Capability scopes a token can be granted. A token may only call tools
/// covered by its scopes; `tools/list` is filtered accordingly as well.
pub const SCOPE_SSH: &str = "ssh";
pub const SCOPE_DB_READ: &str = "db:read";
pub const SCOPE_DB_WRITE: &str = "db:write";
pub const ALL_TOKEN_SCOPES: &[&str] = &[SCOPE_SSH, SCOPE_DB_READ, SCOPE_DB_WRITE];

pub fn scope_label(scope: &str) -> &'static str {
    match scope {
        SCOPE_SSH => "SSH（主机查看、命令执行与重连）",
        SCOPE_DB_READ => "数据库只读（数据源、表结构、只读查询）",
        SCOPE_DB_WRITE => "数据库写入（execute_write，危险操作需审批）",
        _ => "未知权限",
    }
}

/// Validate and canonicalise a scope list. `None` means "all scopes" for
/// backwards compatibility with clients that do not send scopes yet.
pub fn normalize_token_scopes(input: Option<&[String]>) -> Result<Vec<String>, String> {
    let Some(raw) = input else {
        return Ok(ALL_TOKEN_SCOPES.iter().map(|s| s.to_string()).collect());
    };
    let mut picked: Vec<String> = Vec::new();
    for item in raw {
        let s = item.trim().to_ascii_lowercase();
        if s.is_empty() {
            continue;
        }
        if !ALL_TOKEN_SCOPES.contains(&s.as_str()) {
            return Err(format!(
                "不支持的令牌权限范围：{item}（可选：{}）",
                ALL_TOKEN_SCOPES.join("、")
            ));
        }
        if !picked.contains(&s) {
            picked.push(s);
        }
    }
    if picked.is_empty() {
        return Err("至少需要为令牌选择一个权限范围".into());
    }
    // Canonical order regardless of the input order.
    Ok(ALL_TOKEN_SCOPES
        .iter()
        .filter(|s| picked.iter().any(|p| p == *s))
        .map(|s| s.to_string())
        .collect())
}

/// Parse the comma separated `scopes` column stored in SQLite.
pub fn parse_scopes_column(raw: &str) -> Vec<String> {
    let list: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| ALL_TOKEN_SCOPES.contains(&s.as_str()))
        .collect();
    if list.is_empty() {
        // Fail closed towards SSH-only if a row is ever corrupted, instead of
        // silently granting DB access.
        vec![SCOPE_SSH.to_string()]
    } else {
        list
    }
}

pub fn scopes_column(scopes: &[String]) -> String {
    scopes.join(",")
}

/// Stored MCP token row. The secret itself is never stored: only its SHA-256
/// hash (for verification) and a short fingerprint hint (for display).
#[derive(Debug, Clone)]
pub struct McpTokenRow {
    pub id: String,
    pub name: String,
    pub note: Option<String>,
    pub hint: String,
    pub token_hash: String,
    pub enabled: bool,
    pub is_default: bool,
    pub created_at: String,
    pub updated_at: String,
    pub last_used_at: Option<String>,
    pub last_used_ip: Option<String>,
    pub expires_at: Option<String>,
    /// Capability scopes granted to this token (subset of `ALL_TOKEN_SCOPES`).
    pub scopes: Vec<String>,
}

impl McpTokenRow {
    pub fn is_expired(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        match self.expires_at.as_deref() {
            Some(ts) => chrono::DateTime::parse_from_rfc3339(ts)
                .map(|dt| dt.with_timezone(&chrono::Utc) <= now)
                .unwrap_or(false),
            None => false,
        }
    }

    /// `active` | `disabled` | `expired`
    pub fn status(&self, now: chrono::DateTime<chrono::Utc>) -> &'static str {
        if !self.enabled {
            "disabled"
        } else if self.is_expired(now) {
            "expired"
        } else {
            "active"
        }
    }

    pub fn to_view(&self, now: chrono::DateTime<chrono::Utc>) -> McpTokenView {
        McpTokenView {
            id: self.id.clone(),
            name: self.name.clone(),
            note: self.note.clone(),
            hint: self.hint.clone(),
            enabled: self.enabled,
            is_default: self.is_default,
            status: self.status(now).to_string(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            last_used_at: self.last_used_at.clone(),
            last_used_ip: self.last_used_ip.clone(),
            expires_at: self.expires_at.clone(),
            scopes: self.scopes.clone(),
        }
    }
}

/// Public (API/UI) representation of an MCP access token. Never contains the
/// plaintext secret or its hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTokenView {
    pub id: String,
    pub name: String,
    pub note: Option<String>,
    /// Fingerprint such as `smg_abcd…1f2e3d4c`.
    pub hint: String,
    pub enabled: bool,
    pub is_default: bool,
    /// `active` | `disabled` | `expired`
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
    pub last_used_at: Option<String>,
    pub last_used_ip: Option<String>,
    pub expires_at: Option<String>,
    /// Capability scopes granted to this token (e.g. `["ssh","db:read"]`).
    pub scopes: Vec<String>,
}

pub fn validate_token_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    let len = name.chars().count();
    if len == 0 {
        return Err("令牌名称不能为空".into());
    }
    if len > MAX_TOKEN_NAME_CHARS {
        return Err(format!("令牌名称不能超过 {MAX_TOKEN_NAME_CHARS} 个字符"));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("令牌名称不能包含控制字符".into());
    }
    Ok(name.to_string())
}

pub fn validate_token_note(raw: Option<&str>) -> Result<Option<String>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(note) if note.chars().count() > MAX_TOKEN_NOTE_CHARS => {
            Err(format!("备注不能超过 {MAX_TOKEN_NOTE_CHARS} 个字符"))
        }
        Some(note) => Ok(Some(note.to_string())),
        None => Ok(None),
    }
}

/// Turn an optional TTL (in days) into an expiry timestamp. `None` or `Some(0)`
/// means "never expires".
pub fn token_expiry_from_days(
    days: Option<i64>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<String>, String> {
    match days {
        None | Some(0) => Ok(None),
        Some(d) if (1..=MAX_TOKEN_TTL_DAYS).contains(&d) => Ok(Some(
            (now + chrono::Duration::days(d)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        )),
        Some(_) => Err(format!(
            "有效期天数必须在 1-{MAX_TOKEN_TTL_DAYS} 之间（0 或留空表示永不过期）"
        )),
    }
}

// ---------------------------------------------------------------------------
// Database datasources (phase 1: config, connectivity and keepalive only)
// ---------------------------------------------------------------------------

pub const DEFAULT_DB_KEEPALIVE_INTERVAL_SECS: u32 = 30;
pub const DEFAULT_DB_KEEPALIVE_MAX_MISSED: u32 = 3;
pub const DEFAULT_DB_CONNECT_TIMEOUT_SECS: u32 = 10;
pub const DEFAULT_DB_QUERY_TIMEOUT_SECS: u32 = 15;
pub const DEFAULT_DB_MAX_ROWS: u32 = 100;
pub const MAX_DATA_SOURCES: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DbType {
    #[serde(rename = "postgres")]
    Postgres,
    #[serde(rename = "mysql")]
    MySql,
    #[serde(rename = "sqlite")]
    Sqlite,
    #[serde(rename = "mssql")]
    Mssql,
    #[serde(rename = "mongodb")]
    Mongodb,
    #[serde(rename = "redis")]
    Redis,
}

impl DbType {
    pub fn as_str(self) -> &'static str {
        match self {
            DbType::Postgres => "postgres",
            DbType::MySql => "mysql",
            DbType::Sqlite => "sqlite",
            DbType::Mssql => "mssql",
            DbType::Mongodb => "mongodb",
            DbType::Redis => "redis",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" => Ok(DbType::Postgres),
            "mysql" | "mariadb" => Ok(DbType::MySql),
            "sqlite" | "sqlite3" => Ok(DbType::Sqlite),
            "mssql" | "sqlserver" => Ok(DbType::Mssql),
            "mongodb" | "mongo" => Ok(DbType::Mongodb),
            "redis" => Ok(DbType::Redis),
            other => Err(format!("不支持的数据库类型：{other}")),
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            DbType::Postgres => 5432,
            DbType::MySql => 3306,
            DbType::Sqlite => 0,
            DbType::Mssql => 1433,
            DbType::Mongodb => 27017,
            DbType::Redis => 6379,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DbType::Postgres => "PostgreSQL",
            DbType::MySql => "MySQL / MariaDB",
            DbType::Sqlite => "SQLite",
            DbType::Mssql => "SQL Server",
            DbType::Mongodb => "MongoDB",
            DbType::Redis => "Redis",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbAccessMode {
    Readonly,
    Readwrite,
}

impl DbAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DbAccessMode::Readonly => "readonly",
            DbAccessMode::Readwrite => "readwrite",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "readonly" | "read_only" => Ok(DbAccessMode::Readonly),
            "readwrite" | "read_write" => Ok(DbAccessMode::Readwrite),
            other => Err(format!("不支持的访问模式：{other}（可选 readonly / readwrite）")),
        }
    }
}

/// Raw datasource payload accepted by the admin API.
#[derive(Debug, Clone, Deserialize)]
pub struct DataSourceInput {
    pub environment_id: String,
    pub name: String,
    pub db_type: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub database_name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub sqlite_path: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub max_rows: Option<u32>,
    #[serde(default)]
    pub timeout_seconds: Option<u32>,
    #[serde(default)]
    pub connect_timeout_secs: Option<u32>,
    #[serde(default)]
    pub keepalive_enabled: Option<bool>,
    #[serde(default)]
    pub keepalive_interval_secs: Option<u32>,
    #[serde(default)]
    pub keepalive_max_missed: Option<u32>,
    #[serde(default)]
    pub allowed_databases: Option<Vec<String>>,
    #[serde(default)]
    pub masked_columns: Option<Vec<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
}

/// Validated datasource payload with concrete defaults.
#[derive(Debug, Clone)]
pub struct ValidatedDataSourceInput {
    pub environment_id: String,
    pub name: String,
    pub db_type: DbType,
    pub host: String,
    pub port: u16,
    pub database_name: String,
    pub username: String,
    pub password: Option<String>,
    pub sqlite_path: String,
    pub mode: DbAccessMode,
    pub max_rows: u32,
    pub timeout_seconds: u32,
    pub connect_timeout_secs: u32,
    pub keepalive_enabled: bool,
    pub keepalive_interval_secs: u32,
    pub keepalive_max_missed: u32,
    pub allowed_databases: Vec<String>,
    pub masked_columns: Vec<String>,
    pub enabled: bool,
    pub description: Option<String>,
}

fn clean_string_list(values: &[String], label: &str, max_items: usize) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in values {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        if item.chars().count() > 128 {
            return Err(format!("{label}中的单项不能超过 128 个字符"));
        }
        if item.chars().any(|c| c.is_control()) {
            return Err(format!("{label}不能包含控制字符"));
        }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(item)) {
            out.push(item.to_string());
        }
        if out.len() > max_items {
            return Err(format!("{label}最多 {max_items} 项"));
        }
    }
    Ok(out)
}

impl DataSourceInput {
    pub fn validate(&self) -> Result<ValidatedDataSourceInput, String> {
        let environment_id = self.environment_id.trim().to_string();
        if environment_id.is_empty() {
            return Err("必须选择所属环境".into());
        }
        let name = validate_identifier(&self.name, "数据源名称", 64)?;
        let db_type = DbType::parse(&self.db_type)?;

        let mut host = self.host.clone().unwrap_or_default().trim().to_string();
        let mut username = self.username.clone().unwrap_or_default().trim().to_string();
        let mut sqlite_path = self.sqlite_path.clone().unwrap_or_default().trim().to_string();
        let mut port = self.port.unwrap_or(0);

        match db_type {
            DbType::Sqlite => {
                if sqlite_path.is_empty() {
                    return Err("SQLite 数据源必须填写数据库文件路径".into());
                }
                if sqlite_path.chars().count() > 1024 {
                    return Err("SQLite 文件路径过长".into());
                }
                if sqlite_path.chars().any(|c| c.is_control()) {
                    return Err("SQLite 文件路径不能包含控制字符".into());
                }
                host.clear();
                username.clear();
                port = 0;
            }
            _ => {
                if host.is_empty() {
                    return Err("数据库主机地址不能为空".into());
                }
                if host.len() > 253
                    || host.chars().any(|c| c.is_control() || c.is_whitespace() || c == '/')
                {
                    return Err("数据库主机地址格式不合法".into());
                }
                sqlite_path.clear();
                if port == 0 {
                    port = db_type.default_port();
                }
                if username.chars().count() > 128
                    || username
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err("数据库用户名格式不合法".into());
                }
                if matches!(db_type, DbType::Postgres | DbType::MySql | DbType::Mssql)
                    && username.is_empty()
                {
                    return Err("该数据库类型必须填写用户名".into());
                }
            }
        }

        let database_name = self.database_name.clone().unwrap_or_default().trim().to_string();
        if database_name.chars().count() > 128 {
            return Err("默认数据库名不能超过 128 个字符".into());
        }
        if database_name.chars().any(|c| c.is_control()) {
            return Err("默认数据库名不能包含控制字符".into());
        }

        let password = self
            .password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(pw) = &password {
            if pw.chars().count() > 512 {
                return Err("数据库密码过长".into());
            }
        }

        let mode = DbAccessMode::parse(self.mode.as_deref().unwrap_or("readonly"))?;

        let max_rows = self.max_rows.unwrap_or(DEFAULT_DB_MAX_ROWS);
        if !(1..=10_000).contains(&max_rows) {
            return Err("最大返回行数必须在 1-10000 之间".into());
        }
        let timeout_seconds = self.timeout_seconds.unwrap_or(DEFAULT_DB_QUERY_TIMEOUT_SECS);
        if !(1..=300).contains(&timeout_seconds) {
            return Err("查询超时必须在 1-300 秒之间".into());
        }
        let connect_timeout_secs = self
            .connect_timeout_secs
            .unwrap_or(DEFAULT_DB_CONNECT_TIMEOUT_SECS);
        if !(1..=60).contains(&connect_timeout_secs) {
            return Err("连接超时必须在 1-60 秒之间".into());
        }
        let keepalive_interval_secs = self
            .keepalive_interval_secs
            .unwrap_or(DEFAULT_DB_KEEPALIVE_INTERVAL_SECS);
        if !(5..=600).contains(&keepalive_interval_secs) {
            return Err("保活间隔必须在 5-600 秒之间".into());
        }
        let keepalive_max_missed = self
            .keepalive_max_missed
            .unwrap_or(DEFAULT_DB_KEEPALIVE_MAX_MISSED);
        if !(1..=10).contains(&keepalive_max_missed) {
            return Err("保活最大连续失败次数必须在 1-10 之间".into());
        }

        let allowed_databases =
            clean_string_list(self.allowed_databases.as_deref().unwrap_or(&[]), "允许访问的数据库", 64)?;
        let masked_columns =
            clean_string_list(self.masked_columns.as_deref().unwrap_or(&[]), "脱敏列", 200)?;

        let description = self
            .description
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(desc) = &description {
            if desc.chars().count() > 500 {
                return Err("备注不能超过 500 个字符".into());
            }
        }

        Ok(ValidatedDataSourceInput {
            environment_id,
            name,
            db_type,
            host,
            port,
            database_name,
            username,
            password,
            sqlite_path,
            mode,
            max_rows,
            timeout_seconds,
            connect_timeout_secs,
            keepalive_enabled: self.keepalive_enabled.unwrap_or(true),
            keepalive_interval_secs,
            keepalive_max_missed,
            allowed_databases,
            masked_columns,
            enabled: self.enabled.unwrap_or(true),
            description,
        })
    }
}

/// Raw datasource row including encrypted secret material. Never serialize directly.
#[derive(Debug, Clone)]
pub struct DataSourceRow {
    pub id: String,
    pub environment_id: String,
    pub environment_name: String,
    pub name: String,
    pub db_type: String,
    pub host: String,
    pub port: u16,
    pub database_name: String,
    pub username: String,
    pub password_enc: Option<String>,
    pub sqlite_path: String,
    pub extra_options: String,
    pub mode: String,
    pub max_rows: u32,
    pub timeout_seconds: u32,
    pub connect_timeout_secs: u32,
    pub keepalive_enabled: bool,
    pub keepalive_interval_secs: u32,
    pub keepalive_max_missed: u32,
    pub allowed_databases: Vec<String>,
    pub masked_columns: Vec<String>,
    pub enabled: bool,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl DataSourceRow {
    pub fn db_type(&self) -> DbType {
        DbType::parse(&self.db_type).unwrap_or(DbType::Postgres)
    }

    pub fn mode(&self) -> DbAccessMode {
        DbAccessMode::parse(&self.mode).unwrap_or(DbAccessMode::Readonly)
    }

    fn database_allowed(&self, database: &str) -> bool {
        self.allowed_databases.is_empty()
            || self
                .allowed_databases
                .iter()
                .any(|d| d.eq_ignore_ascii_case(database))
    }

    /// Resolve and authorise the target database for a tool call.
    ///
    /// - `None` means "use the datasource's default database".
    /// - Enforces the `allowed_databases` allow-list (when configured).
    /// - SQLite only has the `main` database.
    pub fn resolve_database(&self, requested: Option<&str>) -> Result<Option<String>, String> {
        let req = requested.map(str::trim).filter(|s| !s.is_empty());
        if let Some(r) = req {
            if r.chars().count() > 128 || r.chars().any(|c| c.is_control()) {
                return Err("数据库名称不合法".into());
            }
        }
        match self.db_type() {
            DbType::Sqlite => {
                if let Some(r) = req {
                    if !r.eq_ignore_ascii_case("main") {
                        return Err("SQLite 仅支持 main 数据库".into());
                    }
                }
                if !self.database_allowed("main") {
                    return Err(
                        "SQLite 数据源未在 allowed_databases 中允许 main 数据库".into()
                    );
                }
                Ok(None)
            }
            DbType::Postgres => {
                let eff = req
                    .or_else(|| {
                        if self.database_name.is_empty() {
                            None
                        } else {
                            Some(self.database_name.as_str())
                        }
                    })
                    .unwrap_or("postgres");
                if !self.database_allowed(eff) {
                    return Err(format!(
                        "数据库 {eff} 不在该数据源允许访问的列表（allowed_databases）中"
                    ));
                }
                Ok(Some(eff.to_string()))
            }
            _ => {
                let eff = req.or_else(|| {
                    if self.database_name.is_empty() {
                        None
                    } else {
                        Some(self.database_name.as_str())
                    }
                });
                match eff {
                    Some(db) => {
                        if !self.database_allowed(db) {
                            return Err(format!(
                                "数据库 {db} 不在该数据源允许访问的列表（allowed_databases）中"
                            ));
                        }
                        Ok(Some(db.to_string()))
                    }
                    None => {
                        if !self.allowed_databases.is_empty() {
                            return Err(format!(
                                "请通过 database 参数指定数据库（允许：{}）",
                                self.allowed_databases.join("、")
                            ));
                        }
                        Ok(None)
                    }
                }
            }
        }
    }

    /// Resolve the effective SQLite file path (relative paths are rooted at the data dir).
    pub fn sqlite_path_resolved(&self, data_dir: &std::path::Path) -> std::path::PathBuf {
        let p = std::path::PathBuf::from(&self.sqlite_path);
        if p.is_absolute() {
            p
        } else {
            data_dir.join(p)
        }
    }

    /// Short endpoint label for UI / audit target (never includes secrets).
    pub fn endpoint_label(&self) -> String {
        match self.db_type() {
            DbType::Sqlite => self.sqlite_path.clone(),
            _ => {
                let auth = if self.username.is_empty() {
                    String::new()
                } else {
                    format!("{}@", self.username)
                };
                let db = if self.database_name.is_empty() {
                    String::new()
                } else {
                    format!("/{}", self.database_name)
                };
                format!("{auth}{}:{}{db}", self.host, self.port)
            }
        }
    }

    pub fn to_view(&self, runtime: DataSourceRuntime) -> DataSourceView {
        DataSourceView {
            id: self.id.clone(),
            environment_id: self.environment_id.clone(),
            environment_name: self.environment_name.clone(),
            name: self.name.clone(),
            db_type: self.db_type.clone(),
            host: self.host.clone(),
            port: self.port,
            database_name: self.database_name.clone(),
            username: self.username.clone(),
            has_password: self.password_enc.is_some(),
            sqlite_path: self.sqlite_path.clone(),
            mode: self.mode.clone(),
            max_rows: self.max_rows,
            timeout_seconds: self.timeout_seconds,
            connect_timeout_secs: self.connect_timeout_secs,
            keepalive_enabled: self.keepalive_enabled,
            keepalive_interval_secs: self.keepalive_interval_secs,
            keepalive_max_missed: self.keepalive_max_missed,
            allowed_databases: self.allowed_databases.clone(),
            masked_columns: self.masked_columns.clone(),
            enabled: self.enabled,
            description: self.description.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            runtime,
        }
    }
}

/// Live connectivity / keepalive status of a datasource connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataSourceRuntime {
    /// disabled | disconnected | connecting | online | degraded | reconnecting | offline
    pub state: String,
    pub connected_at: Option<String>,
    pub last_keepalive_at: Option<String>,
    pub last_latency_ms: Option<u32>,
    pub last_error: Option<String>,
    pub keepalive_failures: u32,
    pub reconnect_attempts: u32,
}

impl Default for DataSourceRuntime {
    fn default() -> Self {
        Self {
            state: "disconnected".into(),
            connected_at: None,
            last_keepalive_at: None,
            last_latency_ms: None,
            last_error: None,
            keepalive_failures: 0,
            reconnect_attempts: 0,
        }
    }
}

impl DataSourceRuntime {
    pub fn disabled() -> Self {
        Self {
            state: "disabled".into(),
            ..Default::default()
        }
    }
}

/// Public (API/UI) representation of a database datasource. Never contains secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataSourceView {
    pub id: String,
    pub environment_id: String,
    pub environment_name: String,
    pub name: String,
    pub db_type: String,
    pub host: String,
    pub port: u16,
    pub database_name: String,
    pub username: String,
    pub has_password: bool,
    pub sqlite_path: String,
    /// readonly | readwrite
    pub mode: String,
    pub max_rows: u32,
    pub timeout_seconds: u32,
    pub connect_timeout_secs: u32,
    pub keepalive_enabled: bool,
    pub keepalive_interval_secs: u32,
    pub keepalive_max_missed: u32,
    pub allowed_databases: Vec<String>,
    pub masked_columns: Vec<String>,
    pub enabled: bool,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub runtime: DataSourceRuntime,
}

// ---------------------------------------------------------------------------
// Database query / write results (MCP DB tools)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbQueryResult {
    pub columns: Vec<String>,
    /// Row values as JSON (null / number / bool / string).
    pub rows: Vec<Vec<Value>>,
    pub row_count: usize,
    /// True when more rows existed than the configured limit.
    pub truncated: bool,
    pub duration_ms: u64,
    pub statement_kind: String,
    /// Columns whose values were replaced by `***` because of masking rules.
    pub masked_columns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbExecResult {
    pub statement_kind: String,
    pub affected_rows: u64,
    pub duration_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbTableInfo {
    pub database: Option<String>,
    pub schema: Option<String>,
    pub name: String,
    /// table | view | materialized_view | system | collection ...
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbColumnInfo {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub primary_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbTableDescription {
    pub database: Option<String>,
    pub schema: Option<String>,
    pub table: String,
    pub columns: Vec<DbColumnInfo>,
    #[serde(default)]
    pub indexes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_host_input() -> HostInput {
        HostInput {
            environment_id: "env-1".into(),
            name: "web-1".into(),
            host: "10.0.0.1".into(),
            port: None,
            username: "root".into(),
            auth_type: AuthType::Password,
            password: Some("pw".into()),
            private_key: None,
            passphrase: None,
            clear_passphrase: false,
            host_key_policy: None,
            host_key_fingerprint: None,
            keepalive_interval_secs: None,
            keepalive_max_missed: None,
            connect_timeout_secs: None,
            max_sessions: None,
            auto_connect: None,
            enabled: None,
            description: None,
        }
    }

    #[test]
    fn host_defaults_are_applied() {
        let v = base_host_input().validate().unwrap();
        assert_eq!(v.port, 22);
        assert_eq!(v.keepalive_interval_secs, 30);
        assert_eq!(v.keepalive_max_missed, 3);
        assert_eq!(v.connect_timeout_secs, 10);
        assert_eq!(v.max_sessions, 4);
        assert!(v.auto_connect);
        assert!(v.enabled);
        assert_eq!(v.host_key_policy, HostKeyPolicy::AcceptNew);
    }

    #[test]
    fn host_rejects_bad_values() {
        let mut input = base_host_input();
        input.name = "bad name".into();
        assert!(input.validate().is_err());

        let mut input = base_host_input();
        input.keepalive_interval_secs = Some(0);
        assert!(input.validate().is_err());

        let mut input = base_host_input();
        input.port = Some(0);
        assert!(input.validate().is_err());

        let mut input = base_host_input();
        input.host = "a b".into();
        assert!(input.validate().is_err());
    }

    #[test]
    fn fingerprint_is_normalized() {
        let mut input = base_host_input();
        input.host_key_fingerprint = Some("256 SHA256:abcDEF root@host (ED25519)".into());
        let v = input.validate().unwrap();
        assert_eq!(v.host_key_fingerprint.as_deref(), Some("SHA256:abcDEF"));
        assert!(v.fingerprint_supplied);
    }

    #[test]
    fn empty_password_becomes_none() {
        let mut input = base_host_input();
        input.password = Some(String::new());
        let v = input.validate().unwrap();
        assert!(v.password.is_none());
    }
}

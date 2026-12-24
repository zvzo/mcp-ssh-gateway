//! MCP access token models, capability scopes and validation.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

// ---------------------------------------------------------------------------
// Object-level authorization grants (token_grants)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantResourceType {
    Environment,
    Host,
    Datasource,
}

impl GrantResourceType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Environment => "environment",
            Self::Host => "host",
            Self::Datasource => "datasource",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "environment" => Some(Self::Environment),
            "host" => Some(Self::Host),
            "datasource" => Some(Self::Datasource),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantAccess {
    Read,
    Exec,
    Write,
}

impl GrantAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Exec => "exec",
            Self::Write => "write",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "exec" => Some(Self::Exec),
            "write" => Some(Self::Write),
            _ => None,
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Read => 1,
            Self::Exec => 2,
            Self::Write => 3,
        }
    }
}

impl Ord for GrantAccess {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for GrantAccess {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Hard command boundary applied before policy evaluation. `unrestricted` is
/// only for legacy/bootstrap tokens and must be explicitly granted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CommandMode {
    #[default]
    Readonly,
    Allowlist,
    Unrestricted,
}

impl CommandMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Readonly => "readonly",
            Self::Allowlist => "allowlist",
            Self::Unrestricted => "unrestricted",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "readonly" => Some(Self::Readonly),
            "allowlist" => Some(Self::Allowlist),
            "unrestricted" => Some(Self::Unrestricted),
            _ => None,
        }
    }

    /// Lower value means stricter boundary.
    fn strictness(self) -> u8 {
        match self {
            Self::Readonly => 0,
            Self::Allowlist => 1,
            Self::Unrestricted => 2,
        }
    }
}

/// One object-level authorization row attached to an MCP token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenGrant {
    pub resource_type: GrantResourceType,
    pub resource_id: String,
    pub access: GrantAccess,
    #[serde(default)]
    pub command_mode: CommandMode,
    #[serde(default)]
    pub command_allowlist: Vec<Vec<String>>,
}

/// API input form of a grant (strings are validated by `normalize_token_grants`).
#[derive(Debug, Clone, Deserialize)]
pub struct TokenGrantInput {
    pub resource_type: String,
    pub resource_id: String,
    pub access: String,
    #[serde(default)]
    pub command_mode: Option<String>,
    #[serde(default)]
    pub command_allowlist: Vec<Vec<String>>,
}

pub fn normalize_token_grants(
    input: Option<&[TokenGrantInput]>,
) -> Result<Vec<TokenGrant>, String> {
    let Some(raw) = input else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in raw {
        let resource_type = GrantResourceType::parse(&item.resource_type)
            .ok_or_else(|| format!("无效的授权资源类型：{}", item.resource_type))?;
        let resource_id = item.resource_id.trim().to_string();
        if resource_id.is_empty() || resource_id.len() > 128 {
            return Err("授权资源 ID 不能为空且不能超过 128 个字符".into());
        }
        let access = GrantAccess::parse(&item.access)
            .ok_or_else(|| format!("无效的授权访问级别：{}", item.access))?;
        let command_mode = match item.command_mode.as_deref() {
            Some(raw) => CommandMode::parse(raw).ok_or_else(|| format!("无效的命令模式：{raw}"))?,
            None => CommandMode::Readonly,
        };
        let mut cmd_allowlist = Vec::new();
        for template in &item.command_allowlist {
            if template.is_empty() || template.iter().any(|s| s.trim().is_empty()) {
                return Err("命令白名单模板不能为空".into());
            }
            cmd_allowlist.push(template.iter().map(|s| s.trim().to_string()).collect());
        }
        if command_mode == CommandMode::Allowlist && cmd_allowlist.is_empty() {
            return Err("allowlist 模式必须至少配置一条 argv 白名单模板".into());
        }
        out.push(TokenGrant {
            resource_type,
            resource_id,
            access,
            command_mode,
            command_allowlist: cmd_allowlist,
        });
    }
    Ok(out)
}

/// Resolved grant set carried with an authenticated token.
#[derive(Debug, Clone, Default)]
pub struct TokenGrants {
    pub items: Vec<TokenGrant>,
}

impl TokenGrants {
    /// Full object access represented as an ordinary grant, used only for the
    /// local `--mcp-token` startup override and first-run bootstrap token.
    pub fn full_access() -> Self {
        Self {
            items: vec![TokenGrant {
                resource_type: GrantResourceType::Environment,
                resource_id: "*".into(),
                access: GrantAccess::Write,
                command_mode: CommandMode::Unrestricted,
                command_allowlist: Vec::new(),
            }],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Object-level check. Explicit `host`/`datasource` grants take precedence
    /// over `environment` grants; an environment grant covers all resources in
    /// that environment (or all environments when resource_id is `*`).
    pub fn can_access(
        &self,
        resource_type: GrantResourceType,
        resource_id: &str,
        environment_id: Option<&str>,
        required: GrantAccess,
    ) -> bool {
        let mut env_match: Option<&TokenGrant> = None;
        let mut exact_match: Option<&TokenGrant> = None;
        for g in &self.items {
            if g.resource_type == resource_type && g.resource_id == resource_id {
                exact_match = Some(g);
            } else if g.resource_type == GrantResourceType::Environment
                && (g.resource_id == "*" || environment_id.is_some_and(|env| g.resource_id == env))
                && env_match.is_none_or(|prev| g.access > prev.access)
            {
                env_match = Some(g);
            }
        }
        let selected = exact_match.or(env_match);
        selected.is_some_and(|g| g.access >= required)
    }

    /// Effective command boundary (mode + argv templates) for a host; `None`
    /// means no `exec` grant exists. When multiple grants apply, the strictest
    /// mode wins and its allowlist is used.
    pub fn command_policy_for(
        &self,
        resource_type: GrantResourceType,
        resource_id: &str,
        environment_id: Option<&str>,
    ) -> Option<(CommandMode, Vec<Vec<String>>)> {
        let mut selected: Option<&TokenGrant> = None;
        for g in &self.items {
            if g.access < GrantAccess::Exec {
                continue;
            }
            let applies = (g.resource_type == resource_type && g.resource_id == resource_id)
                || (g.resource_type == GrantResourceType::Environment
                    && (g.resource_id == "*"
                        || environment_id.is_some_and(|env| g.resource_id == env)));
            if applies
                && selected
                    .is_none_or(|prev| g.command_mode.strictness() < prev.command_mode.strictness())
            {
                selected = Some(g);
            }
        }
        selected.map(|g| (g.command_mode, g.command_allowlist.clone()))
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
            grants: Vec::new(),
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
    /// Object-level grants (environments, hosts, datasources and command modes).
    pub grants: Vec<TokenGrant>,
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

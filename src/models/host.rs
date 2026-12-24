//! Host, environment and connection-policy domain models.

use serde::{Deserialize, Serialize};

use super::PolicyTier;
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
    pub policy_tier: PolicyTier,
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

pub(super) fn validate_identifier(
    value: &str,
    label: &str,
    max_len: usize,
) -> Result<String, String> {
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

pub fn validate_environment_description(
    description: Option<&str>,
) -> Result<Option<String>, String> {
    let trimmed = description
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(desc) = &trimmed {
        if desc.chars().count() > 500 {
            return Err("环境描述不能超过 500 个字符".into());
        }
    }
    Ok(trimmed)
}

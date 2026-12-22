//! Audit log records, filters and builders shared by the gateway layers.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum characters kept for an audited command.
pub const MAX_AUDIT_COMMAND_CHARS: usize = 16_384;
/// Maximum characters kept for each stdout/stderr preview stored in an audit event.
pub const AUDIT_OUTPUT_PREVIEW_CHARS: usize = 2_000;

#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub level: String,
    pub category: String,
    pub action: String,
    pub actor: String,
    pub source_ip: Option<String>,
    pub environment_id: Option<String>,
    pub environment_name: Option<String>,
    pub host_id: Option<String>,
    pub host_name: Option<String>,
    pub datasource_id: Option<String>,
    pub datasource_name: Option<String>,
    pub status: String,
    pub duration_ms: Option<i64>,
    pub command: Option<String>,
    pub exit_code: Option<i64>,
    pub detail: Option<Value>,
}

impl AuditEvent {
    pub fn new(category: &str, action: &str, actor: &str) -> Self {
        Self {
            level: "info".into(),
            category: category.into(),
            action: action.into(),
            actor: actor.into(),
            source_ip: None,
            environment_id: None,
            environment_name: None,
            host_id: None,
            host_name: None,
            datasource_id: None,
            datasource_name: None,
            status: "success".into(),
            duration_ms: None,
            command: None,
            exit_code: None,
            detail: None,
        }
    }

    pub fn level(mut self, level: &str) -> Self {
        self.level = level.into();
        self
    }

    pub fn status(mut self, status: &str) -> Self {
        self.status = status.into();
        self
    }

    pub fn source_ip(mut self, ip: Option<String>) -> Self {
        self.source_ip = ip;
        self
    }

    pub fn host(mut self, host_id: &str, host_name: &str, env_id: &str, env_name: &str) -> Self {
        self.host_id = Some(host_id.into());
        self.host_name = Some(host_name.into());
        self.environment_id = Some(env_id.into());
        self.environment_name = Some(env_name.into());
        self
    }

    pub fn datasource(
        mut self,
        datasource_id: &str,
        datasource_name: &str,
        env_id: &str,
        env_name: &str,
    ) -> Self {
        self.datasource_id = Some(datasource_id.into());
        self.datasource_name = Some(datasource_name.into());
        self.environment_id = Some(env_id.into());
        self.environment_name = Some(env_name.into());
        self
    }

    pub fn duration_ms(mut self, ms: u64) -> Self {
        self.duration_ms = Some(ms as i64);
        self
    }

    pub fn command(mut self, command: &str) -> Self {
        self.command = Some(truncate_chars(command, MAX_AUDIT_COMMAND_CHARS));
        self
    }

    pub fn exit_code(mut self, code: Option<i64>) -> Self {
        self.exit_code = code;
        self
    }

    pub fn detail(mut self, detail: Value) -> Self {
        self.detail = Some(detail);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLog {
    pub id: i64,
    pub ts: String,
    pub level: String,
    pub category: String,
    pub action: String,
    pub actor: String,
    pub source_ip: Option<String>,
    pub environment_id: Option<String>,
    pub environment_name: Option<String>,
    pub host_id: Option<String>,
    pub host_name: Option<String>,
    pub datasource_id: Option<String>,
    pub datasource_name: Option<String>,
    pub status: String,
    pub duration_ms: Option<i64>,
    pub command: Option<String>,
    pub exit_code: Option<i64>,
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditFilter {
    pub category: Option<String>,
    pub status: Option<String>,
    pub level: Option<String>,
    pub environment_id: Option<String>,
    pub host_id: Option<String>,
    /// Free text search across action, command, actor, host/environment and detail.
    pub q: Option<String>,
    /// Only events at or after this RFC 3339 timestamp.
    pub since: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditPage {
    pub items: Vec<AuditLog>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push_str("…[truncated]");
    out
}

pub fn preview(s: &str) -> String {
    truncate_chars(s, AUDIT_OUTPUT_PREVIEW_CHARS)
}

/// Escape a field for CSV output (RFC 4180 style).
pub fn csv_escape(field: &str) -> String {
    if field.contains(['"', ',', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escape_quotes_special_fields() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");
    }

    #[test]
    fn truncation_counts_chars_not_bytes() {
        let s = "你好世界";
        assert_eq!(truncate_chars(s, 2), "你好…[truncated]");
        assert_eq!(truncate_chars(s, 10), s);
    }
}

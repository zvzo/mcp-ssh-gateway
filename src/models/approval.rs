//! Human approval workflow views and status.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::datasource::DbExecResult;
use super::execution::ExecOutcome;
use super::rules::RuleMatch;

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
    // --- P0 approval binding (NULL on pre-upgrade rows) ---
    /// ID of the MCP token that requested this approval. Used for tool-surface
    /// ownership checks; never derived from the display-only `requester` name.
    pub requester_token_id: Option<String>,
    /// SHA-256 of `command` at request time, checked again before execution.
    pub command_hash: Option<String>,
    /// Environment policy tier at request time.
    pub policy_tier_at_request: Option<String>,
    /// Restart-stable digest of effective policy state at request time.
    pub policy_fingerprint_at_request: Option<String>,
    /// Binding of target resource (host/datasource + environment).
    pub target_fingerprint: Option<String>,
    pub decided_session_id: Option<String>,
}

impl ApprovalRow {
    /// Compute the SHA-256 digest of an approval command/payload.
    pub fn digest(command: &str) -> String {
        crate::crypto::sha256_hex(command.as_bytes())
    }

    /// Stable fingerprint of the approval's target resource so a host or
    /// datasource reassignment between request and approval is detected.
    pub fn target_fingerprint(
        kind: &str,
        environment_id: Option<&str>,
        resource_id: &str,
    ) -> String {
        let payload = format!(
            "smg-target-v1|{kind}|{}|{resource_id}",
            environment_id.unwrap_or("")
        );
        crate::crypto::sha256_hex(payload.as_bytes())
    }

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


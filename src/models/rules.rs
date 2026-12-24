//! Dangerous-command rule definitions and match results.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Dangerous command rules
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Approval,
    Block,
    /// Match is recorded in the audit log but the command continues to execute.
    Alert,
}

impl RuleAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleAction::Approval => "approval",
            RuleAction::Block => "block",
            RuleAction::Alert => "alert",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "approval" => Ok(RuleAction::Approval),
            "block" => Ok(RuleAction::Block),
            "alert" => Ok(RuleAction::Alert),
            other => Err(format!("unsupported rule action: {other}")),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            RuleAction::Approval => "人工审批",
            RuleAction::Block => "直接阻止",
            RuleAction::Alert => "仅告警",
        }
    }
}

/// Per-environment rule enforcement tier. Tiers map every built-in rule's
/// baseline action to an effective action without editing the rule itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyTier {
    /// Production default: built-in rules apply their baseline action.
    Strict,
    /// Test / staging: deterministic intrusion stays blocked, container/exfil
    /// policy rules requiring occasional legitimate use downgrade to approval.
    Standard,
    /// Development / local: only irreversible host-destruction red lines (and
    /// reverse shells) keep their baseline action, everything else alerts.
    Relaxed,
    /// Shadow mode: every rule only records an alert and never interrupts.
    Observe,
}

impl PolicyTier {
    pub const ALL: [PolicyTier; 4] = [
        PolicyTier::Strict,
        PolicyTier::Standard,
        PolicyTier::Relaxed,
        PolicyTier::Observe,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyTier::Strict => "strict",
            PolicyTier::Standard => "standard",
            PolicyTier::Relaxed => "relaxed",
            PolicyTier::Observe => "observe",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "strict" => Ok(PolicyTier::Strict),
            "standard" => Ok(PolicyTier::Standard),
            "relaxed" => Ok(PolicyTier::Relaxed),
            "observe" => Ok(PolicyTier::Observe),
            other => Err(format!("unsupported policy tier: {other}")),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            PolicyTier::Strict => "严格",
            PolicyTier::Standard => "标准",
            PolicyTier::Relaxed => "宽松",
            PolicyTier::Observe => "仅观察",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            PolicyTier::Strict => "全部内置规则按草案基线动作执行，适用于生产环境",
            PolicyTier::Standard => {
                "确定性入侵类保持阻止；容器逃逸、文件共享域名、关闭审计等降级为人工审批，适用于测试/预发"
            }
            PolicyTier::Relaxed => {
                "仅保留不可逆主机破坏红线与反向 Shell 拦截，其余降级为仅告警，适用于开发/本地"
            }
            PolicyTier::Observe => "全部规则仅记录告警，不阻止也不进入审批，用于新规则试运行",
        }
    }

    /// Downgrading from the strict tier requires an explicit confirmation.
    pub fn is_downgrade_from(&self, previous: PolicyTier) -> bool {
        previous == PolicyTier::Strict && *self != PolicyTier::Strict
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
    /// Baseline action when the environment tier downgraded this match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downgraded_from: Option<RuleAction>,
}

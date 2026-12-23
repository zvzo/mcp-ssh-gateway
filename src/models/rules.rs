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


//! Custom dangerous-command rule persistence.

use crate::models::RuleAction;
use crate::models::RuleSeverity;
use crate::models::RuleView;
use rusqlite::params;
use rusqlite::OptionalExtension;
use rusqlite::Row;

use super::{now_iso, Db};

impl Db {
    // ------------------------------------------------------------------
    // Custom danger rules
    // ------------------------------------------------------------------

    fn map_rule_row(row: &Row<'_>) -> rusqlite::Result<RuleView> {
        Ok(RuleView {
            id: row.get(0)?,
            name: row.get(1)?,
            description: row.get(2)?,
            match_type: row.get(3)?,
            pattern: row.get(4)?,
            action: RuleAction::parse(&row.get::<_, String>(5)?).unwrap_or(RuleAction::Approval),
            severity: RuleSeverity::parse(&row.get::<_, String>(6)?).unwrap_or(RuleSeverity::High),
            enabled: row.get::<_, i64>(7)? != 0,
            builtin: false,
            category: "custom".into(),
            updated_at: Some(row.get(8)?),
        })
    }

    pub fn list_custom_rules(&self) -> rusqlite::Result<Vec<RuleView>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, name, description, match_type, pattern, action, severity, enabled, updated_at
             FROM danger_rules ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], Self::map_rule_row)?;
        rows.collect()
    }

    pub fn get_custom_rule(&self, id: &str) -> rusqlite::Result<Option<RuleView>> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT id, name, description, match_type, pattern, action, severity, enabled, updated_at
             FROM danger_rules WHERE id = ?1",
            params![id],
            Self::map_rule_row,
        )
        .optional()
    }

    pub fn insert_custom_rule(&self, rule: &RuleView) -> rusqlite::Result<()> {
        let now = now_iso();
        self.conn.lock().execute(
            "INSERT INTO danger_rules (id, name, description, match_type, pattern, action, severity, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![
                rule.id,
                rule.name,
                rule.description,
                rule.match_type,
                rule.pattern,
                rule.action.as_str(),
                rule.severity.as_str(),
                rule.enabled as i64,
                now,
            ],
        )?;
        crate::policy::invalidate_cache();
        Ok(())
    }

    pub fn update_custom_rule(&self, rule: &RuleView) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            "UPDATE danger_rules SET name = ?2, description = ?3, match_type = ?4, pattern = ?5,
             action = ?6, severity = ?7, enabled = ?8, updated_at = ?9 WHERE id = ?1",
            params![
                rule.id,
                rule.name,
                rule.description,
                rule.match_type,
                rule.pattern,
                rule.action.as_str(),
                rule.severity.as_str(),
                rule.enabled as i64,
                now_iso(),
            ],
        )?;
        if changed > 0 {
            crate::policy::invalidate_cache();
        }
        Ok(changed > 0)
    }

    pub fn delete_custom_rule(&self, id: &str) -> rusqlite::Result<bool> {
        let changed = self
            .conn
            .lock()
            .execute("DELETE FROM danger_rules WHERE id = ?1", params![id])?;
        if changed > 0 {
            crate::policy::invalidate_cache();
        }
        Ok(changed > 0)
    }
}

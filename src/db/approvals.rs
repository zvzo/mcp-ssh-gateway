//! Approval workflow persistence.

use crate::models::ApprovalPage;
use crate::models::ApprovalRow;
use crate::models::ApprovalStatus;
use rusqlite::params;
use rusqlite::OptionalExtension;
use rusqlite::Row;
use serde_json::Value;

use super::Db;

impl Db {
    // ------------------------------------------------------------------
    // Approvals
    // ------------------------------------------------------------------

    fn map_approval_row(row: &Row<'_>) -> rusqlite::Result<ApprovalRow> {
        let matches: String = row.get(18)?;
        let result: Option<String> = row.get(23)?;
        Ok(ApprovalRow {
            id: row.get(0)?,
            kind: row.get(1)?,
            created_at: row.get(2)?,
            expires_at: row.get(3)?,
            status: row.get(4)?,
            host_id: row.get(5)?,
            host_name: row.get(6)?,
            environment_id: row.get(7)?,
            environment_name: row.get(8)?,
            datasource_id: row.get(9)?,
            datasource_name: row.get(10)?,
            database: row.get(11)?,
            requester: row.get(12)?,
            source_ip: row.get(13)?,
            justification: row.get(14)?,
            command: row.get(15)?,
            timeout_secs: row.get::<_, i64>(16)? as u64,
            max_output_bytes: row.get::<_, i64>(17)? as usize,
            matches: serde_json::from_str(&matches).unwrap_or(Value::Array(vec![])),
            decided_at: row.get(19)?,
            decided_by: row.get(20)?,
            decision_note: row.get(21)?,
            error: row.get(22)?,
            result: result.and_then(|s| serde_json::from_str(&s).ok()),
            requester_token_id: row.get(24)?,
            command_hash: row.get(25)?,
            policy_tier_at_request: row.get(26)?,
            policy_fingerprint_at_request: row.get(27)?,
            target_fingerprint: row.get(28)?,
            decided_session_id: row.get(29)?,
        })
    }

    const APPROVAL_SELECT: &'static str = r#"
SELECT id, kind, created_at, expires_at, status, host_id, host_name, environment_id, environment_name,
       datasource_id, datasource_name, database, requester, source_ip, justification, command,
       timeout_secs, max_output_bytes, matches, decided_at, decided_by, decision_note, error, result,
       requester_token_id, command_hash, policy_tier_at_request, policy_fingerprint_at_request,
       target_fingerprint, decided_session_id
FROM approvals
"#;

    pub fn insert_approval(&self, row: &ApprovalRow) -> rusqlite::Result<()> {
        let matches = serde_json::to_string(&row.matches).unwrap_or_else(|_| "[]".into());
        self.conn.lock().execute(
            r#"INSERT INTO approvals (
                id, kind, created_at, expires_at, status, host_id, host_name, environment_id, environment_name,
                datasource_id, datasource_name, database, requester, source_ip, justification, command,
                timeout_secs, max_output_bytes, matches, decided_at, decided_by, decision_note, result, error,
                requester_token_id, command_hash, policy_tier_at_request, policy_fingerprint_at_request,
                target_fingerprint, decided_session_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24,
                      ?25, ?26, ?27, ?28, ?29, ?30)"#,
            params![
                row.id,
                row.kind,
                row.created_at,
                row.expires_at,
                row.status,
                row.host_id,
                row.host_name,
                row.environment_id,
                row.environment_name,
                row.datasource_id,
                row.datasource_name,
                row.database,
                row.requester,
                row.source_ip,
                row.justification,
                row.command,
                row.timeout_secs as i64,
                row.max_output_bytes as i64,
                matches,
                row.decided_at,
                row.decided_by,
                row.decision_note,
                row.result.as_ref().map(|v| v.to_string()),
                row.error,
                row.requester_token_id,
                row.command_hash,
                row.policy_tier_at_request,
                row.policy_fingerprint_at_request,
                row.target_fingerprint,
                row.decided_session_id,
            ],
        )?;
        Ok(())
    }

    pub fn get_approval(&self, id: &str) -> rusqlite::Result<Option<ApprovalRow>> {
        let sql = format!("{} WHERE id = ?1", Self::APPROVAL_SELECT);
        self.conn
            .lock()
            .query_row(&sql, params![id], Self::map_approval_row)
            .optional()
    }

    pub fn list_approvals(
        &self,
        status: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> rusqlite::Result<ApprovalPage> {
        let limit = limit.clamp(1, 100);
        let offset = offset.max(0);
        let conn = self.conn.lock();
        let pending_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM approvals WHERE status = 'pending'",
            [],
            |r| r.get(0),
        )?;
        let status = status.map(str::trim).filter(|s| !s.is_empty());
        let (total, rows): (i64, Vec<ApprovalRow>) = if let Some(status) = status {
            let total: i64 = conn.query_row(
                "SELECT COUNT(*) FROM approvals WHERE status = ?1",
                params![status],
                |r| r.get(0),
            )?;
            let order = if status == "pending" {
                "ORDER BY expires_at ASC"
            } else {
                "ORDER BY created_at DESC"
            };
            let sql = format!(
                "{} WHERE status = ?1 {order} LIMIT ?2 OFFSET ?3",
                Self::APPROVAL_SELECT
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![status, limit, offset], Self::map_approval_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            (total, rows)
        } else {
            let total: i64 = conn.query_row("SELECT COUNT(*) FROM approvals", [], |r| r.get(0))?;
            let sql = format!(
                "{} ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT ?1 OFFSET ?2",
                Self::APPROVAL_SELECT
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![limit, offset], Self::map_approval_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            (total, rows)
        };
        Ok(ApprovalPage {
            items: rows.into_iter().map(|r| r.into_view()).collect(),
            total,
            pending_count,
            limit,
            offset,
        })
    }

    pub fn pending_approval_count(&self) -> i64 {
        self.conn
            .lock()
            .query_row(
                "SELECT COUNT(*) FROM approvals WHERE status = 'pending'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    /// Atomically move a pending, non-expired approval into `approving`.
    pub fn claim_approval(&self, id: &str, now: &str, decided_by: &str) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            "UPDATE approvals SET status = 'approving', decided_by = ?2, decided_at = ?3
             WHERE id = ?1 AND status = 'pending' AND expires_at > ?3",
            params![id, decided_by, now],
        )?;
        Ok(changed > 0)
    }

    /// Finish an approval previously claimed with `claim_approval`.
    /// `result` is the JSON payload stored in the `result` column (SSH exec
    /// outcome or database write result, depending on the approval kind).
    pub fn finalize_approval(
        &self,
        id: &str,
        status: ApprovalStatus,
        result: Option<&Value>,
        error: Option<&str>,
    ) -> rusqlite::Result<bool> {
        let result_json = result.map(|r| r.to_string());
        let changed = self.conn.lock().execute(
            "UPDATE approvals SET status = ?2, result = ?3, error = ?4
             WHERE id = ?1 AND status = 'approving'",
            params![id, status.as_str(), result_json, error],
        )?;
        Ok(changed > 0)
    }

    pub fn set_approval_note(&self, id: &str, note: &str) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            "UPDATE approvals SET decision_note = ?2 WHERE id = ?1 AND status = 'approving'",
            params![id, note],
        )?;
        Ok(changed > 0)
    }

    /// Atomically reject a pending, non-expired approval.
    pub fn reject_approval(
        &self,
        id: &str,
        now: &str,
        decided_by: &str,
        note: Option<&str>,
    ) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            "UPDATE approvals SET status = 'rejected', decided_by = ?2, decided_at = ?3, decision_note = ?4
             WHERE id = ?1 AND status = 'pending' AND expires_at > ?3",
            params![id, decided_by, now, note],
        )?;
        Ok(changed > 0)
    }

    /// Mark a single pending approval as expired if its deadline has passed.
    pub fn expire_approval_if_due(&self, id: &str, now: &str) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            "UPDATE approvals SET status = 'expired', decided_by = 'system', decided_at = ?2,
             decision_note = '超时未处理，系统自动拒绝'
             WHERE id = ?1 AND status = 'pending' AND expires_at <= ?2",
            params![id, now],
        )?;
        Ok(changed > 0)
    }

    /// Expire every due pending approval and return the rows that transitioned.
    pub fn expire_due_approvals(&self, now: &str) -> rusqlite::Result<Vec<ApprovalRow>> {
        let due: Vec<ApprovalRow> = {
            let conn = self.conn.lock();
            let sql = format!(
                "{} WHERE status = 'pending' AND expires_at <= ?1",
                Self::APPROVAL_SELECT
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![now], Self::map_approval_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        let mut expired = Vec::new();
        for row in due {
            if self.expire_approval_if_due(&row.id, now)? {
                expired.push(row);
            }
        }
        Ok(expired)
    }
}

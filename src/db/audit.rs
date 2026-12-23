//! Audit log storage, queries and execution statistics.

use crate::audit::truncate_chars;
use crate::audit::AuditEvent;
use crate::audit::AuditFilter;
use crate::audit::AuditLog;
use crate::audit::AuditPage;
use crate::audit::MAX_AUDIT_COMMAND_CHARS;
use rusqlite::params;
use rusqlite::params_from_iter;
use rusqlite::types::Value as SqlValue;
use rusqlite::OptionalExtension;
use rusqlite::Row;
use serde_json::Value;

use super::{now_iso, Db, ExecStats};

impl Db {
    // ------------------------------------------------------------------
    // Audit
    // ------------------------------------------------------------------

    pub fn insert_audit(&self, event: &AuditEvent) -> rusqlite::Result<i64> {
        let mut detail = event
            .detail
            .as_ref()
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "null".into()));
        if let Some(d) = &detail {
            if d.len() > 65_536 {
                detail = Some(r#"{"truncated":true,"reason":"audit detail too large"}"#.into());
            }
        }
        let command = event
            .command
            .as_ref()
            .map(|c| truncate_chars(c, MAX_AUDIT_COMMAND_CHARS));
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT INTO audit_logs (
                ts, level, category, action, actor, source_ip, environment_id, environment_name,
                host_id, host_name, datasource_id, datasource_name, status, duration_ms, command, exit_code, detail
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)"#,
            params![
                now_iso(),
                event.level,
                event.category,
                event.action,
                event.actor,
                event.source_ip,
                event.environment_id,
                event.environment_name,
                event.host_id,
                event.host_name,
                event.datasource_id,
                event.datasource_name,
                event.status,
                event.duration_ms,
                command,
                event.exit_code,
                detail,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    fn audit_where(filter: &AuditFilter) -> (String, Vec<SqlValue>) {
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();
        let push_eq = |clauses: &mut Vec<String>,
                       values: &mut Vec<SqlValue>,
                       col: &str,
                       val: &Option<String>| {
            if let Some(v) = val.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                clauses.push(format!("{col} = ?"));
                values.push(SqlValue::Text(v.to_string()));
            }
        };
        push_eq(&mut clauses, &mut values, "category", &filter.category);
        push_eq(&mut clauses, &mut values, "status", &filter.status);
        push_eq(&mut clauses, &mut values, "level", &filter.level);
        push_eq(
            &mut clauses,
            &mut values,
            "environment_id",
            &filter.environment_id,
        );
        push_eq(&mut clauses, &mut values, "host_id", &filter.host_id);
        if let Some(q) = filter
            .q
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let escaped = q
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let pattern = format!("%{escaped}%");
            clauses.push(
                "(action LIKE ? ESCAPE '\\' OR command LIKE ? ESCAPE '\\' OR actor LIKE ? ESCAPE '\\' \
                 OR COALESCE(host_name,'') LIKE ? ESCAPE '\\' OR COALESCE(datasource_name,'') LIKE ? ESCAPE '\\' \
                 OR COALESCE(environment_name,'') LIKE ? ESCAPE '\\' \
                 OR COALESCE(detail,'') LIKE ? ESCAPE '\\')"
                    .into(),
            );
            for _ in 0..7 {
                values.push(SqlValue::Text(pattern.clone()));
            }
        }
        if let Some(since) = filter
            .since
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            clauses.push("ts >= ?".into());
            values.push(SqlValue::Text(since.to_string()));
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        (where_sql, values)
    }

    fn map_audit_row(row: &Row<'_>) -> rusqlite::Result<AuditLog> {
        let detail: Option<String> = row.get(17)?;
        Ok(AuditLog {
            id: row.get(0)?,
            ts: row.get(1)?,
            level: row.get(2)?,
            category: row.get(3)?,
            action: row.get(4)?,
            actor: row.get(5)?,
            source_ip: row.get(6)?,
            environment_id: row.get(7)?,
            environment_name: row.get(8)?,
            host_id: row.get(9)?,
            host_name: row.get(10)?,
            datasource_id: row.get(11)?,
            datasource_name: row.get(12)?,
            status: row.get(13)?,
            duration_ms: row.get(14)?,
            command: row.get(15)?,
            exit_code: row.get(16)?,
            detail: detail.map(|s| serde_json::from_str(&s).unwrap_or(Value::String(s))),
        })
    }

    pub fn query_audit(&self, filter: &AuditFilter) -> rusqlite::Result<AuditPage> {
        let limit = filter.limit.unwrap_or(50).clamp(1, 200);
        let offset = filter.offset.unwrap_or(0).max(0);
        let (where_sql, values) = Self::audit_where(filter);
        let conn = self.conn.lock();

        let count_sql = format!("SELECT COUNT(*) FROM audit_logs{where_sql}");
        let total: i64 =
            conn.query_row(&count_sql, params_from_iter(values.iter()), |r| r.get(0))?;

        let data_sql = format!(
            "SELECT id, ts, level, category, action, actor, source_ip, environment_id, environment_name, \
             host_id, host_name, datasource_id, datasource_name, status, duration_ms, command, exit_code, detail \
             FROM audit_logs{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        );
        let mut data_values = values;
        data_values.push(SqlValue::Integer(limit));
        data_values.push(SqlValue::Integer(offset));
        let mut stmt = conn.prepare(&data_sql)?;
        let rows = stmt.query_map(params_from_iter(data_values.iter()), Self::map_audit_row)?;
        let items: Vec<AuditLog> = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(AuditPage {
            items,
            total,
            limit,
            offset,
        })
    }

    /// Query for export (no pagination cap from the request, hard-capped at 20k rows).
    pub fn export_audit(
        &self,
        filter: &AuditFilter,
        max_rows: i64,
    ) -> rusqlite::Result<Vec<AuditLog>> {
        let (where_sql, mut values) = Self::audit_where(filter);
        values.push(SqlValue::Integer(max_rows.clamp(1, 20_000)));
        let sql = format!(
            "SELECT id, ts, level, category, action, actor, source_ip, environment_id, environment_name, \
             host_id, host_name, datasource_id, datasource_name, status, duration_ms, command, exit_code, detail \
             FROM audit_logs{where_sql} ORDER BY id DESC LIMIT ?"
        );
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values.iter()), Self::map_audit_row)?;
        rows.collect()
    }

    pub fn get_audit(&self, id: i64) -> rusqlite::Result<Option<AuditLog>> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT id, ts, level, category, action, actor, source_ip, environment_id, environment_name, \
             host_id, host_name, datasource_id, datasource_name, status, duration_ms, command, exit_code, detail \
             FROM audit_logs WHERE id = ?1",
            params![id],
            Self::map_audit_row,
        )
        .optional()
    }

    pub fn prune_audit_before(&self, cutoff_iso: &str) -> rusqlite::Result<usize> {
        let changed = self
            .conn
            .lock()
            .execute("DELETE FROM audit_logs WHERE ts < ?1", params![cutoff_iso])?;
        Ok(changed)
    }

    pub fn count_audit_since(&self, since_iso: &str) -> rusqlite::Result<i64> {
        self.conn.lock().query_row(
            "SELECT COUNT(*) FROM audit_logs WHERE ts >= ?1",
            params![since_iso],
            |r| r.get(0),
        )
    }

    /// Count user-initiated executions since `since_iso`: SSH commands and
    /// database SQL (both read queries and write executions).
    pub fn count_execs_since(&self, since_iso: &str) -> rusqlite::Result<i64> {
        let stats = self.exec_stats_since(since_iso)?;
        Ok(stats.success + stats.failed)
    }

    /// Today's execution outcomes since `since_iso`: SSH commands and database
    /// SQL split into success / failed, plus rejected attempts (approval
    /// rejected, approval timed out, or blocked by a direct-block rule).
    pub fn exec_stats_since(&self, since_iso: &str) -> rusqlite::Result<ExecStats> {
        self.conn.lock().query_row(
            "SELECT \
                COALESCE(SUM(CASE WHEN ((category = 'ssh' AND action = 'exec') \
                    OR (category = 'db' AND action IN ('query', 'exec'))) \
                    AND status = 'success' THEN 1 ELSE 0 END), 0), \
                COALESCE(SUM(CASE WHEN ((category = 'ssh' AND action = 'exec') \
                    OR (category = 'db' AND action IN ('query', 'exec'))) \
                    AND status <> 'success' THEN 1 ELSE 0 END), 0), \
                COALESCE(SUM(CASE WHEN (category = 'approval' AND action IN ('rejected', 'expired')) \
                    OR (category = 'policy' AND action = 'blocked') THEN 1 ELSE 0 END), 0) \
             FROM audit_logs WHERE ts >= ?1",
            params![since_iso],
            |r| {
                Ok(ExecStats {
                    success: r.get(0)?,
                    failed: r.get(1)?,
                    rejected: r.get(2)?,
                })
            },
        )
    }
}

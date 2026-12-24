//! MCP access token persistence.

use crate::models::CommandMode;
use crate::models::GrantAccess;
use crate::models::GrantResourceType;
use crate::models::McpTokenRow;
use crate::models::TokenGrant;
use rusqlite::params;
use rusqlite::OptionalExtension;
use rusqlite::Row;

use super::Db;

impl Db {
    // ------------------------------------------------------------------
    // MCP access tokens
    // ------------------------------------------------------------------

    const MCP_TOKEN_SELECT: &'static str = r#"
SELECT id, name, note, hint, token_hash, enabled, is_default, created_at, updated_at,
       last_used_at, last_used_ip, expires_at, scopes
FROM mcp_tokens
"#;

    fn map_mcp_token_row(row: &Row<'_>) -> rusqlite::Result<McpTokenRow> {
        let scopes_raw: String = row.get(12)?;
        Ok(McpTokenRow {
            id: row.get(0)?,
            name: row.get(1)?,
            note: row.get(2)?,
            hint: row.get(3)?,
            token_hash: row.get(4)?,
            enabled: row.get::<_, i64>(5)? != 0,
            is_default: row.get::<_, i64>(6)? != 0,
            created_at: row.get(7)?,
            updated_at: row.get(8)?,
            last_used_at: row.get(9)?,
            last_used_ip: row.get(10)?,
            expires_at: row.get(11)?,
            scopes: crate::models::parse_scopes_column(&scopes_raw),
        })
    }

    pub fn list_mcp_tokens(&self) -> rusqlite::Result<Vec<McpTokenRow>> {
        let sql = format!(
            "{} ORDER BY is_default DESC, created_at ASC, name COLLATE NOCASE ASC",
            Self::MCP_TOKEN_SELECT
        );
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], Self::map_mcp_token_row)?;
        rows.collect()
    }

    pub fn get_mcp_token(&self, id: &str) -> rusqlite::Result<Option<McpTokenRow>> {
        let sql = format!("{} WHERE id = ?1", Self::MCP_TOKEN_SELECT);
        self.conn
            .lock()
            .query_row(&sql, params![id], Self::map_mcp_token_row)
            .optional()
    }

    pub fn find_mcp_token_by_hash(
        &self,
        token_hash: &str,
    ) -> rusqlite::Result<Option<McpTokenRow>> {
        let sql = format!("{} WHERE token_hash = ?1", Self::MCP_TOKEN_SELECT);
        self.conn
            .lock()
            .query_row(&sql, params![token_hash], Self::map_mcp_token_row)
            .optional()
    }

    pub fn insert_mcp_token(&self, row: &McpTokenRow) -> rusqlite::Result<()> {
        self.conn.lock().execute(
            r#"INSERT INTO mcp_tokens (
                id, name, note, hint, token_hash, enabled, is_default, created_at, updated_at,
                last_used_at, last_used_ip, expires_at, scopes
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"#,
            params![
                row.id,
                row.name,
                row.note,
                row.hint,
                row.token_hash,
                row.enabled as i64,
                row.is_default as i64,
                row.created_at,
                row.updated_at,
                row.last_used_at,
                row.last_used_ip,
                row.expires_at,
                crate::models::scopes_column(&row.scopes),
            ],
        )?;
        Ok(())
    }

    /// Update the editable metadata of a token (name, note, enabled, expiry, scopes).
    #[allow(clippy::too_many_arguments)]
    pub fn update_mcp_token(
        &self,
        id: &str,
        name: &str,
        note: Option<&str>,
        enabled: bool,
        expires_at: Option<&str>,
        scopes: &[String],
        updated_at: &str,
    ) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            r#"UPDATE mcp_tokens
               SET name = ?2, note = ?3, enabled = ?4, expires_at = ?5, scopes = ?6, updated_at = ?7
               WHERE id = ?1"#,
            params![
                id,
                name,
                note,
                enabled as i64,
                expires_at,
                crate::models::scopes_column(scopes),
                updated_at
            ],
        )?;
        Ok(changed > 0)
    }

    /// Replace the secret hash / hint of an existing token (rotation).
    pub fn rotate_mcp_token_secret(
        &self,
        id: &str,
        token_hash: &str,
        hint: &str,
        updated_at: &str,
    ) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            "UPDATE mcp_tokens SET token_hash = ?2, hint = ?3, updated_at = ?4 WHERE id = ?1",
            params![id, token_hash, hint, updated_at],
        )?;
        Ok(changed > 0)
    }

    pub fn touch_mcp_token(
        &self,
        id: &str,
        source_ip: Option<&str>,
        used_at: &str,
    ) -> rusqlite::Result<()> {
        self.conn.lock().execute(
            "UPDATE mcp_tokens SET last_used_at = ?2, last_used_ip = ?3 WHERE id = ?1",
            params![id, used_at, source_ip],
        )?;
        Ok(())
    }

    pub fn delete_mcp_token(&self, id: &str) -> rusqlite::Result<bool> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM token_grants WHERE token_id = ?1", params![id])?;
        let changed = conn.execute("DELETE FROM mcp_tokens WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    // ------------------------------------------------------------------
    // Object-level grants
    // ------------------------------------------------------------------

    pub fn list_token_grants(&self, token_id: &str) -> rusqlite::Result<Vec<TokenGrant>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT resource_type, resource_id, access, command_mode, command_allowlist
               FROM token_grants WHERE token_id = ?1
               ORDER BY resource_type, resource_id"#,
        )?;
        let rows = stmt.query_map(params![token_id], |row| {
            let resource_type: String = row.get(0)?;
            let access: String = row.get(2)?;
            let mode: String = row.get(3)?;
            let allowlist_raw: String = row.get(4)?;
            Ok(TokenGrant {
                resource_type: GrantResourceType::parse(&resource_type)
                    .unwrap_or(GrantResourceType::Host),
                resource_id: row.get(1)?,
                access: GrantAccess::parse(&access).unwrap_or(GrantAccess::Read),
                command_mode: CommandMode::parse(&mode).unwrap_or(CommandMode::Readonly),
                command_allowlist: serde_json::from_str(&allowlist_raw).unwrap_or_default(),
            })
        })?;
        rows.collect()
    }

    /// Atomically replace all grants of a token.
    pub fn set_token_grants(&self, token_id: &str, grants: &[TokenGrant]) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM token_grants WHERE token_id = ?1",
            params![token_id],
        )?;
        for g in grants {
            let allowlist =
                serde_json::to_string(&g.command_allowlist).unwrap_or_else(|_| "[]".into());
            tx.execute(
                r#"INSERT INTO token_grants (
                    token_id, resource_type, resource_id, access, command_mode,
                    command_allowlist, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"#,
                params![
                    token_id,
                    g.resource_type.as_str(),
                    g.resource_id,
                    g.access.as_str(),
                    g.command_mode.as_str(),
                    allowlist,
                    crate::db::now_iso(),
                ],
            )?;
        }
        tx.commit()
    }
}

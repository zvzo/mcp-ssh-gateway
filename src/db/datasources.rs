//! Database datasource persistence.

use crate::models::DataSourceRow;
use rusqlite::params;
use rusqlite::OptionalExtension;
use rusqlite::Row;

use super::Db;

impl Db {
    // ------------------------------------------------------------------
    // Database datasources (metadata + encrypted credentials)
    // ------------------------------------------------------------------

    fn map_datasource_row(row: &Row<'_>) -> rusqlite::Result<DataSourceRow> {
        fn json_list(raw: String) -> Vec<String> {
            serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default()
        }
        let allowed: String = row.get(19)?;
        let masked: String = row.get(20)?;
        let lan_whitelist: String = row.get(32)?;
        Ok(DataSourceRow {
            id: row.get(0)?,
            environment_id: row.get(1)?,
            environment_name: row.get(2)?,
            name: row.get(3)?,
            db_type: row.get(4)?,
            host: row.get(5)?,
            port: row.get::<_, i64>(6)? as u16,
            database_name: row.get(7)?,
            username: row.get(8)?,
            password_enc: row.get(9)?,
            sqlite_path: row.get(10)?,
            extra_options: row.get(11)?,
            mode: row.get(12)?,
            max_rows: row.get::<_, i64>(13)? as u32,
            timeout_seconds: row.get::<_, i64>(14)? as u32,
            connect_timeout_secs: row.get::<_, i64>(15)? as u32,
            keepalive_enabled: row.get::<_, i64>(16)? != 0,
            keepalive_interval_secs: row.get::<_, i64>(17)? as u32,
            keepalive_max_missed: row.get::<_, i64>(18)? as u32,
            allowed_databases: json_list(allowed),
            masked_columns: json_list(masked),
            enabled: row.get::<_, i64>(21)? != 0,
            description: row.get(22)?,
            created_at: row.get(23)?,
            updated_at: row.get(24)?,
            lan_enabled: row.get::<_, i64>(25)? != 0,
            lan_port: row.get::<_, i64>(26)? as u16,
            lan_username: row.get(27)?,
            lan_password_enc: row.get(28)?,
            lan_pool_size: (row.get::<_, i64>(29)? as u32).max(1),
            lan_access_mode: row.get(30)?,
            lan_ip_mode: row.get(31)?,
            lan_whitelist: json_list(lan_whitelist),
        })
    }

    const DATASOURCE_SELECT: &'static str = r#"
SELECT d.id, d.environment_id, e.name, d.name, d.db_type, d.host, d.port, d.database_name,
       d.username, d.password_enc, d.sqlite_path, d.extra_options, d.mode, d.max_rows,
       d.timeout_seconds, d.connect_timeout_secs, d.keepalive_enabled, d.keepalive_interval_secs,
       d.keepalive_max_missed, d.allowed_databases, d.masked_columns, d.enabled, d.description,
       d.created_at, d.updated_at, d.lan_enabled, d.lan_port, d.lan_username, d.lan_password_enc,
       d.lan_pool_size, d.lan_access_mode, d.lan_ip_mode, d.lan_whitelist
FROM db_datasources d JOIN environments e ON e.id = d.environment_id
"#;

    pub fn list_datasources(&self) -> rusqlite::Result<Vec<DataSourceRow>> {
        let conn = self.conn.lock();
        let sql = format!(
            "{} ORDER BY e.name COLLATE NOCASE ASC, d.name COLLATE NOCASE ASC",
            Self::DATASOURCE_SELECT
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], Self::map_datasource_row)?;
        rows.collect()
    }

    pub fn get_datasource(&self, id: &str) -> rusqlite::Result<Option<DataSourceRow>> {
        let conn = self.conn.lock();
        let sql = format!("{} WHERE d.id = ?1", Self::DATASOURCE_SELECT);
        conn.query_row(&sql, params![id], Self::map_datasource_row)
            .optional()
    }

    pub fn insert_datasource(&self, row: &DataSourceRow) -> rusqlite::Result<()> {
        let allowed = serde_json::to_string(&row.allowed_databases).unwrap_or_else(|_| "[]".into());
        let masked = serde_json::to_string(&row.masked_columns).unwrap_or_else(|_| "[]".into());
        let lan_whitelist =
            serde_json::to_string(&row.lan_whitelist).unwrap_or_else(|_| "[]".into());
        self.conn.lock().execute(
            r#"INSERT INTO db_datasources (
                id, environment_id, name, db_type, host, port, database_name, username, password_enc,
                sqlite_path, extra_options, mode, max_rows, timeout_seconds, connect_timeout_secs,
                keepalive_enabled, keepalive_interval_secs, keepalive_max_missed, allowed_databases,
                masked_columns, enabled, description, created_at, updated_at,
                lan_enabled, lan_port, lan_username, lan_password_enc, lan_pool_size,
                lan_access_mode, lan_ip_mode, lan_whitelist
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32)"#,
            params![
                row.id,
                row.environment_id,
                row.name,
                row.db_type,
                row.host,
                row.port as i64,
                row.database_name,
                row.username,
                row.password_enc,
                row.sqlite_path,
                row.extra_options,
                row.mode,
                row.max_rows as i64,
                row.timeout_seconds as i64,
                row.connect_timeout_secs as i64,
                row.keepalive_enabled as i64,
                row.keepalive_interval_secs as i64,
                row.keepalive_max_missed as i64,
                allowed,
                masked,
                row.enabled as i64,
                row.description,
                row.created_at,
                row.updated_at,
                row.lan_enabled as i64,
                row.lan_port as i64,
                row.lan_username,
                row.lan_password_enc,
                row.lan_pool_size.max(1) as i64,
                row.lan_access_mode,
                row.lan_ip_mode,
                lan_whitelist,
            ],
        )?;
        Ok(())
    }

    pub fn update_datasource(&self, row: &DataSourceRow) -> rusqlite::Result<bool> {
        let allowed = serde_json::to_string(&row.allowed_databases).unwrap_or_else(|_| "[]".into());
        let masked = serde_json::to_string(&row.masked_columns).unwrap_or_else(|_| "[]".into());
        let lan_whitelist =
            serde_json::to_string(&row.lan_whitelist).unwrap_or_else(|_| "[]".into());
        let changed = self.conn.lock().execute(
            r#"UPDATE db_datasources SET
                environment_id = ?2, name = ?3, db_type = ?4, host = ?5, port = ?6,
                database_name = ?7, username = ?8, password_enc = ?9, sqlite_path = ?10,
                extra_options = ?11, mode = ?12, max_rows = ?13, timeout_seconds = ?14,
                connect_timeout_secs = ?15, keepalive_enabled = ?16, keepalive_interval_secs = ?17,
                keepalive_max_missed = ?18, allowed_databases = ?19, masked_columns = ?20,
                enabled = ?21, description = ?22, updated_at = ?23,
                lan_enabled = ?24, lan_port = ?25, lan_username = ?26, lan_password_enc = ?27,
                lan_pool_size = ?28, lan_access_mode = ?29, lan_ip_mode = ?30, lan_whitelist = ?31
             WHERE id = ?1"#,
            params![
                row.id,
                row.environment_id,
                row.name,
                row.db_type,
                row.host,
                row.port as i64,
                row.database_name,
                row.username,
                row.password_enc,
                row.sqlite_path,
                row.extra_options,
                row.mode,
                row.max_rows as i64,
                row.timeout_seconds as i64,
                row.connect_timeout_secs as i64,
                row.keepalive_enabled as i64,
                row.keepalive_interval_secs as i64,
                row.keepalive_max_missed as i64,
                allowed,
                masked,
                row.enabled as i64,
                row.description,
                row.updated_at,
                row.lan_enabled as i64,
                row.lan_port as i64,
                row.lan_username,
                row.lan_password_enc,
                row.lan_pool_size.max(1) as i64,
                row.lan_access_mode,
                row.lan_ip_mode,
                lan_whitelist,
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_datasource(&self, id: &str) -> rusqlite::Result<bool> {
        let changed = self
            .conn
            .lock()
            .execute("DELETE FROM db_datasources WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }
}

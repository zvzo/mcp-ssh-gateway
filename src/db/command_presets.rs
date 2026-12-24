//! Command allowlist preset library persistence (`command_presets`).

use crate::models::CommandPreset;
use crate::models::BUILTIN_COMMAND_PRESETS;
use rusqlite::params;
use rusqlite::Connection;
use rusqlite::OptionalExtension;
use rusqlite::Row;

use super::now_iso;
use super::Db;

const PRESET_SELECT: &str = r#"
SELECT id, name, description, category, template, builtin, enabled, created_at, updated_at
FROM command_presets
"#;

fn map_preset_row(row: &Row<'_>) -> rusqlite::Result<CommandPreset> {
    Ok(CommandPreset {
        id: row.get(0)?,
        name: row.get(1)?,
        description: row.get(2)?,
        category: row.get(3)?,
        template: row.get(4)?,
        builtin: row.get::<_, i64>(5)? != 0,
        enabled: row.get::<_, i64>(6)? != 0,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

/// Seed built-in presets during migration. Uses `INSERT OR IGNORE` so admin
/// edits / disables are preserved across restarts.
pub(super) fn seed_builtin_presets(conn: &Connection) -> rusqlite::Result<()> {
    for builtin in BUILTIN_COMMAND_PRESETS {
        let preset = CommandPreset::from(builtin);
        conn.execute(
            r#"INSERT OR IGNORE INTO command_presets (
                id, name, description, category, template, builtin, enabled, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, 1, 1, ?6, ?7)"#,
            params![
                preset.id,
                preset.name,
                preset.description,
                preset.category,
                preset.template,
                preset.created_at,
                preset.updated_at,
            ],
        )?;
    }
    Ok(())
}

impl Db {
    /// List presets ordered by builtin category order, then name.
    pub fn list_command_presets(&self) -> rusqlite::Result<Vec<CommandPreset>> {
        let sql = format!(
            "{} ORDER BY builtin DESC, category ASC, name COLLATE NOCASE ASC, id ASC",
            PRESET_SELECT
        );
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], map_preset_row)?;
        rows.collect()
    }

    pub fn get_command_preset(&self, id: &str) -> rusqlite::Result<Option<CommandPreset>> {
        let sql = format!("{} WHERE id = ?1", PRESET_SELECT);
        self.conn
            .lock()
            .query_row(&sql, params![id], map_preset_row)
            .optional()
    }

    pub fn insert_command_preset(&self, preset: &CommandPreset) -> rusqlite::Result<()> {
        self.conn.lock().execute(
            r#"INSERT INTO command_presets (
                id, name, description, category, template, builtin, enabled, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"#,
            params![
                preset.id,
                preset.name,
                preset.description,
                preset.category,
                preset.template,
                preset.builtin as i64,
                preset.enabled as i64,
                preset.created_at,
                preset.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Update mutable preset fields (template/name/category/description/enabled).
    pub fn update_command_preset(
        &self,
        id: &str,
        name: &str,
        description: &str,
        category: &str,
        template: &str,
        enabled: bool,
    ) -> rusqlite::Result<bool> {
        let updated_at = now_iso();
        let changed = self.conn.lock().execute(
            r#"UPDATE command_presets
               SET name = ?2, description = ?3, category = ?4, template = ?5, enabled = ?6, updated_at = ?7
               WHERE id = ?1"#,
            params![
                id,
                name,
                description,
                category,
                template,
                enabled as i64,
                updated_at
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_command_preset(&self, id: &str) -> rusqlite::Result<bool> {
        let changed = self
            .conn
            .lock()
            .execute("DELETE FROM command_presets WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }
}

//! Settings, bootstrap schema migration and connection setup.

use rusqlite::params;
use rusqlite::OptionalExtension;

use super::{
    now_iso, Db, DEFAULT_APPROVAL_TIMEOUT_SECS, DEFAULT_AUDIT_RETENTION_DAYS,
    SETTING_APPROVAL_TIMEOUT_SECS, SETTING_AUDIT_RETENTION_DAYS, SETTING_DISABLED_BUILTIN_RULES,
    SETTING_DISABLED_SQL_RULES, SETTING_LAN_ACCESS_ENABLED, SETTING_LAN_BLACKLIST,
    SETTING_LAN_IP_MODE, SETTING_LAN_WHITELIST,
};

impl Db {
    // ------------------------------------------------------------------
    // Settings
    // ------------------------------------------------------------------

    pub fn get_setting(&self, key: &str) -> rusqlite::Result<Option<String>> {
        self.conn
            .lock()
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
    }

    pub fn set_setting(&self, key: &str, value: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, now_iso()],
        )?;
        drop(conn);
        // Settings include disabled_builtin_rules; policy snapshots are rebuilt lazily.
        crate::policy::invalidate_cache();
        Ok(())
    }

    pub fn delete_setting(&self, key: &str) -> rusqlite::Result<()> {
        self.conn
            .lock()
            .execute("DELETE FROM settings WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn audit_retention_days(&self) -> i64 {
        self.get_setting(SETTING_AUDIT_RETENTION_DAYS)
            .ok()
            .flatten()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(DEFAULT_AUDIT_RETENTION_DAYS)
            .max(0)
    }

    pub fn approval_timeout_secs(&self) -> u64 {
        self.get_setting(SETTING_APPROVAL_TIMEOUT_SECS)
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_APPROVAL_TIMEOUT_SECS)
            .clamp(30, 3600)
    }

    pub fn disabled_builtin_rules(&self) -> Vec<String> {
        self.get_setting(SETTING_DISABLED_BUILTIN_RULES)
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
            .unwrap_or_default()
    }

    pub fn disabled_sql_rules(&self) -> Vec<String> {
        self.get_setting(SETTING_DISABLED_SQL_RULES)
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
            .unwrap_or_default()
    }

    pub fn lan_access_enabled(&self) -> bool {
        matches!(
            self.get_setting(SETTING_LAN_ACCESS_ENABLED)
                .ok()
                .flatten()
                .as_deref(),
            Some("true") | Some("1")
        )
    }

    /// Raw stored LAN IP policy mode (`all` / `whitelist` / `blacklist`).
    pub fn lan_ip_mode_raw(&self) -> String {
        self.get_setting(SETTING_LAN_IP_MODE)
            .ok()
            .flatten()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "all".to_string())
    }

    fn setting_string_list(&self, key: &str) -> Vec<String> {
        self.get_setting(key)
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
            .unwrap_or_default()
    }

    pub fn lan_whitelist(&self) -> Vec<String> {
        self.setting_string_list(SETTING_LAN_WHITELIST)
    }

    pub fn lan_blacklist(&self) -> Vec<String> {
        self.setting_string_list(SETTING_LAN_BLACKLIST)
    }
}

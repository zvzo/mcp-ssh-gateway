//! SQLite persistence: environments, hosts, settings, audit logs, rules and approvals.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use parking_lot::Mutex;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row};
use serde_json::Value;

use crate::audit::{truncate_chars, AuditEvent, AuditFilter, AuditLog, AuditPage, MAX_AUDIT_COMMAND_CHARS};
use crate::crypto::{restrict_file_permissions, CryptoError};
use crate::models::{
    ApprovalPage, ApprovalRow, ApprovalStatus, AuthType, DataSourceRow, Environment,
    HostKeyPolicy, HostRuntime, HostView, McpTokenRow, RuleAction, RuleSeverity, RuleView,
};

pub const SETTING_ADMIN_PASSWORD_HASH: &str = "admin_password_hash";
pub const SETTING_MCP_TOKEN_ENC: &str = "mcp_token_enc";
pub const SETTING_AUDIT_RETENTION_DAYS: &str = "audit_retention_days";
pub const SETTING_APPROVAL_TIMEOUT_SECS: &str = "approval_timeout_secs";
pub const SETTING_DISABLED_BUILTIN_RULES: &str = "disabled_builtin_rules";
pub const SETTING_DISABLED_SQL_RULES: &str = "disabled_sql_rules";
pub const SETTING_LAN_ACCESS_ENABLED: &str = "lan_access_enabled";
pub const SETTING_LAN_IP_MODE: &str = "lan_ip_mode";
pub const SETTING_LAN_WHITELIST: &str = "lan_whitelist";
pub const SETTING_LAN_BLACKLIST: &str = "lan_blacklist";

/// Execution outcome counts for the overview's "today" card.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecStats {
    pub success: i64,
    pub failed: i64,
    pub rejected: i64,
}

pub const DEFAULT_AUDIT_RETENTION_DAYS: i64 = 90;
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 300;

pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn format_iso(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[derive(Debug, thiserror::Error)]
pub enum HostLookupError {
    #[error("host not found: {0}")]
    NotFound(String),
    #[error("host name '{0}' is ambiguous; specify environment (candidates: {1})")]
    Ambiguous(String, String),
}

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    path: Arc<PathBuf>,
}

/// Host row including encrypted secret material. Never serialize this directly.
#[derive(Debug, Clone)]
pub struct HostRow {
    pub id: String,
    pub environment_id: String,
    pub environment_name: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_type: String,
    pub password_enc: Option<String>,
    pub private_key_enc: Option<String>,
    pub passphrase_enc: Option<String>,
    pub host_key_policy: String,
    pub host_key_fingerprint: Option<String>,
    pub keepalive_interval_secs: u32,
    pub keepalive_max_missed: u32,
    pub connect_timeout_secs: u32,
    pub max_sessions: u32,
    pub auto_connect: bool,
    pub enabled: bool,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl HostRow {
    pub fn auth_type(&self) -> AuthType {
        AuthType::parse(&self.auth_type).unwrap_or(AuthType::Password)
    }

    pub fn host_key_policy(&self) -> HostKeyPolicy {
        HostKeyPolicy::parse(&self.host_key_policy).unwrap_or(HostKeyPolicy::AcceptNew)
    }

    pub fn target_label(&self) -> String {
        format!(
            "{}/{} ({}@{}:{})",
            self.environment_name, self.name, self.username, self.host, self.port
        )
    }

    pub fn to_view(&self) -> HostView {
        HostView {
            id: self.id.clone(),
            environment_id: self.environment_id.clone(),
            environment_name: self.environment_name.clone(),
            name: self.name.clone(),
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            auth_type: self.auth_type(),
            has_password: self.password_enc.is_some(),
            has_private_key: self.private_key_enc.is_some(),
            has_passphrase: self.passphrase_enc.is_some(),
            host_key_policy: self.host_key_policy(),
            host_key_fingerprint: self.host_key_fingerprint.clone(),
            keepalive_interval_secs: self.keepalive_interval_secs,
            keepalive_max_missed: self.keepalive_max_missed,
            connect_timeout_secs: self.connect_timeout_secs,
            max_sessions: self.max_sessions,
            auto_connect: self.auto_connect,
            enabled: self.enabled,
            description: self.description.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            runtime: if self.enabled {
                HostRuntime::default()
            } else {
                HostRuntime::disabled()
            },
        }
    }
}

const HOST_SELECT: &str = r#"
SELECT h.id, h.environment_id, e.name AS environment_name, h.name, h.host, h.port, h.username,
       h.auth_type, h.password_enc, h.private_key_enc, h.passphrase_enc, h.host_key_policy,
       h.host_key_fingerprint, h.keepalive_interval_secs, h.keepalive_max_missed,
       h.connect_timeout_secs, h.max_sessions, h.auto_connect, h.enabled, h.description,
       h.created_at, h.updated_at
FROM hosts h JOIN environments e ON e.id = h.environment_id
"#;

fn map_host_row(row: &Row<'_>) -> rusqlite::Result<HostRow> {
    Ok(HostRow {
        id: row.get(0)?,
        environment_id: row.get(1)?,
        environment_name: row.get(2)?,
        name: row.get(3)?,
        host: row.get(4)?,
        port: row.get(5)?,
        username: row.get(6)?,
        auth_type: row.get(7)?,
        password_enc: row.get(8)?,
        private_key_enc: row.get(9)?,
        passphrase_enc: row.get(10)?,
        host_key_policy: row.get(11)?,
        host_key_fingerprint: row.get(12)?,
        keepalive_interval_secs: row.get(13)?,
        keepalive_max_missed: row.get(14)?,
        connect_timeout_secs: row.get(15)?,
        max_sessions: row.get(16)?,
        auto_connect: row.get::<_, i64>(17)? != 0,
        enabled: row.get::<_, i64>(18)? != 0,
        description: row.get(19)?,
        created_at: row.get(20)?,
        updated_at: row.get(21)?,
    })
}

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            path: Arc::new(path.to_path_buf()),
        };
        db.migrate()?;
        restrict_file_permissions(path);
        Ok(db)
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            path: Arc::new(PathBuf::from(":memory:")),
        };
        db.migrate()?;
        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn migrate(&self) -> rusqlite::Result<()> {
        let conn = self.conn.lock();
        conn.execute_batch(
            r#"
CREATE TABLE IF NOT EXISTS environments (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id TEXT PRIMARY KEY,
    environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE RESTRICT,
    name TEXT NOT NULL COLLATE NOCASE,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    username TEXT NOT NULL,
    auth_type TEXT NOT NULL,
    password_enc TEXT,
    private_key_enc TEXT,
    passphrase_enc TEXT,
    host_key_policy TEXT NOT NULL DEFAULT 'accept_new',
    host_key_fingerprint TEXT,
    keepalive_interval_secs INTEGER NOT NULL DEFAULT 30,
    keepalive_max_missed INTEGER NOT NULL DEFAULT 3,
    connect_timeout_secs INTEGER NOT NULL DEFAULT 10,
    max_sessions INTEGER NOT NULL DEFAULT 4,
    auto_connect INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    description TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(environment_id, name)
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    level TEXT NOT NULL,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    source_ip TEXT,
    environment_id TEXT,
    environment_name TEXT,
    host_id TEXT,
    host_name TEXT,
    status TEXT NOT NULL,
    duration_ms INTEGER,
    command TEXT,
    exit_code INTEGER,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_logs(category, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_host ON audit_logs(host_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_status ON audit_logs(status, ts DESC);

CREATE TABLE IF NOT EXISTS danger_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    match_type TEXT NOT NULL,
    pattern TEXT NOT NULL,
    action TEXT NOT NULL,
    severity TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'ssh',
    host_id TEXT NOT NULL,
    host_name TEXT NOT NULL,
    environment_id TEXT,
    environment_name TEXT,
    datasource_id TEXT,
    datasource_name TEXT,
    database TEXT,
    requester TEXT NOT NULL,
    source_ip TEXT,
    justification TEXT,
    command TEXT NOT NULL,
    timeout_secs INTEGER NOT NULL,
    max_output_bytes INTEGER NOT NULL,
    matches TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT,
    decision_note TEXT,
    result TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, created_at);
CREATE INDEX IF NOT EXISTS idx_approvals_expires ON approvals(status, expires_at);

CREATE TABLE IF NOT EXISTS mcp_tokens (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    note TEXT,
    hint TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    is_default INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_used_at TEXT,
    last_used_ip TEXT,
    expires_at TEXT,
    scopes TEXT NOT NULL DEFAULT 'ssh,db:read,db:write'
);

CREATE TABLE IF NOT EXISTS db_datasources (
    id TEXT PRIMARY KEY,
    environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE RESTRICT,
    name TEXT NOT NULL COLLATE NOCASE,
    db_type TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    database_name TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    password_enc TEXT,
    sqlite_path TEXT NOT NULL DEFAULT '',
    extra_options TEXT NOT NULL DEFAULT '{}',
    mode TEXT NOT NULL DEFAULT 'readonly',
    max_rows INTEGER NOT NULL DEFAULT 100,
    timeout_seconds INTEGER NOT NULL DEFAULT 15,
    connect_timeout_secs INTEGER NOT NULL DEFAULT 10,
    keepalive_enabled INTEGER NOT NULL DEFAULT 1,
    keepalive_interval_secs INTEGER NOT NULL DEFAULT 30,
    keepalive_max_missed INTEGER NOT NULL DEFAULT 3,
    allowed_databases TEXT NOT NULL DEFAULT '[]',
    masked_columns TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    description TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(environment_id, name)
);
CREATE INDEX IF NOT EXISTS idx_datasources_env ON db_datasources(environment_id);
"#,
        )?;
        // Upgrade older audit_logs tables in place (SQLite ADD COLUMN is cheap and idempotent).
        Self::ensure_column(&conn, "audit_logs", "datasource_id", "TEXT")?;
        Self::ensure_column(&conn, "audit_logs", "datasource_name", "TEXT")?;
        // Token capability scopes + database approvals (phase 2/3).
        Self::ensure_column(
            &conn,
            "mcp_tokens",
            "scopes",
            "TEXT NOT NULL DEFAULT 'ssh,db:read,db:write'",
        )?;
        Self::ensure_column(&conn, "approvals", "kind", "TEXT NOT NULL DEFAULT 'ssh'")?;
        Self::ensure_column(&conn, "approvals", "datasource_id", "TEXT")?;
        Self::ensure_column(&conn, "approvals", "datasource_name", "TEXT")?;
        Self::ensure_column(&conn, "approvals", "database", "TEXT")?;
        Ok(())
    }

    fn ensure_column(conn: &Connection, table: &str, column: &str, ddl: &str) -> rusqlite::Result<()> {
        let exists = {
            let sql = format!("PRAGMA table_info({table})");
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query([])?;
            let mut found = false;
            while let Some(row) = rows.next()? {
                let name: String = row.get(1)?;
                if name == column {
                    found = true;
                    break;
                }
            }
            found
        };
        if !exists {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}"))?;
        }
        Ok(())
    }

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

    pub fn find_mcp_token_by_hash(&self, token_hash: &str) -> rusqlite::Result<Option<McpTokenRow>> {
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
        let changed = self
            .conn
            .lock()
            .execute("DELETE FROM mcp_tokens WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    // ------------------------------------------------------------------
    // Environments
    // ------------------------------------------------------------------

    fn map_environment(row: &Row<'_>) -> rusqlite::Result<Environment> {
        Ok(Environment {
            id: row.get(0)?,
            name: row.get(1)?,
            description: row.get(2)?,
            created_at: row.get(3)?,
            updated_at: row.get(4)?,
            host_count: row.get(5)?,
            datasource_count: row.get(6)?,
        })
    }

    const ENV_SELECT: &'static str = r#"
SELECT e.id, e.name, e.description, e.created_at, e.updated_at,
       (SELECT COUNT(*) FROM hosts h WHERE h.environment_id = e.id) AS host_count,
       (SELECT COUNT(*) FROM db_datasources d WHERE d.environment_id = e.id) AS datasource_count
FROM environments e
"#;

    pub fn list_environments(&self) -> rusqlite::Result<Vec<Environment>> {
        let conn = self.conn.lock();
        let sql = format!("{} ORDER BY e.name COLLATE NOCASE ASC", Self::ENV_SELECT);
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], Self::map_environment)?;
        rows.collect()
    }

    pub fn get_environment(&self, id: &str) -> rusqlite::Result<Option<Environment>> {
        let conn = self.conn.lock();
        let sql = format!("{} WHERE e.id = ?1", Self::ENV_SELECT);
        conn.query_row(&sql, params![id], Self::map_environment)
            .optional()
    }

    pub fn create_environment(
        &self,
        name: &str,
        description: Option<&str>,
    ) -> rusqlite::Result<Environment> {
        let id = new_id();
        let now = now_iso();
        self.conn.lock().execute(
            "INSERT INTO environments (id, name, description, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)",
            params![id, name, description, now],
        )?;
        Ok(Environment {
            id,
            name: name.to_string(),
            description: description.map(str::to_string),
            created_at: now.clone(),
            updated_at: now,
            host_count: 0,
            datasource_count: 0,
        })
    }

    pub fn update_environment(
        &self,
        id: &str,
        name: &str,
        description: Option<&str>,
    ) -> rusqlite::Result<Option<Environment>> {
        let changed = self.conn.lock().execute(
            "UPDATE environments SET name = ?2, description = ?3, updated_at = ?4 WHERE id = ?1",
            params![id, name, description, now_iso()],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        self.get_environment(id)
    }

    pub fn delete_environment(&self, id: &str) -> rusqlite::Result<bool> {
        let changed = self
            .conn
            .lock()
            .execute("DELETE FROM environments WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    // ------------------------------------------------------------------
    // Hosts
    // ------------------------------------------------------------------

    pub fn list_hosts(&self) -> rusqlite::Result<Vec<HostRow>> {
        let conn = self.conn.lock();
        let sql = format!(
            "{} ORDER BY e.name COLLATE NOCASE ASC, h.name COLLATE NOCASE ASC",
            HOST_SELECT
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], map_host_row)?;
        rows.collect()
    }

    pub fn get_host_row(&self, id: &str) -> rusqlite::Result<Option<HostRow>> {
        let conn = self.conn.lock();
        let sql = format!("{} WHERE h.id = ?1", HOST_SELECT);
        conn.query_row(&sql, params![id], map_host_row).optional()
    }

    /// Resolve a host by ID, by `environment/host` shorthand, or by host name
    /// (optionally scoped by environment ID or name).
    pub fn find_host(
        &self,
        identifier: &str,
        environment: Option<&str>,
    ) -> Result<HostRow, HostLookupError> {
        let identifier = identifier.trim();
        if identifier.is_empty() {
            return Err(HostLookupError::NotFound("empty host identifier".into()));
        }
        let envs = self.list_environments().unwrap_or_default();
        let hosts = self.list_hosts().unwrap_or_default();
        let find_env = |name_or_id: &str| -> Option<Environment> {
            envs.iter()
                .find(|e| e.id == name_or_id || e.name.eq_ignore_ascii_case(name_or_id))
                .cloned()
        };

        let (target_env, target_ident) = match environment {
            Some(env_query) => {
                let env = find_env(env_query.trim()).ok_or_else(|| {
                    HostLookupError::NotFound(format!("environment '{env_query}'"))
                })?;
                (Some(env), identifier.to_string())
            }
            None => {
                if let Some((left, right)) = identifier.split_once('/') {
                    if let Some(env) = find_env(left) {
                        (Some(env), right.to_string())
                    } else {
                        (None, identifier.to_string())
                    }
                } else {
                    (None, identifier.to_string())
                }
            }
        };

        if let Some(env) = &target_env {
            let mut matches: Vec<HostRow> = hosts
                .into_iter()
                .filter(|h| h.environment_id == env.id)
                .filter(|h| {
                    h.id == target_ident || h.name.eq_ignore_ascii_case(&target_ident)
                })
                .collect();
            // Prefer exact ID matches if both an ID and a name somehow match.
            if let Some(pos) = matches.iter().position(|h| h.id == target_ident) {
                let row = matches.swap_remove(pos);
                return Ok(row);
            }
            return match matches.len() {
                0 => Err(HostLookupError::NotFound(format!(
                    "{}/{}",
                    env.name, target_ident
                ))),
                1 => Ok(matches.remove(0)),
                _ => Err(HostLookupError::Ambiguous(
                    target_ident,
                    env.name.clone(),
                )),
            };
        }

        // No environment scope: an exact host ID always wins.
        if let Some(row) = hosts.iter().find(|h| h.id == identifier) {
            return Ok(row.clone());
        }
        let matches: Vec<HostRow> = hosts
            .into_iter()
            .filter(|h| h.name.eq_ignore_ascii_case(identifier))
            .collect();
        match matches.len() {
            0 => Err(HostLookupError::NotFound(identifier.to_string())),
            1 => Ok(matches.into_iter().next().unwrap()),
            _ => Err(HostLookupError::Ambiguous(
                identifier.to_string(),
                matches
                    .iter()
                    .map(|h| format!("{}/{}", h.environment_name, h.name))
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
        }
    }

    pub fn insert_host(&self, row: &HostRow) -> rusqlite::Result<()> {
        self.conn.lock().execute(
            r#"INSERT INTO hosts (
                id, environment_id, name, host, port, username, auth_type,
                password_enc, private_key_enc, passphrase_enc, host_key_policy,
                host_key_fingerprint, keepalive_interval_secs, keepalive_max_missed,
                connect_timeout_secs, max_sessions, auto_connect, enabled, description,
                created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)"#,
            params![
                row.id,
                row.environment_id,
                row.name,
                row.host,
                row.port,
                row.username,
                row.auth_type,
                row.password_enc,
                row.private_key_enc,
                row.passphrase_enc,
                row.host_key_policy,
                row.host_key_fingerprint,
                row.keepalive_interval_secs,
                row.keepalive_max_missed,
                row.connect_timeout_secs,
                row.max_sessions,
                row.auto_connect as i64,
                row.enabled as i64,
                row.description,
                row.created_at,
                row.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn update_host(&self, row: &HostRow) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            r#"UPDATE hosts SET
                environment_id = ?2, name = ?3, host = ?4, port = ?5, username = ?6,
                auth_type = ?7, password_enc = ?8, private_key_enc = ?9, passphrase_enc = ?10,
                host_key_policy = ?11, host_key_fingerprint = ?12, keepalive_interval_secs = ?13,
                keepalive_max_missed = ?14, connect_timeout_secs = ?15, max_sessions = ?16,
                auto_connect = ?17, enabled = ?18, description = ?19, updated_at = ?20
               WHERE id = ?1"#,
            params![
                row.id,
                row.environment_id,
                row.name,
                row.host,
                row.port,
                row.username,
                row.auth_type,
                row.password_enc,
                row.private_key_enc,
                row.passphrase_enc,
                row.host_key_policy,
                row.host_key_fingerprint,
                row.keepalive_interval_secs,
                row.keepalive_max_missed,
                row.connect_timeout_secs,
                row.max_sessions,
                row.auto_connect as i64,
                row.enabled as i64,
                row.description,
                row.updated_at,
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_host(&self, id: &str) -> rusqlite::Result<bool> {
        let changed = self
            .conn
            .lock()
            .execute("DELETE FROM hosts WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn set_host_fingerprint(&self, id: &str, fingerprint: &str) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            "UPDATE hosts SET host_key_fingerprint = ?2 WHERE id = ?1",
            params![id, fingerprint],
        )?;
        Ok(changed > 0)
    }

    // ------------------------------------------------------------------
    // Database datasources (metadata + encrypted credentials)
    // ------------------------------------------------------------------

    fn map_datasource_row(row: &Row<'_>) -> rusqlite::Result<DataSourceRow> {
        fn json_list(raw: String) -> Vec<String> {
            serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default()
        }
        let allowed: String = row.get(19)?;
        let masked: String = row.get(20)?;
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
        })
    }

    const DATASOURCE_SELECT: &'static str = r#"
SELECT d.id, d.environment_id, e.name, d.name, d.db_type, d.host, d.port, d.database_name,
       d.username, d.password_enc, d.sqlite_path, d.extra_options, d.mode, d.max_rows,
       d.timeout_seconds, d.connect_timeout_secs, d.keepalive_enabled, d.keepalive_interval_secs,
       d.keepalive_max_missed, d.allowed_databases, d.masked_columns, d.enabled, d.description,
       d.created_at, d.updated_at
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
        self.conn.lock().execute(
            r#"INSERT INTO db_datasources (
                id, environment_id, name, db_type, host, port, database_name, username, password_enc,
                sqlite_path, extra_options, mode, max_rows, timeout_seconds, connect_timeout_secs,
                keepalive_enabled, keepalive_interval_secs, keepalive_max_missed, allowed_databases,
                masked_columns, enabled, description, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)"#,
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
            ],
        )?;
        Ok(())
    }

    pub fn update_datasource(&self, row: &DataSourceRow) -> rusqlite::Result<bool> {
        let allowed = serde_json::to_string(&row.allowed_databases).unwrap_or_else(|_| "[]".into());
        let masked = serde_json::to_string(&row.masked_columns).unwrap_or_else(|_| "[]".into());
        let changed = self.conn.lock().execute(
            r#"UPDATE db_datasources SET
                environment_id = ?2, name = ?3, db_type = ?4, host = ?5, port = ?6,
                database_name = ?7, username = ?8, password_enc = ?9, sqlite_path = ?10,
                extra_options = ?11, mode = ?12, max_rows = ?13, timeout_seconds = ?14,
                connect_timeout_secs = ?15, keepalive_enabled = ?16, keepalive_interval_secs = ?17,
                keepalive_max_missed = ?18, allowed_databases = ?19, masked_columns = ?20,
                enabled = ?21, description = ?22, updated_at = ?23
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
        let push_eq = |clauses: &mut Vec<String>, values: &mut Vec<SqlValue>, col: &str, val: &Option<String>| {
            if let Some(v) = val.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                clauses.push(format!("{col} = ?"));
                values.push(SqlValue::Text(v.to_string()));
            }
        };
        push_eq(&mut clauses, &mut values, "category", &filter.category);
        push_eq(&mut clauses, &mut values, "status", &filter.status);
        push_eq(&mut clauses, &mut values, "level", &filter.level);
        push_eq(&mut clauses, &mut values, "environment_id", &filter.environment_id);
        push_eq(&mut clauses, &mut values, "host_id", &filter.host_id);
        if let Some(q) = filter.q.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let escaped = q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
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
        if let Some(since) = filter.since.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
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
        let total: i64 = conn.query_row(&count_sql, params_from_iter(values.iter()), |r| r.get(0))?;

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
    pub fn export_audit(&self, filter: &AuditFilter, max_rows: i64) -> rusqlite::Result<Vec<AuditLog>> {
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
        Ok(changed > 0)
    }

    pub fn delete_custom_rule(&self, id: &str) -> rusqlite::Result<bool> {
        let changed = self
            .conn
            .lock()
            .execute("DELETE FROM danger_rules WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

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
        })
    }

    const APPROVAL_SELECT: &'static str = r#"
SELECT id, kind, created_at, expires_at, status, host_id, host_name, environment_id, environment_name,
       datasource_id, datasource_name, database, requester, source_ip, justification, command,
       timeout_secs, max_output_bytes, matches, decided_at, decided_by, decision_note, error, result
FROM approvals
"#;

    pub fn insert_approval(&self, row: &ApprovalRow) -> rusqlite::Result<()> {
        let matches = serde_json::to_string(&row.matches).unwrap_or_else(|_| "[]".into());
        self.conn.lock().execute(
            r#"INSERT INTO approvals (
                id, kind, created_at, expires_at, status, host_id, host_name, environment_id, environment_name,
                datasource_id, datasource_name, database, requester, source_ip, justification, command,
                timeout_secs, max_output_bytes, matches, decided_at, decided_by, decision_note, result, error
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)"#,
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
            let sql = format!("{} WHERE status = ?1 {order} LIMIT ?2 OFFSET ?3", Self::APPROVAL_SELECT);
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

/// Convert a `CryptoError` into the inner DB-facing error path when needed.
pub fn crypto_err_to_string(e: CryptoError) -> String {
    e.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_host(env_id: &str, name: &str) -> HostRow {
        HostRow {
            id: new_id(),
            environment_id: env_id.into(),
            environment_name: String::new(),
            name: name.into(),
            host: "127.0.0.1".into(),
            port: 22,
            username: "root".into(),
            auth_type: "password".into(),
            password_enc: Some("v1:xxx".into()),
            private_key_enc: None,
            passphrase_enc: None,
            host_key_policy: "accept_new".into(),
            host_key_fingerprint: None,
            keepalive_interval_secs: 30,
            keepalive_max_missed: 3,
            connect_timeout_secs: 10,
            max_sessions: 4,
            auto_connect: true,
            enabled: true,
            description: None,
            created_at: now_iso(),
            updated_at: now_iso(),
        }
    }

    #[test]
    fn environment_and_host_crud() {
        let db = Db::open_in_memory().unwrap();
        let env = db.create_environment("prod", Some("生产环境")).unwrap();
        assert_eq!(db.list_environments().unwrap().len(), 1);
        let host = sample_host(&env.id, "web-1");
        db.insert_host(&host).unwrap();
        let hosts = db.list_hosts().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].environment_name, "prod");
        assert_eq!(db.list_environments().unwrap()[0].host_count, 1);

        // Duplicate environment name (case-insensitive) must fail.
        assert!(db.create_environment("PROD", None).is_err());

        // Ambiguous host names across environments.
        let env2 = db.create_environment("staging", None).unwrap();
        let host2 = sample_host(&env2.id, "web-1");
        db.insert_host(&host2).unwrap();
        match db.find_host("web-1", None) {
            Err(HostLookupError::Ambiguous(..)) => {}
            other => panic!("expected ambiguous, got {other:?}"),
        }
        assert!(db.find_host(&host.id, None).is_ok());
        assert!(db.find_host("prod/web-1", None).is_ok());
        assert!(db.find_host("staging/web-1", None).is_ok());

        // update_host must persist every mutable column (regression: parameter count).
        let mut changed = host.clone();
        changed.name = "web-1-renamed".into();
        changed.port = 2200;
        changed.username = "deploy".into();
        changed.password_enc = Some("enc-value".into());
        changed.host_key_policy = "strict".into();
        changed.host_key_fingerprint = Some("SHA256:abc".into());
        changed.keepalive_interval_secs = 15;
        changed.keepalive_max_missed = 5;
        changed.connect_timeout_secs = 20;
        changed.max_sessions = 9;
        changed.auto_connect = false;
        changed.enabled = false;
        changed.description = Some("updated".into());
        changed.updated_at = "2026-01-01T00:00:00Z".into();
        assert!(db.update_host(&changed).unwrap());
        let stored = db.get_host_row(&host.id).unwrap().expect("host exists");
        assert_eq!(stored.name, "web-1-renamed");
        assert_eq!(stored.port, 2200);
        assert_eq!(stored.username, "deploy");
        assert_eq!(stored.password_enc.as_deref(), Some("enc-value"));
        assert_eq!(stored.host_key_policy, "strict");
        assert_eq!(stored.host_key_fingerprint.as_deref(), Some("SHA256:abc"));
        assert_eq!(stored.keepalive_interval_secs, 15);
        assert_eq!(stored.keepalive_max_missed, 5);
        assert_eq!(stored.connect_timeout_secs, 20);
        assert_eq!(stored.max_sessions, 9);
        assert!(!stored.auto_connect);
        assert!(!stored.enabled);
        assert_eq!(stored.description.as_deref(), Some("updated"));
        assert!(!db
            .update_host(&HostRow {
                id: "missing".into(),
                ..changed.clone()
            })
            .unwrap());
    }

    #[test]
    fn audit_insert_and_filter() {
        let db = Db::open_in_memory().unwrap();
        let ev = AuditEvent::new("ssh", "exec", "mcp")
            .host("h1", "web-1", "e1", "prod")
            .status("success")
            .command("uname -a")
            .exit_code(Some(0))
            .detail(serde_json::json!({"stdout_preview":"Linux"}));
        let id = db.insert_audit(&ev).unwrap();
        assert!(id > 0);
        let ev2 = AuditEvent::new("approval", "requested", "mcp")
            .status("pending")
            .command("rm -rf /");
        db.insert_audit(&ev2).unwrap();

        let page = db
            .query_audit(&AuditFilter {
                category: Some("ssh".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.items[0].command.as_deref(), Some("uname -a"));

        let page = db
            .query_audit(&AuditFilter {
                q: Some("rm -rf".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 1);

        let page = db
            .query_audit(&AuditFilter {
                status: Some("success".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 1);
    }

    #[test]
    fn count_execs_includes_ssh_and_database_sql() {
        let db = Db::open_in_memory().unwrap();
        for (category, action, status) in [
            ("ssh", "exec", "success"),
            ("ssh", "connect", "success"),
            ("ssh", "exec", "error"),
            ("db", "query", "success"),
            ("db", "exec", "success"),
            ("db", "exec", "error"),
            ("auth", "login", "success"),
            ("approval", "requested", "pending"),
            ("approval", "rejected", "denied"),
            ("approval", "expired", "denied"),
            ("approval", "approved", "success"),
            ("policy", "blocked", "denied"),
        ] {
            db.insert_audit(
                &AuditEvent::new(category, action, "mcp").status(status),
            )
            .unwrap();
        }
        let since = "2000-01-01T00:00:00.000Z";
        assert_eq!(db.count_execs_since(since).unwrap(), 5);
        let stats = db.exec_stats_since(since).unwrap();
        assert_eq!(
            stats,
            ExecStats {
                success: 3,
                failed: 2,
                rejected: 3,
            }
        );
        assert_eq!(
            db.count_execs_since("2999-01-01T00:00:00.000Z").unwrap(),
            0
        );
        assert_eq!(
            db.exec_stats_since("2999-01-01T00:00:00.000Z").unwrap(),
            ExecStats::default()
        );
    }

    #[test]
    fn approval_claim_is_atomic_and_expires_due() {
        let db = Db::open_in_memory().unwrap();
        let now = Utc::now();
        let row = ApprovalRow {
            id: "a1".into(),
            kind: "ssh".into(),
            created_at: format_iso(now),
            expires_at: format_iso(now + chrono::Duration::seconds(60)),
            status: "pending".into(),
            host_id: "h1".into(),
            host_name: "web-1".into(),
            environment_id: None,
            environment_name: None,
            datasource_id: None,
            datasource_name: None,
            database: None,
            requester: "mcp".into(),
            source_ip: None,
            justification: None,
            command: "rm -rf /".into(),
            timeout_secs: 60,
            max_output_bytes: 1024,
            matches: serde_json::json!([]),
            decided_at: None,
            decided_by: None,
            decision_note: None,
            result: None,
            error: None,
        };
        db.insert_approval(&row).unwrap();
        let now_str = format_iso(now);
        assert!(db.claim_approval("a1", &now_str, "admin").unwrap());
        assert!(!db.claim_approval("a1", &now_str, "admin").unwrap());
        assert!(db
            .finalize_approval("a1", ApprovalStatus::Approved, None, None)
            .unwrap());
        let view = db.get_approval("a1").unwrap().unwrap().into_view();
        assert_eq!(view.status, ApprovalStatus::Approved);

        let mut row2 = row.clone();
        row2.id = "a2".into();
        row2.expires_at = format_iso(now - chrono::Duration::seconds(1));
        db.insert_approval(&row2).unwrap();
        let expired = db.expire_due_approvals(&now_str).unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].id, "a2");
        assert_eq!(db.get_approval("a2").unwrap().unwrap().status, "expired");
        // An expired approval can never be claimed or rejected afterwards.
        assert!(!db.claim_approval("a2", &now_str, "admin").unwrap());
        assert!(!db.reject_approval("a2", &now_str, "admin", None).unwrap());
    }
}

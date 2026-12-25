//! SQLite persistence: environments, hosts, settings, audit logs, rules and approvals.

use crate::crypto::restrict_file_permissions;
use crate::crypto::CryptoError;
use crate::models::AuthType;
use crate::models::HostKeyPolicy;
use crate::models::HostRuntime;
use crate::models::HostView;
use chrono::DateTime;
use chrono::SecondsFormat;
use chrono::Utc;
use parking_lot::Mutex;
use rusqlite::Connection;
use rusqlite::Row;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

static NEXT_DB_INSTANCE: AtomicU64 = AtomicU64::new(1);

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
    /// Unique per opened database so caches keyed by this id never collide
    /// across dropped/recreated in-memory databases.
    instance: u64,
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
            instance: NEXT_DB_INSTANCE.fetch_add(1, Ordering::Relaxed),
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
            instance: NEXT_DB_INSTANCE.fetch_add(1, Ordering::Relaxed),
        };
        db.migrate()?;
        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stable identity for per-connection caches (e.g. compiled policy snapshots).
    pub(crate) fn instance_key(&self) -> u64 {
        self.instance
    }

    fn migrate(&self) -> rusqlite::Result<()> {
        let conn = self.conn.lock();
        conn.execute_batch(
            r#"
CREATE TABLE IF NOT EXISTS environments (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT,
    policy_tier TEXT NOT NULL DEFAULT 'strict',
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
        // Per-environment policy tier (existing environments keep the strict baseline).
        Self::ensure_column(
            &conn,
            "environments",
            "policy_tier",
            "TEXT NOT NULL DEFAULT 'strict'",
        )?;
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
        // P0 approval binding: requester identity, command integrity and
        // policy state snapshot. Legacy rows keep NULL and are fail-closed on
        // the MCP tool surface (management API remains able to inspect them).
        Self::ensure_column(&conn, "approvals", "requester_token_id", "TEXT")?;
        Self::ensure_column(&conn, "approvals", "command_hash", "TEXT")?;
        Self::ensure_column(&conn, "approvals", "policy_tier_at_request", "TEXT")?;
        Self::ensure_column(&conn, "approvals", "policy_fingerprint_at_request", "TEXT")?;
        Self::ensure_column(&conn, "approvals", "target_fingerprint", "TEXT")?;
        Self::ensure_column(&conn, "approvals", "decided_session_id", "TEXT")?;
        // Database LAN direct-connect gateway columns.
        Self::ensure_column(
            &conn,
            "db_datasources",
            "lan_enabled",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        Self::ensure_column(
            &conn,
            "db_datasources",
            "lan_port",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        Self::ensure_column(
            &conn,
            "db_datasources",
            "lan_username",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        Self::ensure_column(&conn, "db_datasources", "lan_password_enc", "TEXT")?;
        Self::ensure_column(
            &conn,
            "db_datasources",
            "lan_pool_size",
            "INTEGER NOT NULL DEFAULT 1",
        )?;
        Self::ensure_column(
            &conn,
            "db_datasources",
            "lan_access_mode",
            "TEXT NOT NULL DEFAULT 'readwrite'",
        )?;
        Self::ensure_column(
            &conn,
            "db_datasources",
            "lan_ip_mode",
            "TEXT NOT NULL DEFAULT 'inherit'",
        )?;
        Self::ensure_column(
            &conn,
            "db_datasources",
            "lan_whitelist",
            "TEXT NOT NULL DEFAULT '[]'",
        )?;
        // P1 object-level authorization: tokens start with no grants (fail-closed).
        conn.execute_batch(
            r#"
CREATE TABLE IF NOT EXISTS token_grants (
    token_id TEXT NOT NULL REFERENCES mcp_tokens(id) ON DELETE CASCADE,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    access TEXT NOT NULL,
    command_mode TEXT NOT NULL DEFAULT 'readonly',
    command_allowlist TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    PRIMARY KEY (token_id, resource_type, resource_id)
);
CREATE INDEX IF NOT EXISTS idx_token_grants_token ON token_grants(token_id);
CREATE TABLE IF NOT EXISTS command_presets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'custom',
    template TEXT NOT NULL,
    builtin INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"#,
        )?;
        command_presets::seed_builtin_presets(&conn)?;
        Ok(())
    }

    fn ensure_column(
        conn: &Connection,
        table: &str,
        column: &str,
        ddl: &str,
    ) -> rusqlite::Result<()> {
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
}

/// Convert a `CryptoError` into the inner DB-facing error path when needed.
pub fn crypto_err_to_string(e: CryptoError) -> String {
    e.to_string()
}

mod approvals;
mod audit;
mod command_presets;
mod datasources;
mod hosts;
mod rules;
mod settings;
mod tokens;

#[cfg(test)]
mod tests;

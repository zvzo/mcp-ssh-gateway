//! Database datasource connectivity: connection probes, keepalive supervisor,
//! automatic reconnect with exponential backoff, and the SQL tool execution
//! layer (metadata listing, read-only queries and audited writes).
//!
//! One supervisor task per datasource owns the lifecycle of its probe
//! connection: it connects, runs periodic lightweight pings (`SELECT 1`,
//! `PING`, MongoDB `ping`), marks the source `degraded` on failed probes,
//! drops dead connections after `keepalive_max_missed` consecutive failures and
//! reconnects with 1s → 2s → 4s … capped backoff. Tool calls open a short-lived
//! connection with the same configuration so a long query never blocks or
//! interferes with keepalive.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use parking_lot::RwLock;
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::{Column as _, Connection as _, Row as _, TypeInfo as _};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};
use tokio_util::compat::TokioAsyncWriteCompatExt;

use crate::audit::AuditEvent;
use crate::crypto::Crypto;
use crate::db::{format_iso, Db};
use crate::models::{
    DataSourceRow, DataSourceRuntime, DbAccessMode, DbColumnInfo, DbExecResult, DbQueryResult,
    DbTableDescription, DbTableInfo, DbType,
};
use crate::sqlguard;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbErrorKind {
    Disabled,
    NotFound,
    Config,
    Connection,
    Internal,
}

#[derive(Debug, Clone)]
pub struct DbError {
    pub kind: DbErrorKind,
    pub message: String,
}

impl DbError {
    fn new(kind: DbErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DbError {}

#[derive(Debug, Clone, Serialize)]
pub struct DbTestResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub message: String,
}

fn one_line(msg: &str, max_chars: usize) -> String {
    let text = msg
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(msg);
    let text: String = text.chars().take(max_chars).collect();
    text
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Live probe connection for a datasource. Phase 1 only uses these for
/// connectivity tests and keepalive pings; query execution reuses them later.
enum Probe {
    Postgres(sqlx::PgPool),
    MySql(sqlx::MySqlPool),
    Sqlite(PathBuf),
    Mssql(Box<tiberius::Client<tokio_util::compat::Compat<TcpStream>>>),
    Mongo(mongodb::Client),
    Redis(redis::aio::MultiplexedConnection),
}

impl Probe {
    async fn connect(
        row: &DataSourceRow,
        password: Option<&str>,
        data_dir: &Path,
    ) -> Result<Self, String> {
        Self::connect_to(row, password, data_dir, None).await
    }

    /// Connect with an optional database override (used by SQL tools when the
    /// caller targets a different database than the datasource default).
    async fn connect_to(
        row: &DataSourceRow,
        password: Option<&str>,
        data_dir: &Path,
        database_override: Option<&str>,
    ) -> Result<Self, String> {
        let connect_secs = row.connect_timeout_secs.clamp(1, 60) as u64;
        let t = Duration::from_secs(connect_secs);
        let override_db = database_override.map(str::trim).filter(|s| !s.is_empty());
        match row.db_type() {
            DbType::Postgres => {
                let database = override_db.unwrap_or(if row.database_name.is_empty() {
                    "postgres"
                } else {
                    row.database_name.as_str()
                });
                let mut opts = sqlx::postgres::PgConnectOptions::new()
                    .host(&row.host)
                    .port(row.port)
                    .username(&row.username)
                    .database(database)
                    .ssl_mode(sqlx::postgres::PgSslMode::Prefer)
                    .application_name("ssh-mcp-gateway");
                if let Some(pw) = password {
                    opts = opts.password(pw);
                }
                // Probe with a single direct connection first so connection errors
                // (refused, auth failed, TLS) surface verbatim instead of sqlx's
                // generic "pool timed out while waiting for an open connection".
                let single: sqlx::PgConnection = timeout(t, sqlx::Connection::connect_with(&opts))
                    .await
                    .map_err(|_| format!("连接 PostgreSQL 超时（{connect_secs} 秒）"))?
                    .map_err(|e| format!("连接 PostgreSQL 失败：{}", one_line(&e.to_string(), 300)))?;
                let _ = sqlx::Connection::close(single).await;
                let pool = timeout(
                    t,
                    sqlx::postgres::PgPoolOptions::new()
                        .max_connections(1)
                        .acquire_timeout(t)
                        .connect_with(opts),
                )
                .await
                .map_err(|_| format!("连接 PostgreSQL 超时（{connect_secs} 秒）"))?
                .map_err(|e| format!("连接 PostgreSQL 失败：{}", one_line(&e.to_string(), 300)))?;
                timeout(t, sqlx::query("SELECT 1").execute(&pool))
                    .await
                    .map_err(|_| "PostgreSQL 探测超时".to_string())?
                    .map_err(|e| format!("PostgreSQL 探测失败：{}", one_line(&e.to_string(), 300)))?;
                Ok(Probe::Postgres(pool))
            }
            DbType::MySql => {
                let database = override_db.unwrap_or(if row.database_name.is_empty() {
                    ""
                } else {
                    row.database_name.as_str()
                });
                let mut opts = sqlx::mysql::MySqlConnectOptions::new()
                    .host(&row.host)
                    .port(row.port)
                    .username(&row.username)
                    .ssl_mode(sqlx::mysql::MySqlSslMode::Preferred);
                if !database.is_empty() {
                    opts = opts.database(database);
                }
                if let Some(pw) = password {
                    opts = opts.password(pw);
                }
                let single: sqlx::MySqlConnection = timeout(t, sqlx::Connection::connect_with(&opts))
                    .await
                    .map_err(|_| format!("连接 MySQL 超时（{connect_secs} 秒）"))?
                    .map_err(|e| format!("连接 MySQL 失败：{}", one_line(&e.to_string(), 300)))?;
                let _ = sqlx::Connection::close(single).await;
                let pool = timeout(
                    t,
                    sqlx::mysql::MySqlPoolOptions::new()
                        .max_connections(1)
                        .acquire_timeout(t)
                        .connect_with(opts),
                )
                .await
                .map_err(|_| format!("连接 MySQL 超时（{connect_secs} 秒）"))?
                .map_err(|e| format!("连接 MySQL 失败：{}", one_line(&e.to_string(), 300)))?;
                timeout(t, sqlx::query("SELECT 1").execute(&pool))
                    .await
                    .map_err(|_| "MySQL 探测超时".to_string())?
                    .map_err(|e| format!("MySQL 探测失败：{}", one_line(&e.to_string(), 300)))?;
                Ok(Probe::MySql(pool))
            }
            DbType::Sqlite => {
                let path = row.sqlite_path_resolved(data_dir);
                sqlite_check(path.clone()).await?;
                Ok(Probe::Sqlite(path))
            }
            DbType::Mssql => {
                let Some(pw) = password else {
                    return Err("SQL Server 需要用户名和密码".into());
                };
                if row.username.is_empty() {
                    return Err("SQL Server 需要用户名".into());
                }
                let mut config = tiberius::Config::new();
                config.host(&row.host);
                config.port(row.port);
                let database = override_db.unwrap_or(if row.database_name.is_empty() {
                    ""
                } else {
                    row.database_name.as_str()
                });
                if !database.is_empty() {
                    config.database(database);
                }
                config.authentication(tiberius::AuthMethod::sql_server(&row.username, pw));
                config.trust_cert();
                let tcp = timeout(t, TcpStream::connect(config.get_addr()))
                    .await
                    .map_err(|_| format!("连接 SQL Server 超时（{connect_secs} 秒）"))?
                    .map_err(|e| {
                        format!("连接 SQL Server 失败：{}", one_line(&e.to_string(), 300))
                    })?;
                let _ = tcp.set_nodelay(true);
                let mut client = timeout(t, tiberius::Client::connect(config, tcp.compat_write()))
                    .await
                    .map_err(|_| format!("SQL Server 握手超时（{connect_secs} 秒）"))?
                    .map_err(|e| {
                        format!("连接 SQL Server 失败：{}", one_line(&e.to_string(), 300))
                    })?;
                timeout(t, client.simple_query("SELECT 1"))
                    .await
                    .map_err(|_| "SQL Server 探测超时".to_string())?
                    .map_err(|e| {
                        format!("SQL Server 探测失败：{}", one_line(&e.to_string(), 300))
                    })?
                    .into_first_result()
                    .await
                    .map_err(|e| {
                        format!("SQL Server 探测失败：{}", one_line(&e.to_string(), 300))
                    })?;
                Ok(Probe::Mssql(Box::new(client)))
            }
            DbType::Mongodb => {
                let mut uri = String::from("mongodb://");
                if !row.username.is_empty() || password.is_some() {
                    uri.push_str(&percent_encode(&row.username));
                    uri.push(':');
                    uri.push_str(&percent_encode(password.unwrap_or("")));
                    uri.push('@');
                }
                uri.push_str(&format!("{}:{}", row.host, row.port));
                uri.push('/');
                let database = override_db.unwrap_or(if row.database_name.is_empty() {
                    ""
                } else {
                    row.database_name.as_str()
                });
                if !database.is_empty() {
                    uri.push_str(&percent_encode(database));
                }
                uri.push_str(&format!(
                    "?connectTimeoutMS={}&serverSelectionTimeoutMS={}&appName=ssh-mcp-gateway",
                    connect_secs * 1000,
                    connect_secs * 1000
                ));
                if !row.username.is_empty() && database.is_empty() {
                    uri.push_str("&authSource=admin");
                }
                let client = timeout(t, mongodb::Client::with_uri_str(&uri))
                    .await
                    .map_err(|_| format!("连接 MongoDB 超时（{connect_secs} 秒）"))?
                    .map_err(|e| format!("连接 MongoDB 失败：{}", one_line(&e.to_string(), 300)))?;
                let db_name = if database.is_empty() {
                    "admin"
                } else {
                    database
                };
                timeout(
                    t,
                    client
                        .database(db_name)
                        .run_command(mongodb::bson::doc! { "ping": 1 }),
                )
                .await
                .map_err(|_| "MongoDB 探测超时".to_string())?
                .map_err(|e| format!("MongoDB 探测失败：{}", one_line(&e.to_string(), 300)))?;
                Ok(Probe::Mongo(client))
            }
            DbType::Redis => {
                let mut uri = String::from("redis://");
                if !row.username.is_empty() || password.is_some() {
                    uri.push_str(&percent_encode(&row.username));
                    uri.push(':');
                    uri.push_str(&percent_encode(password.unwrap_or("")));
                    uri.push('@');
                }
                uri.push_str(&format!("{}:{}/0", row.host, row.port));
                let client = redis::Client::open(uri)
                    .map_err(|e| format!("Redis 连接参数无效：{}", one_line(&e.to_string(), 300)))?;
                let mut conn = timeout(t, client.get_multiplexed_async_connection())
                    .await
                    .map_err(|_| format!("连接 Redis 超时（{connect_secs} 秒）"))?
                    .map_err(|e| format!("连接 Redis 失败：{}", one_line(&e.to_string(), 300)))?;
                timeout(t, redis::cmd("PING").query_async::<redis::Value>(&mut conn))
                    .await
                    .map_err(|_| "Redis 探测超时".to_string())?
                    .map_err(|e| format!("Redis 探测失败：{}", one_line(&e.to_string(), 300)))?;
                Ok(Probe::Redis(conn))
            }
        }
    }

    async fn ping(&mut self, limit: Duration) -> Result<u32, String> {
        let started = Instant::now();
        match self {
            Probe::Postgres(pool) => {
                timeout(limit, sqlx::query("SELECT 1").execute(&*pool))
                    .await
                    .map_err(|_| "PostgreSQL 探测超时".to_string())?
                    .map_err(|e| {
                        format!("PostgreSQL 探测失败：{}", one_line(&e.to_string(), 300))
                    })?;
            }
            Probe::MySql(pool) => {
                timeout(limit, sqlx::query("SELECT 1").execute(&*pool))
                    .await
                    .map_err(|_| "MySQL 探测超时".to_string())?
                    .map_err(|e| format!("MySQL 探测失败：{}", one_line(&e.to_string(), 300)))?;
            }
            Probe::Sqlite(path) => {
                timeout(limit, sqlite_check(path.clone()))
                    .await
                    .map_err(|_| "SQLite 探测超时".to_string())??;
            }
            Probe::Mssql(client) => {
                timeout(limit, client.simple_query("SELECT 1"))
                    .await
                    .map_err(|_| "SQL Server 探测超时".to_string())?
                    .map_err(|e| {
                        format!("SQL Server 探测失败：{}", one_line(&e.to_string(), 300))
                    })?
                    .into_first_result()
                    .await
                    .map_err(|e| {
                        format!("SQL Server 探测失败：{}", one_line(&e.to_string(), 300))
                    })?;
            }
            Probe::Mongo(client) => {
                timeout(
                    limit,
                    client
                        .database("admin")
                        .run_command(mongodb::bson::doc! { "ping": 1 }),
                )
                .await
                .map_err(|_| "MongoDB 探测超时".to_string())?
                .map_err(|e| format!("MongoDB 探测失败：{}", one_line(&e.to_string(), 300)))?;
            }
            Probe::Redis(conn) => {
                timeout(limit, redis::cmd("PING").query_async::<redis::Value>(conn))
                    .await
                    .map_err(|_| "Redis 探测超时".to_string())?
                    .map_err(|e| format!("Redis 探测失败：{}", one_line(&e.to_string(), 300)))?;
            }
        }
        Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
    }
}

async fn sqlite_check(path: PathBuf) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        if !path.exists() {
            return Err(format!("SQLite 文件不存在：{}", path.display()));
        }
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_URI;
        let conn = rusqlite::Connection::open_with_flags(&path, flags)
            .map_err(|e| format!("打开 SQLite 文件失败：{}", one_line(&e.to_string(), 300)))?;
        conn.busy_timeout(Duration::from_millis(2000)).ok();
        conn.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
            .map_err(|e| format!("SQLite 探测失败：{}", one_line(&e.to_string(), 300)))?;
        Ok(())
    })
    .await
    .map_err(|e| format!("SQLite 探测任务失败：{e}"))?
}

#[derive(Clone)]
struct Rt {
    state: &'static str,
    connected_at: Option<DateTime<Utc>>,
    last_keepalive_at: Option<DateTime<Utc>>,
    last_latency_ms: Option<u32>,
    last_error: Option<String>,
    keepalive_failures: u32,
    reconnect_attempts: u32,
}

impl Default for Rt {
    fn default() -> Self {
        Self {
            state: "disconnected",
            connected_at: None,
            last_keepalive_at: None,
            last_latency_ms: None,
            last_error: None,
            keepalive_failures: 0,
            reconnect_attempts: 0,
        }
    }
}

impl Rt {
    fn to_view(&self) -> DataSourceRuntime {
        DataSourceRuntime {
            state: self.state.to_string(),
            connected_at: self.connected_at.map(format_iso),
            last_keepalive_at: self.last_keepalive_at.map(format_iso),
            last_latency_ms: self.last_latency_ms,
            last_error: self.last_error.clone(),
            keepalive_failures: self.keepalive_failures,
            reconnect_attempts: self.reconnect_attempts,
        }
    }
}

struct SourceConn {
    id: String,
    runtime: RwLock<Rt>,
    desired: AtomicBool,
    /// Set by a manual disconnect; keepalive and automatic reconnect stay
    /// paused until an explicit connect/reconnect or config reactivation.
    manual_disconnect: AtomicBool,
    removed: AtomicBool,
    dirty: AtomicBool,
    /// Set by manual connect/reconnect so the supervisor knows the next connect
    /// outcome is audited by the caller (with the admin actor) instead of itself.
    manual_pending: AtomicBool,
    notify: Notify,
    state_notify: Notify,
    supervisor: AsyncMutex<Option<JoinHandle<()>>>,
}

impl SourceConn {
    fn new(id: &str) -> Self {
        Self {
            id: id.to_string(),
            runtime: RwLock::new(Rt::default()),
            desired: AtomicBool::new(false),
            manual_disconnect: AtomicBool::new(false),
            removed: AtomicBool::new(false),
            dirty: AtomicBool::new(false),
            manual_pending: AtomicBool::new(false),
            notify: Notify::new(),
            state_notify: Notify::new(),
            supervisor: AsyncMutex::new(None),
        }
    }

    fn set_rt<F: FnOnce(&mut Rt)>(&self, f: F) {
        {
            let mut r = self.runtime.write();
            f(&mut r);
        }
        self.state_notify.notify_waiters();
    }
}

/// Returns true when `new` changes anything that affects how the database
/// connection is established, authenticated or bound. Hot-reloadable settings
/// (mode, limits, masks, allowed databases, keepalive tuning, description)
/// are applied on the next query / supervisor loop without reconnecting.
pub fn source_connection_changed(old: &DataSourceRow, new: &DataSourceRow) -> bool {
    old.db_type != new.db_type
        || old.host != new.host
        || old.port != new.port
        || old.database_name != new.database_name
        || old.username != new.username
        || old.password_enc != new.password_enc
        || old.sqlite_path != new.sqlite_path
        || old.extra_options != new.extra_options
}

pub struct DbSourceManager {
    db: Db,
    crypto: Crypto,
    data_dir: PathBuf,
    entries: RwLock<HashMap<String, Arc<SourceConn>>>,
    shutdown: AtomicBool,
    shutdown_notify: Notify,
}

impl DbSourceManager {
    pub fn new(db: Db, crypto: Crypto, data_dir: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            db,
            crypto,
            data_dir,
            entries: RwLock::new(HashMap::new()),
            shutdown: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
        })
    }

    fn entry(&self, source_id: &str) -> Arc<SourceConn> {
        let mut map = self.entries.write();
        map.entry(source_id.to_string())
            .or_insert_with(|| Arc::new(SourceConn::new(source_id)))
            .clone()
    }

    fn audit(
        &self,
        row: &DataSourceRow,
        action: &str,
        level: &str,
        status: &str,
        actor: &str,
        source_ip: Option<&str>,
        detail: serde_json::Value,
    ) {
        let ev = AuditEvent::new("db", action, actor)
            .level(level)
            .status(status)
            .source_ip(source_ip.map(str::to_string))
            .datasource(&row.id, &row.name, &row.environment_id, &row.environment_name)
            .detail(detail);
        if let Err(e) = self.db.insert_audit(&ev) {
            tracing::error!("failed to write DB audit event: {e}");
        }
    }

    fn decrypt_password(&self, row: &DataSourceRow) -> Result<Option<String>, String> {
        match &row.password_enc {
            Some(enc) => self
                .crypto
                .decrypt(enc)
                .map(Some)
                .map_err(|e| format!("解密数据源密码失败（主密钥是否已更换？）：{e}")),
            None => Ok(None),
        }
    }

    pub fn is_online(&self, source_id: &str) -> bool {
        self.entries
            .read()
            .get(source_id)
            .map(|c| c.runtime.read().state == "online")
            .unwrap_or(false)
    }

    /// Runtime status for a datasource (falls back to config-derived defaults).
    pub fn runtime(&self, row: &DataSourceRow) -> DataSourceRuntime {
        if let Some(conn) = self.entries.read().get(&row.id) {
            return conn.runtime.read().to_view();
        }
        if !row.enabled {
            DataSourceRuntime::disabled()
        } else if !row.keepalive_enabled {
            DataSourceRuntime::default()
        } else {
            DataSourceRuntime {
                state: "disconnected".into(),
                ..Default::default()
            }
        }
    }

    // ------------------------------------------------------------------
    // Lifecycle
    // ------------------------------------------------------------------

    pub async fn init(self: &Arc<Self>) {
        let sources = match self.db.list_datasources() {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("failed to load datasources during init: {e}");
                return;
            }
        };
        for row in sources {
            self.on_source_created(&row).await;
        }
    }

    pub async fn on_source_created(self: &Arc<Self>, row: &DataSourceRow) {
        let conn = self.entry(&row.id);
        conn.manual_disconnect.store(false, Ordering::SeqCst);
        conn.set_rt(|r| {
            *r = Rt::default();
            if !row.enabled {
                r.state = "disabled";
            } else if row.keepalive_enabled {
                r.state = "connecting";
            } else {
                r.state = "disconnected";
            }
        });
        if !row.enabled {
            conn.desired.store(false, Ordering::SeqCst);
            return;
        }
        if row.keepalive_enabled {
            conn.desired.store(true, Ordering::SeqCst);
            self.ensure_supervisor(&conn).await;
        } else {
            conn.desired.store(false, Ordering::SeqCst);
        }
    }

    /// Apply an updated datasource configuration. When connection-relevant
    /// fields (or the enabled / keepalive lifecycle flags) changed, the
    /// existing connection is reset and re-established; otherwise the live
    /// connection / probe is kept untouched. Returns whether the pool was reset.
    pub async fn on_source_updated(
        self: &Arc<Self>,
        previous: &DataSourceRow,
        row: &DataSourceRow,
        actor: &str,
    ) -> bool {
        let conn = self.entry(&row.id);
        let connection_changed = source_connection_changed(previous, row);
        let lifecycle_changed =
            previous.enabled != row.enabled || previous.keepalive_enabled != row.keepalive_enabled;
        let keepalive_activated =
            !previous.keepalive_enabled && row.keepalive_enabled && row.enabled;
        let source_reenabled = !previous.enabled && row.enabled;
        if !connection_changed && !lifecycle_changed {
            tracing::info!(
                actor,
                datasource = %row.name,
                "datasource metadata updated; existing connection kept"
            );
            // Wake the supervisor so updated keepalive / timeout settings are
            // picked up on the next loop without resetting the probe.
            if conn.desired.load(Ordering::SeqCst) {
                conn.notify.notify_one();
            }
            return false;
        }
        // Explicitly turning keepalive back on or re-enabling the datasource
        // lifts a previous manual-disconnect pause; other config edits keep it paused.
        if keepalive_activated || source_reenabled {
            conn.manual_disconnect.store(false, Ordering::SeqCst);
        }
        let manual_paused = conn.manual_disconnect.load(Ordering::SeqCst);
        let should_connect = row.enabled && row.keepalive_enabled && !manual_paused;
        conn.dirty.store(true, Ordering::SeqCst);
        conn.manual_pending.store(false, Ordering::SeqCst);
        conn.desired.store(should_connect, Ordering::SeqCst);
        conn.set_rt(|r| {
            r.connected_at = None;
            r.last_keepalive_at = None;
            r.last_latency_ms = None;
            r.last_error = None;
            r.keepalive_failures = 0;
            r.reconnect_attempts = 0;
            r.state = if !row.enabled {
                "disabled"
            } else if should_connect {
                "connecting"
            } else {
                "disconnected"
            };
        });
        tracing::info!(
            actor,
            datasource = %row.name,
            should_connect,
            "datasource connection settings updated; connection pool reset"
        );
        conn.notify.notify_one();
        if should_connect {
            self.ensure_supervisor(&conn).await;
        }
        true
    }

    pub async fn on_source_deleted(&self, source_id: &str) {
        let conn = self.entries.write().remove(source_id);
        if let Some(conn) = conn {
            conn.removed.store(true, Ordering::SeqCst);
            conn.desired.store(false, Ordering::SeqCst);
            conn.notify.notify_one();
            conn.state_notify.notify_waiters();
            if let Some(task) = conn.supervisor.lock().await.take() {
                task.abort();
            }
        }
    }

    pub async fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        let conns: Vec<Arc<SourceConn>> = self.entries.read().values().cloned().collect();
        for conn in &conns {
            conn.desired.store(false, Ordering::SeqCst);
            conn.notify.notify_one();
        }
        for conn in conns {
            if let Some(task) = conn.supervisor.lock().await.take() {
                task.abort();
            }
        }
    }

    // ------------------------------------------------------------------
    // Public connection control
    // ------------------------------------------------------------------

    fn load_source(&self, source_id: &str) -> Result<DataSourceRow, DbError> {
        self.db
            .get_datasource(source_id)
            .map_err(|e| DbError::new(DbErrorKind::Internal, format!("读取数据源配置失败：{e}")))?
            .ok_or_else(|| DbError::new(DbErrorKind::NotFound, "数据源不存在或已被删除"))
    }

    async fn wait_settled(&self, conn: &Arc<SourceConn>, max_wait: Duration) -> DataSourceRuntime {
        let deadline = Instant::now() + max_wait;
        loop {
            let rt = conn.runtime.read().to_view();
            let pending = matches!(rt.state.as_str(), "connecting" | "reconnecting");
            let settled = rt.state == "online" || (pending && rt.last_error.is_some()) || !pending;
            if settled {
                return rt;
            }
            let now = Instant::now();
            if now >= deadline {
                return rt;
            }
            let step = (deadline - now).min(Duration::from_millis(80));
            tokio::select! {
                _ = conn.state_notify.notified() => {}
                _ = sleep(step) => {}
            }
        }
    }

    /// Explicitly connect a datasource (also used for "reconnect" when `force_reconnect` is true).
    pub async fn connect_source(
        self: &Arc<Self>,
        source_id: &str,
        force_reconnect: bool,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<DataSourceRow, DbError> {
        let row = self.load_source(source_id)?;
        if !row.enabled {
            return Err(DbError::new(
                DbErrorKind::Disabled,
                "数据源已停用，无法建立连接",
            ));
        }
        let conn = self.entry(&row.id);
        let current = conn.runtime.read().state;
        if current == "online" && !force_reconnect {
            return Ok(row);
        }
        let timeout_secs = row.connect_timeout_secs.clamp(1, 60) as u64;
        conn.manual_disconnect.store(false, Ordering::SeqCst);
        conn.manual_pending.store(true, Ordering::SeqCst);
        conn.desired.store(true, Ordering::SeqCst);
        if force_reconnect {
            conn.dirty.store(true, Ordering::SeqCst);
            conn.set_rt(|r| {
                r.state = "connecting";
                r.connected_at = None;
                r.last_error = None;
                r.keepalive_failures = 0;
                r.reconnect_attempts = 0;
            });
        } else {
            conn.set_rt(|r| {
                r.last_error = None;
                r.reconnect_attempts = 0;
                if matches!(r.state, "disconnected" | "offline" | "disabled") {
                    r.state = "connecting";
                }
            });
        }
        conn.notify.notify_one();
        self.ensure_supervisor(&conn).await;

        let rt = self.wait_settled(&conn, Duration::from_secs(timeout_secs + 3)).await;
        if rt.state == "online" {
            let latency = rt.last_latency_ms.unwrap_or(0);
            self.audit(
                &row,
                if force_reconnect { "reconnect" } else { "connect" },
                "info",
                "success",
                actor,
                source_ip,
                json!({
                    "trigger": if force_reconnect { "manual_reconnect" } else { "manual_connect" },
                    "latency_ms": latency,
                    "endpoint": row.endpoint_label(),
                }),
            );
            return Ok(row);
        }
        let message = rt
            .last_error
            .clone()
            .unwrap_or_else(|| "连接超时，尚未收到数据库响应".into());
        self.audit(
            &row,
            if force_reconnect { "reconnect" } else { "connect" },
            "warn",
            "error",
            actor,
            source_ip,
            json!({
                "trigger": if force_reconnect { "manual_reconnect" } else { "manual_connect" },
                "endpoint": row.endpoint_label(),
                "error": message,
            }),
        );
        Err(DbError::new(DbErrorKind::Connection, message))
    }

    /// Close a datasource's probe connection and stop keepalive until the next connect/update.
    pub async fn disconnect_source(
        self: &Arc<Self>,
        source_id: &str,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<DataSourceRow, DbError> {
        let row = self.load_source(source_id)?;
        let conn = self.entry(&row.id);
        conn.manual_disconnect.store(true, Ordering::SeqCst);
        conn.desired.store(false, Ordering::SeqCst);
        conn.dirty.store(false, Ordering::SeqCst);
        conn.manual_pending.store(false, Ordering::SeqCst);
        conn.notify.notify_one();
        let _ = self.wait_settled(&conn, Duration::from_secs(2)).await;
        conn.set_rt(|r| {
            r.state = if row.enabled { "disconnected" } else { "disabled" };
            r.connected_at = None;
            r.last_keepalive_at = None;
            r.last_latency_ms = None;
            r.keepalive_failures = 0;
            r.last_error = None;
            r.reconnect_attempts = 0;
        });
        self.audit(
            &row,
            "disconnect",
            "info",
            "success",
            actor,
            source_ip,
            json!({ "endpoint": row.endpoint_label(), "message": "已手动断开数据源连接并停止保活" }),
        );
        Ok(row)
    }

    /// Test a datasource config with an ephemeral connection; does not touch the pool.
    pub async fn test_source(
        &self,
        row: &DataSourceRow,
        actor: &str,
        source_ip: Option<&str>,
        write_audit: bool,
    ) -> Result<DbTestResult, DbError> {
        let started = Instant::now();
        let connect_secs = row.connect_timeout_secs.clamp(1, 60) as u64;
        let password = self
            .decrypt_password(row)
            .map_err(|e| DbError::new(DbErrorKind::Config, e))?;
        let result = timeout(
            Duration::from_secs(connect_secs + 5),
            Probe::connect(row, password.as_deref(), &self.data_dir),
        )
        .await;
        match result {
            Ok(Ok(probe)) => {
                drop(probe);
                let latency_ms = started.elapsed().as_millis() as u64;
                if write_audit {
                    self.audit(
                        row,
                        "test",
                        "info",
                        "success",
                        actor,
                        source_ip,
                        json!({
                            "latency_ms": latency_ms,
                            "endpoint": row.endpoint_label(),
                            "db_type": row.db_type,
                        }),
                    );
                }
                Ok(DbTestResult {
                    ok: true,
                    latency_ms,
                    message: "连接成功".into(),
                })
            }
            Ok(Err(message)) => {
                if write_audit {
                    self.audit(
                        row,
                        "test",
                        "warn",
                        "error",
                        actor,
                        source_ip,
                        json!({
                            "endpoint": row.endpoint_label(),
                            "db_type": row.db_type,
                            "error": message,
                            "duration_ms": started.elapsed().as_millis() as u64,
                        }),
                    );
                }
                Err(DbError::new(DbErrorKind::Connection, message))
            }
            Err(_) => {
                let message = format!("连接探测超时（{} 秒）", connect_secs + 5);
                if write_audit {
                    self.audit(
                        row,
                        "test",
                        "warn",
                        "error",
                        actor,
                        source_ip,
                        json!({
                            "endpoint": row.endpoint_label(),
                            "db_type": row.db_type,
                            "error": message,
                        }),
                    );
                }
                Err(DbError::new(DbErrorKind::Connection, message))
            }
        }
    }

    // ------------------------------------------------------------------
    // Keepalive supervisor
    // ------------------------------------------------------------------

    async fn ensure_supervisor(self: &Arc<Self>, conn: &Arc<SourceConn>) {
        let mut guard = conn.supervisor.lock().await;
        if let Some(task) = guard.as_ref() {
            if !task.is_finished() {
                return;
            }
        }
        let manager = Arc::clone(self);
        let conn_clone = Arc::clone(conn);
        let task = tokio::spawn(async move {
            manager.supervisor_loop(conn_clone).await;
        });
        *guard = Some(task);
    }

    async fn supervisor_loop(self: Arc<Self>, conn: Arc<SourceConn>) {
        let mut probe: Option<Probe> = None;
        let mut backoff = Duration::from_secs(1);
        let mut ever_connected = false;
        loop {
            if self.shutdown.load(Ordering::SeqCst) || conn.removed.load(Ordering::SeqCst) {
                break;
            }

            let row = match self.db.get_datasource(&conn.id) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    conn.desired.store(false, Ordering::SeqCst);
                    sleep(Duration::from_secs(10)).await;
                    continue;
                }
                Err(e) => {
                    tracing::warn!("failed to load datasource for keepalive: {e}");
                    sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };

            if conn.manual_disconnect.load(Ordering::SeqCst) {
                conn.desired.store(false, Ordering::SeqCst);
            }
            if !conn.desired.load(Ordering::SeqCst) {
                let want = if row.enabled { "disconnected" } else { "disabled" };
                if probe.take().is_some() {
                    conn.set_rt(|r| {
                        r.state = want;
                        r.connected_at = None;
                        r.last_keepalive_at = None;
                        r.keepalive_failures = 0;
                        r.last_error = None;
                        r.reconnect_attempts = 0;
                    });
                } else if conn.runtime.read().state != want {
                    // Keep `last_error` so a failed manual connect remains visible
                    // to the caller and in the UI after the supervisor settles.
                    conn.set_rt(|r| {
                        r.state = want;
                        r.connected_at = None;
                    });
                }
                conn.dirty.store(false, Ordering::SeqCst);
                conn.manual_pending.store(false, Ordering::SeqCst);
                tokio::select! {
                    _ = conn.notify.notified() => {}
                    _ = self.shutdown_notify.notified() => {}
                    _ = sleep(Duration::from_secs(30)) => {}
                }
                continue;
            }

            if !row.enabled {
                probe = None;
                conn.desired.store(false, Ordering::SeqCst);
                conn.set_rt(|r| {
                    r.state = "disabled";
                    r.connected_at = None;
                    r.keepalive_failures = 0;
                    r.last_error = None;
                });
                continue;
            }

            let dirty = conn.dirty.swap(false, Ordering::SeqCst);
            let manual = conn.manual_pending.swap(false, Ordering::SeqCst);
            if dirty {
                probe = None;
            }

            if probe.is_none() {
                {
                    let r = conn.runtime.read();
                    if r.state != "connecting" && r.state != "reconnecting" {
                        drop(r);
                        conn.set_rt(|r| r.state = "reconnecting");
                    }
                }
                conn.set_rt(|r| {
                    r.reconnect_attempts = r.reconnect_attempts.saturating_add(1);
                });
                let started = Instant::now();
                let attempt = match self.decrypt_password(&row) {
                    Ok(password) => {
                        timeout(
                            Duration::from_secs(row.connect_timeout_secs.clamp(1, 60) as u64 + 2),
                            Probe::connect(&row, password.as_deref(), &self.data_dir),
                        )
                        .await
                        .unwrap_or_else(|_| Err("连接数据库超时".to_string()))
                    }
                    Err(e) => Err(e),
                };
                match attempt {
                    Ok(p) => {
                        if conn.manual_disconnect.load(Ordering::SeqCst) {
                            drop(p);
                            conn.desired.store(false, Ordering::SeqCst);
                            let want = if row.enabled { "disconnected" } else { "disabled" };
                            conn.set_rt(|r| {
                                r.state = want;
                                r.connected_at = None;
                                r.last_keepalive_at = None;
                                r.last_latency_ms = None;
                                r.last_error = None;
                                r.keepalive_failures = 0;
                                r.reconnect_attempts = 0;
                            });
                            continue;
                        }
                        let latency = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                        let trigger = if ever_connected { "reconnect" } else { "auto" };
                        probe = Some(p);
                        backoff = Duration::from_secs(1);
                        ever_connected = true;
                        conn.set_rt(|r| {
                            r.state = "online";
                            r.connected_at = Some(Utc::now());
                            r.last_keepalive_at = Some(Utc::now());
                            r.last_latency_ms = Some(latency);
                            r.last_error = None;
                            r.keepalive_failures = 0;
                            r.reconnect_attempts = 0;
                        });
                        if !manual {
                            self.audit(
                                &row,
                                "connect",
                                "info",
                                "success",
                                "system",
                                None,
                                json!({
                                    "trigger": trigger,
                                    "latency_ms": latency,
                                    "endpoint": row.endpoint_label(),
                                    "db_type": row.db_type,
                                }),
                            );
                        }
                    }
                    Err(message) => {
                        probe = None;
                        if conn.manual_disconnect.load(Ordering::SeqCst) {
                            conn.desired.store(false, Ordering::SeqCst);
                            let want = if row.enabled { "disconnected" } else { "disabled" };
                            conn.set_rt(|r| {
                                r.state = want;
                                r.connected_at = None;
                                r.last_keepalive_at = None;
                                r.last_latency_ms = None;
                                r.last_error = None;
                                r.keepalive_failures = 0;
                                r.reconnect_attempts = 0;
                            });
                            continue;
                        }
                        let next_state = if row.keepalive_enabled {
                            "reconnecting"
                        } else {
                            "offline"
                        };
                        conn.set_rt(|r| {
                            r.state = next_state;
                            r.connected_at = None;
                            r.last_error = Some(message.clone());
                        });
                        if !manual {
                            let attempts = conn.runtime.read().reconnect_attempts;
                            self.audit(
                                &row,
                                "reconnect",
                                "warn",
                                "error",
                                "system",
                                None,
                                json!({
                                    "error": message,
                                    "attempt": attempts,
                                    "endpoint": row.endpoint_label(),
                                    "db_type": row.db_type,
                                }),
                            );
                        }
                        if !row.keepalive_enabled {
                            conn.desired.store(false, Ordering::SeqCst);
                        }
                        tokio::select! {
                            _ = sleep(backoff) => {}
                            _ = conn.notify.notified() => {
                                backoff = Duration::from_secs(1);
                                continue;
                            }
                            _ = self.shutdown_notify.notified() => {
                                if self.shutdown.load(Ordering::SeqCst) {
                                    break;
                                }
                            }
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(60));
                        continue;
                    }
                }
            }

            // Without keepalive the manual connection stays open until the next
            // config update / disconnect / shutdown; no periodic probes are sent.
            if !row.keepalive_enabled {
                tokio::select! {
                    _ = conn.notify.notified() => {}
                    _ = self.shutdown_notify.notified() => {
                        if self.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                }
                continue;
            }

            // Sleep until the next keepalive tick, or wake early on config/control changes.
            let interval = Duration::from_secs(row.keepalive_interval_secs.max(5) as u64);
            tokio::select! {
                _ = sleep(interval) => {}
                _ = conn.notify.notified() => { continue; }
                _ = self.shutdown_notify.notified() => {
                    if self.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                }
            }
            if self.shutdown.load(Ordering::SeqCst) || conn.removed.load(Ordering::SeqCst) {
                break;
            }
            if !conn.desired.load(Ordering::SeqCst) {
                continue;
            }
            let Some(p) = probe.as_mut() else { continue };
            let ping_timeout = Duration::from_secs((row.keepalive_interval_secs as u64).clamp(3, 15));
            let res = timeout(ping_timeout, p.ping(Duration::from_secs(10))).await;
            let ok = match &res {
                Ok(Ok(latency)) => Some(*latency),
                _ => None,
            };
            if let Some(latency) = ok {
                conn.set_rt(|r| {
                    r.state = "online";
                    r.keepalive_failures = 0;
                    r.last_keepalive_at = Some(Utc::now());
                    r.last_latency_ms = Some(latency);
                    r.last_error = None;
                });
                tracing::debug!(datasource = %row.name, latency_ms = latency, "datasource keepalive ok");
            } else {
                let error_text = match &res {
                    Err(_) => format!("保活探测超时（{} 秒未响应）", ping_timeout.as_secs()),
                    Ok(Err(e)) => format!("保活探测失败：{e}"),
                    Ok(Ok(_)) => "未知错误".to_string(),
                };
                let failures = {
                    let mut r = conn.runtime.write();
                    r.keepalive_failures = r.keepalive_failures.saturating_add(1);
                    r.state = "degraded";
                    r.last_error = Some(format!(
                        "{error_text}，连续失败 {}/{}",
                        r.keepalive_failures, row.keepalive_max_missed
                    ));
                    r.keepalive_failures
                };
                conn.state_notify.notify_waiters();
                self.audit(
                    &row,
                    "keepalive",
                    "warn",
                    "error",
                    "system",
                    None,
                    json!({
                        "failures": failures,
                        "max_missed": row.keepalive_max_missed,
                        "interval_secs": row.keepalive_interval_secs,
                        "error": error_text,
                        "endpoint": row.endpoint_label(),
                    }),
                );
                if failures >= row.keepalive_max_missed {
                    probe = None;
                    backoff = Duration::from_secs(1);
                    conn.set_rt(|r| {
                        r.state = "reconnecting";
                        r.connected_at = None;
                        r.last_keepalive_at = None;
                        r.keepalive_failures = 0;
                    });
                }
            }
        }
        drop(probe);
        tracing::debug!("datasource supervisor stopped");
    }
}

// ---------------------------------------------------------------------------
// SQL execution layer for the MCP database tools
// ---------------------------------------------------------------------------

fn trim_sql(sql: &str) -> &str {
    sql.trim().trim_end_matches(';').trim_end()
}

fn quote_sqlite_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn validate_table_ident(raw: &str) -> Result<String, DbError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(DbError::new(DbErrorKind::Config, "表名不能为空"));
    }
    if name.chars().count() > 128 {
        return Err(DbError::new(DbErrorKind::Config, "表名过长"));
    }
    if name.chars().any(|c| c.is_control() || c == '\0') {
        return Err(DbError::new(DbErrorKind::Config, "表名不合法"));
    }
    Ok(name.to_string())
}

fn sqlite_value(v: rusqlite::types::ValueRef<'_>) -> Value {
    use rusqlite::types::ValueRef;
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => {
            if f.is_finite() {
                json!(f)
            } else {
                Value::String(f.to_string())
            }
        }
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(format!("0x{}", hex::encode(b))),
    }
}

fn json_f64(f: f64) -> Value {
    if f.is_finite() {
        json!(f)
    } else {
        Value::String(f.to_string())
    }
}

/// Best-effort JSON conversion of a tiberius cell.
fn tiberius_value(v: tiberius::ColumnData<'static>) -> Value {
    use tiberius::ColumnData as C;
    match v {
        C::U8(x) => x.map(|v| json!(v)).unwrap_or(Value::Null),
        C::I16(x) => x.map(|v| json!(v)).unwrap_or(Value::Null),
        C::I32(x) => x.map(|v| json!(v)).unwrap_or(Value::Null),
        C::I64(x) => x.map(|v| json!(v)).unwrap_or(Value::Null),
        C::F32(x) => x.map(|v| json_f64(v as f64)).unwrap_or(Value::Null),
        C::F64(x) => x.map(json_f64).unwrap_or(Value::Null),
        C::Bit(x) => x.map(Value::Bool).unwrap_or(Value::Null),
        C::String(x) => x.map(|s| Value::String(s.into_owned())).unwrap_or(Value::Null),
        C::Guid(x) => x
            .map(|g| Value::String(g.to_string()))
            .unwrap_or(Value::Null),
        C::Binary(x) => x
            .map(|b| Value::String(format!("0x{}", hex::encode(b.as_ref()))))
            .unwrap_or(Value::Null),
        C::Numeric(x) => x
            .map(|n| Value::String(n.to_string()))
            .unwrap_or(Value::Null),
        C::Xml(x) => x
            .map(|x| Value::String(x.into_owned().into_string()))
            .unwrap_or(Value::Null),
        C::DateTime(x) => x
            .map(|v| Value::String(format!("{v:?}")))
            .unwrap_or(Value::Null),
        C::SmallDateTime(x) => x
            .map(|v| Value::String(format!("{v:?}")))
            .unwrap_or(Value::Null),
        C::Date(x) => x
            .map(|v| Value::String(format!("{v:?}")))
            .unwrap_or(Value::Null),
        C::Time(x) => x
            .map(|v| Value::String(format!("{v:?}")))
            .unwrap_or(Value::Null),
        C::DateTime2(x) => x
            .map(|v| Value::String(format!("{v:?}")))
            .unwrap_or(Value::Null),
        C::DateTimeOffset(x) => x
            .map(|v| Value::String(format!("{v:?}")))
            .unwrap_or(Value::Null),
    }
}

fn mssql_rows_to_values(rows: Vec<tiberius::Row>) -> (Vec<String>, Vec<Vec<Value>>) {
    let columns: Vec<String> = rows
        .first()
        .map(|r| r.columns().iter().map(|c| c.name().to_string()).collect())
        .unwrap_or_default();
    let values = rows
        .into_iter()
        .map(|r| r.into_iter().map(tiberius_value).collect())
        .collect();
    (columns, values)
}

/// Decode a PostgreSQL row without relying on `row_to_json` (used for
/// SHOW / DESCRIBE / EXPLAIN results and generic fallbacks).
fn pg_value(row: &sqlx::postgres::PgRow, i: usize) -> Value {
    macro_rules! try_as {
        ($t:ty) => {
            if let Ok(v) = row.try_get::<Option<$t>, _>(i) {
                return match v {
                    Some(v) => {
                        let j = serde_json::to_value(&v).unwrap_or(Value::Null);
                        j
                    }
                    None => Value::Null,
                };
            }
        };
    }
    try_as!(i64);
    try_as!(i32);
    try_as!(i16);
    try_as!(f64);
    try_as!(f32);
    try_as!(bool);
    try_as!(String);
    try_as!(chrono::NaiveDateTime);
    try_as!(chrono::DateTime<Utc>);
    try_as!(chrono::NaiveDate);
    try_as!(chrono::NaiveTime);
    try_as!(uuid::Uuid);
    try_as!(Value);
    if let Ok(v) = row.try_get::<Option<Vec<u8>>, _>(i) {
        return match v {
            Some(b) => Value::String(format!("0x{}", hex::encode(b))),
            None => Value::Null,
        };
    }
    let type_name = row
        .columns()
        .get(i)
        .map(|c| c.type_info().name().to_string())
        .unwrap_or_else(|| "unknown".into());
    Value::String(format!("<unsupported:{type_name}>"))
}

fn pg_row_to_values(row: &sqlx::postgres::PgRow) -> Vec<Value> {
    (0..row.columns().len()).map(|i| pg_value(row, i)).collect()
}

fn mysql_value(row: &sqlx::mysql::MySqlRow, i: usize) -> Value {
    macro_rules! try_as {
        ($t:ty) => {
            if let Ok(v) = row.try_get::<Option<$t>, _>(i) {
                return match v {
                    Some(v) => serde_json::to_value(&v).unwrap_or(Value::Null),
                    None => Value::Null,
                };
            }
        };
    }
    try_as!(i64);
    try_as!(u64);
    try_as!(i32);
    try_as!(f64);
    try_as!(f32);
    try_as!(bool);
    try_as!(String);
    try_as!(chrono::NaiveDateTime);
    try_as!(chrono::NaiveDate);
    try_as!(chrono::NaiveTime);
    if let Ok(v) = row.try_get::<Option<Vec<u8>>, _>(i) {
        return match v {
            Some(b) => Value::String(format!("0x{}", hex::encode(b))),
            None => Value::Null,
        };
    }
    try_as!(Value);
    let type_name = row
        .columns()
        .get(i)
        .map(|c| c.type_info().name().to_string())
        .unwrap_or_else(|| "unknown".into());
    Value::String(format!("<unsupported:{type_name}>"))
}

fn mysql_row_to_values(row: &sqlx::mysql::MySqlRow) -> Vec<Value> {
    (0..row.columns().len()).map(|i| mysql_value(row, i)).collect()
}

fn apply_masking(result: &mut DbQueryResult, masked: &[String]) {
    let rules: Vec<String> = masked
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if rules.is_empty() {
        return;
    }
    let mut applied = Vec::new();
    for (idx, col) in result.columns.iter().enumerate() {
        let lower = col.to_ascii_lowercase();
        if rules.iter().any(|m| *m == lower || m == "*") {
            applied.push(col.clone());
            for row in result.rows.iter_mut() {
                if idx < row.len() {
                    row[idx] = Value::String("***".into());
                }
            }
        }
    }
    result.masked_columns = applied;
}

fn sqlite_ro_flags() -> rusqlite::OpenFlags {
    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
        | rusqlite::OpenFlags::SQLITE_OPEN_URI
}

fn sqlite_query_blocking(
    path: PathBuf,
    sql: String,
    max_rows: usize,
) -> Result<(Vec<String>, Vec<Vec<Value>>, bool), String> {
    let conn = rusqlite::Connection::open_with_flags(&path, sqlite_ro_flags())
        .map_err(|e| format!("打开 SQLite 文件失败：{}", one_line(&e.to_string(), 300)))?;
    conn.busy_timeout(Duration::from_millis(3000)).ok();
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("SQL 错误：{}", one_line(&e.to_string(), 300)))?;
    let columns: Vec<String> = stmt
        .column_names()
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut out: Vec<Vec<Value>> = Vec::new();
    let mut truncated = false;
    let mut rows = stmt
        .query(rusqlite::params![])
        .map_err(|e| format!("查询失败：{}", one_line(&e.to_string(), 300)))?;
    while let Some(row) = rows
        .next()
        .map_err(|e| format!("读取结果失败：{}", one_line(&e.to_string(), 300)))?
    {
        if out.len() >= max_rows {
            truncated = true;
            break;
        }
        let mut vals = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            let v = row
                .get_ref(i)
                .map_err(|e| format!("读取列失败：{}", one_line(&e.to_string(), 300)))?;
            vals.push(sqlite_value(v));
        }
        out.push(vals);
    }
    Ok((columns, out, truncated))
}

impl DbSourceManager {
    async fn open_probe(
        &self,
        row: &DataSourceRow,
        database: Option<&str>,
    ) -> Result<Probe, DbError> {
        let password = self
            .decrypt_password(row)
            .map_err(|e| DbError::new(DbErrorKind::Config, e))?;
        let connect_secs = row.connect_timeout_secs.clamp(1, 60) as u64;
        let res = timeout(
            Duration::from_secs(connect_secs + 2),
            Probe::connect_to(row, password.as_deref(), &self.data_dir, database),
        )
        .await;
        match res {
            Ok(Ok(p)) => Ok(p),
            Ok(Err(m)) => Err(DbError::new(DbErrorKind::Connection, m)),
            Err(_) => Err(DbError::new(
                DbErrorKind::Connection,
                format!("连接数据库超时（{connect_secs} 秒）"),
            )),
        }
    }

    fn ensure_relational(row: &DataSourceRow) -> Result<(), DbError> {
        match row.db_type() {
            DbType::Postgres | DbType::MySql | DbType::Sqlite | DbType::Mssql => Ok(()),
            other => Err(DbError::new(
                DbErrorKind::Config,
                format!(
                    "{} 暂不支持该数据库工具（当前仅支持 PostgreSQL / MySQL / SQL Server / SQLite）",
                    other.label()
                ),
            )),
        }
    }

    fn query_limits(&self, row: &DataSourceRow, max_rows: Option<u32>, timeout_secs: Option<u32>) -> (usize, Duration) {
        let cap_rows = row.max_rows.clamp(1, 10_000);
        let rows = max_rows.unwrap_or(cap_rows).clamp(1, cap_rows) as usize;
        let cap_secs = row.timeout_seconds.clamp(1, 300);
        let secs = timeout_secs.unwrap_or(cap_secs).clamp(1, cap_secs);
        (rows, Duration::from_secs(secs as u64))
    }

    /// List databases visible to the datasource (filtered by `allowed_databases`).
    pub async fn list_databases(&self, row: &DataSourceRow) -> Result<Vec<String>, DbError> {
        Self::ensure_relational(row)?;
        let (_, limit) = self.query_limits(row, None, None);
        let mut names: Vec<String> = match row.db_type() {
            DbType::Sqlite => vec!["main".to_string()],
            DbType::Postgres => {
                let probe = self.open_probe(row, None).await?;
                let Probe::Postgres(pool) = probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let fut = sqlx::query_scalar::<_, String>(
                    "SELECT datname FROM pg_database WHERE datistemplate = false AND datallowconn = true ORDER BY datname",
                )
                .fetch_all(&pool);
                timeout(limit, fut)
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, "列出数据库超时"))?
                    .map_err(|e| {
                        DbError::new(
                            DbErrorKind::Internal,
                            format!("列出数据库失败：{}", one_line(&e.to_string(), 300)),
                        )
                    })?
            }
            DbType::MySql => {
                let probe = self.open_probe(row, None).await?;
                let Probe::MySql(pool) = probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let fut = sqlx::query("SHOW DATABASES").fetch_all(&pool);
                let rows = timeout(limit, fut)
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, "列出数据库超时"))?
                    .map_err(|e| {
                        DbError::new(
                            DbErrorKind::Internal,
                            format!("列出数据库失败：{}", one_line(&e.to_string(), 300)),
                        )
                    })?;
                rows.iter()
                    .filter_map(|r| r.try_get::<String, _>(0).ok())
                    .collect()
            }
            DbType::Mssql => {
                let mut probe = self.open_probe(row, None).await?;
                let Probe::Mssql(client) = &mut probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let stream = timeout(
                    limit,
                    client.query(
                        "SELECT name FROM sys.databases WHERE database_id > 4 ORDER BY name",
                        &[],
                    ),
                )
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, "列出数据库超时"))?
                .map_err(|e| {
                    DbError::new(DbErrorKind::Internal, format!("列出数据库失败：{}", one_line(&e.to_string(), 300)))
                })?;
                let rows = stream.into_first_result().await.map_err(|e| {
                    DbError::new(DbErrorKind::Internal, format!("列出数据库失败：{}", one_line(&e.to_string(), 300)))
                })?;
                let (_, vals) = mssql_rows_to_values(rows);
                vals.into_iter()
                    .filter_map(|r| r.into_iter().next())
                    .filter_map(|v| match v {
                        Value::String(s) => Some(s),
                        _ => None,
                    })
                    .collect()
            }
            _ => unreachable!(),
        };
        if !row.allowed_databases.is_empty() {
            names.retain(|n| {
                row.allowed_databases
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(n))
            });
        }
        Ok(names)
    }

    /// List tables / views of a database.
    pub async fn list_tables(
        &self,
        row: &DataSourceRow,
        database: Option<&str>,
        schema: Option<&str>,
    ) -> Result<Vec<DbTableInfo>, DbError> {
        Self::ensure_relational(row)?;
        let effective = row
            .resolve_database(database)
            .map_err(|e| DbError::new(DbErrorKind::Config, e))?;
        let schema = match schema.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => {
                if s.chars().count() > 128 || s.chars().any(|c| c.is_control()) {
                    return Err(DbError::new(DbErrorKind::Config, "schema 名称不合法"));
                }
                Some(s.to_string())
            }
            None => None,
        };
        let (_, limit) = self.query_limits(row, None, None);
        match row.db_type() {
            DbType::Sqlite => {
                if let Some(s) = &schema {
                    if !s.eq_ignore_ascii_case("main") {
                        return Err(DbError::new(
                            DbErrorKind::Config,
                            "SQLite 仅支持 main schema",
                        ));
                    }
                }
                let path = row.sqlite_path_resolved(&self.data_dir);
                let res = timeout(
                    limit,
                    tokio::task::spawn_blocking(move || -> Result<Vec<DbTableInfo>, String> {
                        let conn = rusqlite::Connection::open_with_flags(&path, sqlite_ro_flags())
                            .map_err(|e| format!("打开 SQLite 文件失败：{}", one_line(&e.to_string(), 300)))?;
                        let mut stmt = conn
                            .prepare("SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name")
                            .map_err(|e| format!("读取表列表失败：{}", one_line(&e.to_string(), 300)))?;
                        let rows = stmt
                            .query_map([], |r| {
                                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                            })
                            .map_err(|e| format!("读取表列表失败：{}", one_line(&e.to_string(), 300)))?;
                        let mut out = Vec::new();
                        for item in rows {
                            let (name, kind) =
                                item.map_err(|e| format!("读取表列表失败：{}", one_line(&e.to_string(), 300)))?;
                            out.push(DbTableInfo {
                                database: None,
                                schema: Some("main".into()),
                                name,
                                kind: if kind == "view" { "view".into() } else { "table".into() },
                            });
                        }
                        Ok(out)
                    }),
                )
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, "列出表超时"))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, format!("列出表任务失败：{e}")))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, e))?;
                Ok(res)
            }
            DbType::Postgres => {
                let probe = self.open_probe(row, effective.as_deref()).await?;
                let Probe::Postgres(pool) = probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let fut = async {
                    match &schema {
                        Some(s) => {
                            sqlx::query("SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema') AND table_schema = $1 ORDER BY table_schema, table_name")
                                .bind(s)
                                .fetch_all(&pool)
                                .await
                        }
                        None => {
                            sqlx::query("SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY table_schema, table_name")
                                .fetch_all(&pool)
                                .await
                        }
                    }
                };
                let rows = timeout(limit, fut)
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, "列出表超时"))?
                    .map_err(|e| DbError::new(DbErrorKind::Internal, format!("列出表失败：{}", one_line(&e.to_string(), 300))))?;
                Ok(rows
                    .iter()
                    .map(|r| {
                        let ttype: String = r.try_get(2).unwrap_or_default();
                        DbTableInfo {
                            database: effective.clone(),
                            schema: r.try_get::<String, _>(0).ok(),
                            name: r.try_get::<String, _>(1).unwrap_or_default(),
                            kind: if ttype.to_ascii_uppercase().contains("VIEW") {
                                "view".into()
                            } else {
                                "table".into()
                            },
                        }
                    })
                    .collect())
            }
            DbType::MySql => {
                let Some(db) = effective.clone() else {
                    return Err(DbError::new(
                        DbErrorKind::Config,
                        "MySQL 请通过 database 参数指定数据库（或在数据源中设置默认数据库）",
                    ));
                };
                let probe = self.open_probe(row, None).await?;
                let Probe::MySql(pool) = probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let fut = async {
                    match &schema {
                        Some(s) => {
                            sqlx::query("SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_SCHEMA = ? ORDER BY TABLE_NAME")
                                .bind(&db)
                                .bind(s)
                                .fetch_all(&pool)
                                .await
                        }
                        None => {
                            sqlx::query("SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME")
                                .bind(&db)
                                .fetch_all(&pool)
                                .await
                        }
                    }
                };
                let rows = timeout(limit, fut)
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, "列出表超时"))?
                    .map_err(|e| DbError::new(DbErrorKind::Internal, format!("列出表失败：{}", one_line(&e.to_string(), 300))))?;
                Ok(rows
                    .iter()
                    .map(|r| {
                        let ttype: String = r.try_get(2).unwrap_or_default();
                        DbTableInfo {
                            database: Some(db.clone()),
                            schema: Some(db.clone()),
                            name: r.try_get::<String, _>(1).unwrap_or_default(),
                            kind: if ttype.to_ascii_uppercase().contains("VIEW") {
                                "view".into()
                            } else {
                                "table".into()
                            },
                        }
                    })
                    .collect())
            }
            DbType::Mssql => {
                let mut probe = self.open_probe(row, effective.as_deref()).await?;
                let Probe::Mssql(client) = &mut probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let sql = if schema.is_some() {
                    "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = @P1 ORDER BY TABLE_SCHEMA, TABLE_NAME"
                } else {
                    "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM INFORMATION_SCHEMA.TABLES ORDER BY TABLE_SCHEMA, TABLE_NAME"
                };
                let rows = if let Some(s) = &schema {
                    let params: Vec<&dyn tiberius::ToSql> = vec![s];
                    let stream = timeout(limit, client.query(sql, &params))
                        .await
                        .map_err(|_| DbError::new(DbErrorKind::Connection, "列出表超时"))?
                        .map_err(|e| DbError::new(DbErrorKind::Internal, format!("列出表失败：{}", one_line(&e.to_string(), 300))))?;
                    stream.into_first_result().await.map_err(|e| DbError::new(DbErrorKind::Internal, format!("列出表失败：{}", one_line(&e.to_string(), 300))))?
                } else {
                    let stream = timeout(limit, client.query(sql, &[]))
                        .await
                        .map_err(|_| DbError::new(DbErrorKind::Connection, "列出表超时"))?
                        .map_err(|e| DbError::new(DbErrorKind::Internal, format!("列出表失败：{}", one_line(&e.to_string(), 300))))?;
                    stream.into_first_result().await.map_err(|e| DbError::new(DbErrorKind::Internal, format!("列出表失败：{}", one_line(&e.to_string(), 300))))?
                };
                Ok(rows
                    .into_iter()
                    .map(|r| {
                        let mut it = r.into_iter();
                        let schema_v = match it.next() {
                            Some(tiberius::ColumnData::String(Some(s))) => Some(s.into_owned()),
                            _ => None,
                        };
                        let name_v = match it.next() {
                            Some(tiberius::ColumnData::String(Some(s))) => s.into_owned(),
                            _ => String::new(),
                        };
                        let type_v = match it.next() {
                            Some(tiberius::ColumnData::String(Some(s))) => s.into_owned(),
                            _ => String::new(),
                        };
                        DbTableInfo {
                            database: effective.clone(),
                            schema: schema_v,
                            name: name_v,
                            kind: if type_v.to_ascii_uppercase().contains("VIEW") {
                                "view".into()
                            } else {
                                "table".into()
                            },
                        }
                    })
                    .collect())
            }
            _ => unreachable!(),
        }
    }

    /// Describe columns (and indexes) of a table.
    pub async fn describe_table(
        &self,
        row: &DataSourceRow,
        database: Option<&str>,
        schema: Option<&str>,
        table: &str,
    ) -> Result<DbTableDescription, DbError> {
        Self::ensure_relational(row)?;
        let table = validate_table_ident(table)?;
        let effective = row
            .resolve_database(database)
            .map_err(|e| DbError::new(DbErrorKind::Config, e))?;
        let schema = match schema.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => {
                if s.chars().count() > 128 || s.chars().any(|c| c.is_control()) {
                    return Err(DbError::new(DbErrorKind::Config, "schema 名称不合法"));
                }
                Some(s.to_string())
            }
            None => None,
        };
        let (_, limit) = self.query_limits(row, None, None);
        match row.db_type() {
            DbType::Sqlite => {
                let path = row.sqlite_path_resolved(&self.data_dir);
                let table_owned = table.clone();
                let res = timeout(
                    limit,
                    tokio::task::spawn_blocking(move || -> Result<DbTableDescription, String> {
                        let conn = rusqlite::Connection::open_with_flags(&path, sqlite_ro_flags())
                            .map_err(|e| format!("打开 SQLite 文件失败：{}", one_line(&e.to_string(), 300)))?;
                        let pragma = format!("PRAGMA table_info({})", quote_sqlite_ident(&table_owned));
                        let mut stmt = conn
                            .prepare(&pragma)
                            .map_err(|e| format!("读取表结构失败：{}", one_line(&e.to_string(), 300)))?;
                        let mapped = stmt
                            .query_map([], |r| {
                                Ok(DbColumnInfo {
                                    name: r.get::<_, String>(1)?,
                                    data_type: r.get::<_, String>(2)?,
                                    nullable: r.get::<_, i64>(3)? == 0,
                                    default: r.get::<_, Option<String>>(4)?,
                                    primary_key: r.get::<_, i64>(5)? > 0,
                                })
                            })
                            .map_err(|e| format!("读取表结构失败：{}", one_line(&e.to_string(), 300)))?;
                        let mut columns = Vec::new();
                        for c in mapped {
                            columns.push(c.map_err(|e| format!("读取表结构失败：{}", one_line(&e.to_string(), 300)))?);
                        }
                        if columns.is_empty() {
                            return Err(format!("表不存在或没有列：{table_owned}"));
                        }
                        let mut indexes = Vec::new();
                        let idx_pragma = format!("PRAGMA index_list({})", quote_sqlite_ident(&table_owned));
                        if let Ok(mut s) = conn.prepare(&idx_pragma) {
                            if let Ok(rows) = s.query_map([], |r| r.get::<_, String>(1)) {
                                for name in rows.flatten() {
                                    indexes.push(name);
                                }
                            }
                        }
                        Ok(DbTableDescription {
                            database: None,
                            schema: Some("main".into()),
                            table: table_owned,
                            columns,
                            indexes,
                        })
                    }),
                )
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, "读取表结构超时"))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, format!("读取表结构任务失败：{e}")))?
                .map_err(|e| {
                    let kind = if e.starts_with("表不存在") {
                        DbErrorKind::NotFound
                    } else {
                        DbErrorKind::Internal
                    };
                    DbError::new(kind, e)
                })?;
                Ok(res)
            }
            DbType::Postgres => {
                let probe = self.open_probe(row, effective.as_deref()).await?;
                let Probe::Postgres(pool) = probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let schema_val = match &schema {
                    Some(s) => Some(s.clone()),
                    None => {
                        let fut = sqlx::query_scalar::<_, String>(
                            "SELECT table_schema FROM information_schema.tables WHERE table_name = $1 AND table_schema NOT IN ('pg_catalog','information_schema') ORDER BY CASE WHEN table_schema = 'public' THEN 0 ELSE 1 END, table_schema LIMIT 1",
                        )
                        .bind(&table)
                        .fetch_optional(&pool);
                        timeout(limit, fut)
                            .await
                            .map_err(|_| DbError::new(DbErrorKind::Connection, "读取表结构超时"))?
                            .map_err(|e| DbError::new(DbErrorKind::Internal, format!("读取表结构失败：{}", one_line(&e.to_string(), 300))))?
                    }
                };
                let Some(schema_val) = schema_val else {
                    return Err(DbError::new(DbErrorKind::NotFound, format!("表不存在：{table}")));
                };
                let fut = async {
                    let cols = sqlx::query("SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position")
                        .bind(&schema_val)
                        .bind(&table)
                        .fetch_all(&pool)
                        .await?;
                    let pks = sqlx::query_scalar::<_, String>(
                        "SELECT kcu.column_name FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema AND tc.table_name = kcu.table_name WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = $1 AND tc.table_name = $2",
                    )
                    .bind(&schema_val)
                    .bind(&table)
                    .fetch_all(&pool)
                    .await?;
                    let idx = sqlx::query_scalar::<_, String>(
                        "SELECT indexname FROM pg_indexes WHERE schemaname = $1 AND tablename = $2 ORDER BY indexname",
                    )
                    .bind(&schema_val)
                    .bind(&table)
                    .fetch_all(&pool)
                    .await?;
                    Ok::<_, sqlx::Error>((cols, pks, idx))
                };
                let (col_rows, pks, idx) = timeout(limit, fut)
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, "读取表结构超时"))?
                    .map_err(|e| DbError::new(DbErrorKind::Internal, format!("读取表结构失败：{}", one_line(&e.to_string(), 300))))?;
                let columns: Vec<DbColumnInfo> = col_rows
                    .iter()
                    .map(|r| {
                        let name: String = r.try_get(0).unwrap_or_default();
                        let data_type: String = r.try_get(1).unwrap_or_default();
                        let is_nullable: String = r.try_get(2).unwrap_or_default();
                        let default: Option<String> = r.try_get(3).ok().flatten();
                        DbColumnInfo {
                            primary_key: pks.iter().any(|p| p.eq_ignore_ascii_case(&name)),
                            name,
                            data_type,
                            nullable: is_nullable.eq_ignore_ascii_case("YES"),
                            default,
                        }
                    })
                    .collect();
                if columns.is_empty() {
                    return Err(DbError::new(DbErrorKind::NotFound, format!("表不存在或没有列：{schema_val}.{table}")));
                }
                Ok(DbTableDescription {
                    database: effective.clone(),
                    schema: Some(schema_val),
                    table,
                    columns,
                    indexes: idx,
                })
            }
            DbType::MySql => {
                let Some(db) = effective.clone() else {
                    return Err(DbError::new(
                        DbErrorKind::Config,
                        "MySQL 请通过 database 参数指定数据库（或在数据源中设置默认数据库）",
                    ));
                };
                if let Some(s) = &schema {
                    if !s.eq_ignore_ascii_case(&db) {
                        return Err(DbError::new(
                            DbErrorKind::Config,
                            "MySQL 的 schema 与 database 等价，请勿指定不同的 schema",
                        ));
                    }
                }
                let probe = self.open_probe(row, None).await?;
                let Probe::MySql(pool) = probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let fut = async {
                    let cols = sqlx::query("SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT, COLUMN_KEY FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION")
                        .bind(&db)
                        .bind(&table)
                        .fetch_all(&pool)
                        .await?;
                    let idx = sqlx::query_scalar::<_, String>(
                        "SELECT DISTINCT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY INDEX_NAME",
                    )
                    .bind(&db)
                    .bind(&table)
                    .fetch_all(&pool)
                    .await?;
                    Ok::<_, sqlx::Error>((cols, idx))
                };
                let (col_rows, idx) = timeout(limit, fut)
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, "读取表结构超时"))?
                    .map_err(|e| DbError::new(DbErrorKind::Internal, format!("读取表结构失败：{}", one_line(&e.to_string(), 300))))?;
                let columns: Vec<DbColumnInfo> = col_rows
                    .iter()
                    .map(|r| {
                        let name: String = r.try_get(0).unwrap_or_default();
                        let data_type: String = r.try_get(1).unwrap_or_default();
                        let is_nullable: String = r.try_get(2).unwrap_or_default();
                        let default: Option<String> = r.try_get(3).ok().flatten();
                        let key: String = r.try_get(4).unwrap_or_default();
                        DbColumnInfo {
                            primary_key: key.eq_ignore_ascii_case("PRI"),
                            name,
                            data_type,
                            nullable: is_nullable.eq_ignore_ascii_case("YES"),
                            default,
                        }
                    })
                    .collect();
                if columns.is_empty() {
                    return Err(DbError::new(DbErrorKind::NotFound, format!("表不存在或没有列：{db}.{table}")));
                }
                Ok(DbTableDescription {
                    database: effective.clone(),
                    schema: Some(db),
                    table,
                    columns,
                    indexes: idx,
                })
            }
            DbType::Mssql => {
                let schema_val = schema.clone().unwrap_or_else(|| "dbo".into());
                let mut probe = self.open_probe(row, effective.as_deref()).await?;
                let Probe::Mssql(client) = &mut probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let col_sql = "SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_DEFAULT FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = @P1 AND TABLE_NAME = @P2 ORDER BY ORDINAL_POSITION";
                let params: Vec<&dyn tiberius::ToSql> = vec![&schema_val, &table];
                let col_rows = timeout(limit, async {
                    let stream = client.query(col_sql, &params).await?;
                    stream.into_first_result().await
                })
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, "读取表结构超时"))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, format!("读取表结构失败：{}", one_line(&e.to_string(), 300))))?;
                let pk_sql = "SELECT kcu.COLUMN_NAME FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE kcu ON tc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME AND tc.TABLE_SCHEMA = kcu.TABLE_SCHEMA AND tc.TABLE_NAME = kcu.TABLE_NAME WHERE tc.CONSTRAINT_TYPE = 'PRIMARY KEY' AND tc.TABLE_SCHEMA = @P1 AND tc.TABLE_NAME = @P2";
                let pk_rows = timeout(limit, async {
                    let stream = client.query(pk_sql, &params).await?;
                    stream.into_first_result().await
                })
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, "读取表结构超时"))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, format!("读取表结构失败：{}", one_line(&e.to_string(), 300))))?;
                let (_, pk_vals) = mssql_rows_to_values(pk_rows);
                let pks: Vec<String> = pk_vals
                    .into_iter()
                    .filter_map(|r| r.into_iter().next())
                    .filter_map(|v| match v {
                        Value::String(s) => Some(s),
                        _ => None,
                    })
                    .collect();
                let (_, col_vals) = mssql_rows_to_values(col_rows);
                let mut columns = Vec::new();
                for r in col_vals {
                    let mut it = r.into_iter();
                    let name = match it.next() {
                        Some(Value::String(s)) => s,
                        _ => continue,
                    };
                    let data_type = match it.next() {
                        Some(Value::String(s)) => s,
                        _ => String::new(),
                    };
                    let nullable = matches!(it.next(), Some(Value::String(s)) if s.eq_ignore_ascii_case("YES"));
                    let default = match it.next() {
                        Some(Value::String(s)) => Some(s),
                        _ => None,
                    };
                    columns.push(DbColumnInfo {
                        primary_key: pks.iter().any(|p| p.eq_ignore_ascii_case(&name)),
                        name,
                        data_type,
                        nullable,
                        default,
                    });
                }
                if columns.is_empty() {
                    return Err(DbError::new(DbErrorKind::NotFound, format!("表不存在或没有列：{schema_val}.{table}")));
                }
                let idx_sql = "SELECT DISTINCT i.name FROM sys.indexes i JOIN sys.tables t ON i.object_id = t.object_id JOIN sys.schemas s ON t.schema_id = s.schema_id WHERE s.name = @P1 AND t.name = @P2 AND i.name IS NOT NULL ORDER BY i.name";
                let idx_rows = timeout(limit, async {
                    let stream = client.query(idx_sql, &params).await?;
                    stream.into_first_result().await
                })
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, "读取表结构超时"))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, format!("读取表结构失败：{}", one_line(&e.to_string(), 300))))?;
                let (_, idx_vals) = mssql_rows_to_values(idx_rows);
                let indexes = idx_vals
                    .into_iter()
                    .filter_map(|r| r.into_iter().next())
                    .filter_map(|v| match v {
                        Value::String(s) => Some(s),
                        _ => None,
                    })
                    .collect();
                Ok(DbTableDescription {
                    database: effective.clone(),
                    schema: Some(schema_val),
                    table,
                    columns,
                    indexes,
                })
            }
            _ => unreachable!(),
        }
    }

    async fn query_readonly_inner(
        &self,
        row: &DataSourceRow,
        effective_db: Option<&str>,
        sql: &str,
        max_rows: usize,
        limit: Duration,
    ) -> Result<DbQueryResult, DbError> {
        let started = Instant::now();
        let trimmed = trim_sql(sql).to_string();
        match row.db_type() {
            DbType::Sqlite => {
                let path = row.sqlite_path_resolved(&self.data_dir);
                let (columns, rows, truncated) = timeout(
                    limit,
                    tokio::task::spawn_blocking(move || sqlite_query_blocking(path, trimmed, max_rows)),
                )
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, format!("查询超时（{} 秒）", limit.as_secs())))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, format!("查询任务失败：{e}")))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, e))?;
                let mut result = DbQueryResult {
                    columns,
                    row_count: rows.len(),
                    rows,
                    truncated,
                    duration_ms: started.elapsed().as_millis() as u64,
                    statement_kind: "SELECT".into(),
                    masked_columns: Vec::new(),
                };
                apply_masking(&mut result, &row.masked_columns);
                Ok(result)
            }
            DbType::Postgres => {
                let probe = self.open_probe(row, effective_db).await?;
                let Probe::Postgres(pool) = probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let fut = async {
                    let mut conn = pool.acquire().await.map_err(|e| format!("获取连接失败：{}", one_line(&e.to_string(), 300)))?;
                    let mut tx = conn.begin().await.map_err(|e| format!("开启只读事务失败：{}", one_line(&e.to_string(), 300)))?;
                    sqlx::query("SET TRANSACTION READ ONLY")
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| format!("设置只读事务失败：{}", one_line(&e.to_string(), 300)))?;
                    let mut stream = sqlx::query(&trimmed).fetch(&mut *tx);
                    let mut columns: Vec<String> = Vec::new();
                    let mut rows: Vec<Vec<Value>> = Vec::new();
                    let mut truncated = false;
                    while let Some(r) = stream
                        .try_next()
                        .await
                        .map_err(|e| format!("查询失败：{}", one_line(&e.to_string(), 300)))?
                    {
                        if rows.len() >= max_rows {
                            truncated = true;
                            break;
                        }
                        if columns.is_empty() {
                            columns = r.columns().iter().map(|c| c.name().to_string()).collect();
                        }
                        rows.push(pg_row_to_values(&r));
                    }
                    drop(stream);
                    let _ = tx.rollback().await;
                    Ok::<(Vec<String>, Vec<Vec<Value>>, bool), String>((columns, rows, truncated))
                };
                let (columns, rows, truncated) = timeout(limit, fut)
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, format!("查询超时（{} 秒）", limit.as_secs())))?
                    .map_err(|e| DbError::new(DbErrorKind::Internal, e))?;
                let mut result = DbQueryResult {
                    columns,
                    row_count: rows.len(),
                    rows,
                    truncated,
                    duration_ms: started.elapsed().as_millis() as u64,
                    statement_kind: "SELECT".into(),
                    masked_columns: Vec::new(),
                };
                apply_masking(&mut result, &row.masked_columns);
                Ok(result)
            }
            DbType::MySql => {
                let probe = self.open_probe(row, effective_db).await?;
                let Probe::MySql(pool) = probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let fut = async {
                    let mut conn = pool.acquire().await.map_err(|e| format!("获取连接失败：{}", one_line(&e.to_string(), 300)))?;
                    sqlx::query("SET TRANSACTION READ ONLY")
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| format!("设置只读事务失败：{}", one_line(&e.to_string(), 300)))?;
                    let mut tx = conn.begin().await.map_err(|e| format!("开启事务失败：{}", one_line(&e.to_string(), 300)))?;
                    let mut stream = sqlx::query(&trimmed).fetch(&mut *tx);
                    let mut columns: Vec<String> = Vec::new();
                    let mut rows: Vec<Vec<Value>> = Vec::new();
                    let mut truncated = false;
                    while let Some(r) = stream
                        .try_next()
                        .await
                        .map_err(|e| format!("查询失败：{}", one_line(&e.to_string(), 300)))?
                    {
                        if rows.len() >= max_rows {
                            truncated = true;
                            break;
                        }
                        if columns.is_empty() {
                            columns = r.columns().iter().map(|c| c.name().to_string()).collect();
                        }
                        rows.push(mysql_row_to_values(&r));
                    }
                    drop(stream);
                    let _ = tx.rollback().await;
                    Ok::<(Vec<String>, Vec<Vec<Value>>, bool), String>((columns, rows, truncated))
                };
                let (columns, rows, truncated) = timeout(limit, fut)
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, format!("查询超时（{} 秒）", limit.as_secs())))?
                    .map_err(|e| DbError::new(DbErrorKind::Internal, e))?;
                let mut result = DbQueryResult {
                    columns,
                    row_count: rows.len(),
                    rows,
                    truncated,
                    duration_ms: started.elapsed().as_millis() as u64,
                    statement_kind: "SELECT".into(),
                    masked_columns: Vec::new(),
                };
                apply_masking(&mut result, &row.masked_columns);
                Ok(result)
            }
            DbType::Mssql => {
                let mut probe = self.open_probe(row, effective_db).await?;
                let Probe::Mssql(client) = &mut probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let fut = async {
                    let _ = client
                        .simple_query(format!("SET ROWCOUNT {}", max_rows + 1))
                        .await
                        .map_err(|e| format!("查询失败：{}", one_line(&e.to_string(), 300)))?
                        .into_results()
                        .await
                        .map_err(|e| format!("查询失败：{}", one_line(&e.to_string(), 300)))?;
                    let query_res = async {
                        let stream = client
                            .query(&trimmed, &[])
                            .await
                            .map_err(|e| format!("查询失败：{}", one_line(&e.to_string(), 300)))?;
                        stream
                            .into_first_result()
                            .await
                            .map_err(|e| format!("查询失败：{}", one_line(&e.to_string(), 300)))
                    }
                    .await;
                    let _ = client
                        .simple_query("SET ROWCOUNT 0")
                        .await
                        .map_err(|e| format!("查询失败：{}", one_line(&e.to_string(), 300)))?
                        .into_results()
                        .await;
                    let rows = query_res?;
                    let (columns, mut vals) = mssql_rows_to_values(rows);
                    let truncated = vals.len() > max_rows;
                    if truncated {
                        vals.truncate(max_rows);
                    }
                    Ok::<(Vec<String>, Vec<Vec<Value>>, bool), String>((columns, vals, truncated))
                };
                let (columns, rows, truncated) = timeout(limit, fut)
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, format!("查询超时（{} 秒）", limit.as_secs())))?
                    .map_err(|e| DbError::new(DbErrorKind::Internal, e))?;
                let mut result = DbQueryResult {
                    columns,
                    row_count: rows.len(),
                    rows,
                    truncated,
                    duration_ms: started.elapsed().as_millis() as u64,
                    statement_kind: "SELECT".into(),
                    masked_columns: Vec::new(),
                };
                apply_masking(&mut result, &row.masked_columns);
                Ok(result)
            }
            _ => unreachable!(),
        }
    }

    /// Read-only query with guardrails, row limit, timeout, masking and audit.
    #[allow(clippy::too_many_arguments)]
    pub async fn query_readonly_audited(
        &self,
        row: &DataSourceRow,
        database: Option<&str>,
        sql: &str,
        max_rows: Option<u32>,
        timeout_secs: Option<u32>,
        actor: &str,
        source_ip: Option<&str>,
        extra: Value,
    ) -> Result<DbQueryResult, DbError> {
        let started = Instant::now();
        let effective = row
            .resolve_database(database)
            .map_err(|e| DbError::new(DbErrorKind::Config, e));
        let result = match &effective {
            Ok(eff) => {
                let guard = sqlguard::assess_with_disabled(sql, &self.db.disabled_sql_rules())
                    .map_err(|e| DbError::new(DbErrorKind::Config, e))
                    .and_then(|a| {
                        if a.is_read_only {
                            Ok(a)
                        } else {
                            Err(DbError::new(
                                DbErrorKind::Config,
                                format!(
                                    "query_readonly 仅允许只读查询语句（SELECT / SHOW / DESCRIBE / EXPLAIN），检测到写语句：{}",
                                    a.kind.label()
                                ),
                            ))
                        }
                    });
                match guard {
                    Ok(a) => {
                        if let Err(e) = Self::ensure_relational(row) {
                            Err(e)
                        } else {
                            let (rows_limit, limit) = self.query_limits(row, max_rows, timeout_secs);
                            match self
                                .query_readonly_inner(row, eff.as_deref(), sql, rows_limit, limit)
                                .await
                            {
                                Ok(mut r) => {
                                    r.statement_kind = a.kind.label().to_string();
                                    Ok(r)
                                }
                                Err(e) => Err(e),
                            }
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e.clone()),
        };

        // Audit record (db / query) — independent of whether execution succeeded.
        let mut detail = json!({
            "endpoint": row.endpoint_label(),
            "database": effective.as_ref().ok().cloned().flatten(),
            "db_type": row.db_type,
            "via": "mcp",
        });
        if let Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                detail[k] = v;
            }
        }
        match &result {
            Ok(r) => {
                detail["statement_kind"] = json!(r.statement_kind);
                detail["row_count"] = json!(r.row_count);
                detail["truncated"] = json!(r.truncated);
                detail["masked_columns"] = json!(r.masked_columns);
                detail["duration_ms"] = json!(r.duration_ms);
                if !r.columns.is_empty() {
                    detail["columns"] = json!(r.columns);
                }
                let ev = AuditEvent::new("db", "query", actor)
                    .level("info")
                    .status("success")
                    .source_ip(source_ip.map(str::to_string))
                    .datasource(&row.id, &row.name, &row.environment_id, &row.environment_name)
                    .command(sql)
                    .duration_ms(r.duration_ms)
                    .detail(detail);
                if let Err(e) = self.db.insert_audit(&ev) {
                    tracing::error!("failed to write DB query audit: {e}");
                }
            }
            Err(e) => {
                detail["duration_ms"] = json!(started.elapsed().as_millis() as u64);
                detail["error"] = json!(e.message);
                let ev = AuditEvent::new("db", "query", actor)
                    .level("warn")
                    .status("error")
                    .source_ip(source_ip.map(str::to_string))
                    .datasource(&row.id, &row.name, &row.environment_id, &row.environment_name)
                    .command(sql)
                    .duration_ms(started.elapsed().as_millis() as u64)
                    .detail(detail);
                if let Err(err) = self.db.insert_audit(&ev) {
                    tracing::error!("failed to write failed DB query audit: {err}");
                }
            }
        }
        result
    }

    async fn execute_write_inner(
        &self,
        row: &DataSourceRow,
        effective_db: Option<&str>,
        sql: &str,
        kind_label: &str,
        limit: Duration,
    ) -> Result<DbExecResult, DbError> {
        let started = Instant::now();
        let trimmed = trim_sql(sql).to_string();
        let affected: u64 = match row.db_type() {
            DbType::Sqlite => {
                let path = row.sqlite_path_resolved(&self.data_dir);
                let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | rusqlite::OpenFlags::SQLITE_OPEN_URI;
                timeout(
                    limit,
                    tokio::task::spawn_blocking(move || -> Result<u64, String> {
                        let conn = rusqlite::Connection::open_with_flags(&path, flags)
                            .map_err(|e| format!("打开 SQLite 文件失败：{}", one_line(&e.to_string(), 300)))?;
                        conn.busy_timeout(Duration::from_millis(3000)).ok();
                        let changed = conn
                            .execute(&trimmed, rusqlite::params![])
                            .map_err(|e| format!("执行失败：{}", one_line(&e.to_string(), 300)))?;
                        Ok(changed as u64)
                    }),
                )
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, format!("执行超时（{} 秒）", limit.as_secs())))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, format!("执行任务失败：{e}")))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, e))?
            }
            DbType::Postgres => {
                let probe = self.open_probe(row, effective_db).await?;
                let Probe::Postgres(pool) = probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                timeout(limit, sqlx::query(&trimmed).execute(&pool))
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, format!("执行超时（{} 秒）", limit.as_secs())))?
                    .map_err(|e| DbError::new(DbErrorKind::Internal, format!("执行失败：{}", one_line(&e.to_string(), 300))))?
                    .rows_affected()
            }
            DbType::MySql => {
                let probe = self.open_probe(row, effective_db).await?;
                let Probe::MySql(pool) = probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                timeout(limit, sqlx::query(&trimmed).execute(&pool))
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, format!("执行超时（{} 秒）", limit.as_secs())))?
                    .map_err(|e| DbError::new(DbErrorKind::Internal, format!("执行失败：{}", one_line(&e.to_string(), 300))))?
                    .rows_affected()
            }
            DbType::Mssql => {
                let mut probe = self.open_probe(row, effective_db).await?;
                let Probe::Mssql(client) = &mut probe else {
                    return Err(DbError::new(DbErrorKind::Internal, "内部错误：连接类型不匹配"));
                };
                let exec = timeout(limit, client.execute(&trimmed, &[]))
                    .await
                    .map_err(|_| DbError::new(DbErrorKind::Connection, format!("执行超时（{} 秒）", limit.as_secs())))?
                    .map_err(|e| DbError::new(DbErrorKind::Internal, format!("执行失败：{}", one_line(&e.to_string(), 300))))?;
                exec.total()
            }
            _ => unreachable!(),
        };
        let duration_ms = started.elapsed().as_millis() as u64;
        Ok(DbExecResult {
            statement_kind: kind_label.to_string(),
            affected_rows: affected,
            duration_ms,
            message: format!("{kind_label} 执行成功，影响 {affected} 行"),
        })
    }

    /// Audited write execution: enforces the readwrite access mode and the SQL
    /// guardrails, executes once and writes a `db / exec` audit record.
    pub async fn execute_write_audited(
        &self,
        row: &DataSourceRow,
        database: Option<&str>,
        sql: &str,
        actor: &str,
        source_ip: Option<&str>,
        extra: Value,
    ) -> Result<DbExecResult, DbError> {
        let started = Instant::now();
        let effective = row
            .resolve_database(database)
            .map_err(|e| DbError::new(DbErrorKind::Config, e));
        let result: Result<DbExecResult, DbError> = match &effective {
            Ok(eff) => match sqlguard::assess_with_disabled(sql, &self.db.disabled_sql_rules()) {
                Err(e) => Err(DbError::new(DbErrorKind::Config, e)),
                Ok(a) => {
                    if !a.is_write {
                        Err(DbError::new(
                            DbErrorKind::Config,
                            "execute_write 仅用于写入语句（INSERT / UPDATE / DELETE 及 DDL）；只读查询请使用 query_readonly",
                        ))
                    } else if let Err(e) = Self::ensure_relational(row) {
                        Err(e)
                    } else if row.mode() != DbAccessMode::Readwrite {
                        Err(DbError::new(
                            DbErrorKind::Config,
                            format!(
                                "数据源「{}」为只读模式（readonly），禁止执行写操作；请管理员在「数据库」页将其切换为读写模式",
                                row.name
                            ),
                        ))
                    } else {
                        let (_, limit) = self.query_limits(row, None, None);
                        self.execute_write_inner(row, eff.as_deref(), sql, a.kind.label(), limit)
                            .await
                    }
                }
            },
            Err(e) => Err(e.clone()),
        };

        let mut detail = json!({
            "endpoint": row.endpoint_label(),
            "database": effective.as_ref().ok().cloned().flatten(),
            "db_type": row.db_type,
            "via": "mcp",
        });
        if let Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                detail[k] = v;
            }
        }
        match &result {
            Ok(r) => {
                detail["statement_kind"] = json!(r.statement_kind);
                detail["affected_rows"] = json!(r.affected_rows);
                detail["duration_ms"] = json!(r.duration_ms);
                detail["message"] = json!(r.message);
                let ev = AuditEvent::new("db", "exec", actor)
                    .level("info")
                    .status("success")
                    .source_ip(source_ip.map(str::to_string))
                    .datasource(&row.id, &row.name, &row.environment_id, &row.environment_name)
                    .command(sql)
                    .duration_ms(r.duration_ms)
                    .detail(detail);
                if let Err(e) = self.db.insert_audit(&ev) {
                    tracing::error!("failed to write DB exec audit: {e}");
                }
            }
            Err(e) => {
                let ms = started.elapsed().as_millis() as u64;
                detail["duration_ms"] = json!(ms);
                detail["error"] = json!(e.message);
                let ev = AuditEvent::new("db", "exec", actor)
                    .level("warn")
                    .status("error")
                    .source_ip(source_ip.map(str::to_string))
                    .datasource(&row.id, &row.name, &row.environment_id, &row.environment_name)
                    .command(sql)
                    .duration_ms(ms)
                    .detail(detail);
                if let Err(err) = self.db.insert_audit(&ev) {
                    tracing::error!("failed to write failed DB exec audit: {err}");
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DataSourceRow, DbAccessMode};
    use tempfile::TempDir;

    fn sqlite_row(id: &str, env_id: &str, path: &str) -> DataSourceRow {
        DataSourceRow {
            id: id.into(),
            environment_id: env_id.into(),
            environment_name: "dev".into(),
            name: "local-sqlite".into(),
            db_type: "sqlite".into(),
            host: String::new(),
            port: 0,
            database_name: String::new(),
            username: String::new(),
            password_enc: None,
            sqlite_path: path.into(),
            extra_options: "{}".into(),
            mode: DbAccessMode::Readonly.as_str().into(),
            max_rows: 100,
            timeout_seconds: 15,
            connect_timeout_secs: 5,
            keepalive_enabled: true,
            keepalive_interval_secs: 5,
            keepalive_max_missed: 2,
            allowed_databases: vec![],
            masked_columns: vec![],
            enabled: true,
            description: None,
            created_at: "2026-01-01T00:00:00.000Z".into(),
            updated_at: "2026-01-01T00:00:00.000Z".into(),
        }
    }

    fn make_file(dir: &TempDir) -> String {
        let p = dir.path().join("sample.sqlite");
        let conn = rusqlite::Connection::open(&p).unwrap();
        conn.execute_batch("CREATE TABLE t(id INTEGER); INSERT INTO t VALUES (1);")
            .unwrap();
        p.to_string_lossy().to_string()
    }

    async fn wait_state(manager: &Arc<DbSourceManager>, row: &DataSourceRow, want: &str) -> DataSourceRuntime {
        for _ in 0..60 {
            let rt = manager.runtime(row);
            if rt.state == want {
                return rt;
            }
            sleep(Duration::from_millis(50)).await;
        }
        manager.runtime(row)
    }

    #[tokio::test]
    async fn sqlite_datasource_connects_and_keeps_alive() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("gateway");
        std::fs::create_dir_all(&data_dir).unwrap();
        let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
        let db = Db::open(&data_dir.join("gateway.db")).unwrap();
        let env = db.create_environment("dev", None).unwrap();
        let row = sqlite_row("ds-1", &env.id, &make_file(&dir));
        db.insert_datasource(&row).unwrap();
        let manager = DbSourceManager::new(db.clone(), crypto, data_dir.clone());

        manager.on_source_created(&row).await;
        let rt = wait_state(&manager, &row, "online").await;
        assert_eq!(rt.state, "online");
        assert!(rt.last_keepalive_at.is_some());
        assert!(rt.last_latency_ms.is_some());

        // Deleting the data row and disconnecting stops the supervisor and marks disconnected.
        manager.disconnect_source(&row.id, "admin", None).await.unwrap();
        let rt = manager.runtime(&row);
        assert_eq!(rt.state, "disconnected");

        // Keepalive must not reconnect after a manual disconnect.
        sleep(Duration::from_millis(200)).await;
        assert_eq!(manager.runtime(&row).state, "disconnected");

        // Editing connection settings while paused must not auto-reconnect either.
        let mut edited = row.clone();
        edited.host = "changed.example".into();
        assert!(manager.on_source_updated(&row, &edited, "admin").await);
        sleep(Duration::from_millis(150)).await;
        assert_eq!(manager.runtime(&row).state, "disconnected");

        // Manual reconnect works after disconnect and clears the pause.
        manager.connect_source(&row.id, true, "admin", Some("127.0.0.1")).await.unwrap();
        assert_eq!(manager.runtime(&row).state, "online");

        // Audit trail records connect/disconnect events with the datasource target.
        let page = db
            .query_audit(&crate::audit::AuditFilter {
                category: Some("db".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(page.items.iter().any(|l| l.action == "connect" && l.datasource_name.as_deref() == Some("local-sqlite")));
        assert!(page.items.iter().any(|l| l.action == "disconnect"));
        manager.shutdown().await;
    }

    #[test]
    fn connection_fingerprint_ignores_metadata_fields() {
        let old = sqlite_row("ds-x", "env-x", "/tmp/a.sqlite");
        let mut new = old.clone();
        new.name = "renamed".into();
        new.mode = DbAccessMode::Readwrite.as_str().into();
        new.max_rows = 500;
        new.timeout_seconds = 30;
        new.connect_timeout_secs = 15;
        new.keepalive_interval_secs = 20;
        new.keepalive_max_missed = 5;
        new.allowed_databases = vec!["app".into()];
        new.masked_columns = vec!["users.phone".into()];
        new.description = Some("updated".into());
        new.updated_at = "2026-01-02T00:00:00.000Z".into();
        assert!(!source_connection_changed(&old, &new));

        for mutate in [
            (|r: &mut DataSourceRow| r.db_type = "postgres".into()) as fn(&mut DataSourceRow),
            |r: &mut DataSourceRow| r.host = "10.0.0.5".into(),
            |r: &mut DataSourceRow| r.port = 5432,
            |r: &mut DataSourceRow| r.database_name = "app".into(),
            |r: &mut DataSourceRow| r.username = "svc".into(),
            |r: &mut DataSourceRow| r.password_enc = Some("enc-new".into()),
            |r: &mut DataSourceRow| r.sqlite_path = "/tmp/b.sqlite".into(),
            |r: &mut DataSourceRow| r.extra_options = "{\"sslmode\":\"require\"}".into(),
        ] {
            let mut changed = new.clone();
            mutate(&mut changed);
            assert!(source_connection_changed(&new, &changed));
        }
    }

    #[tokio::test]
    async fn metadata_update_keeps_existing_connection() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("gateway");
        std::fs::create_dir_all(&data_dir).unwrap();
        let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
        let db = Db::open(&data_dir.join("gateway.db")).unwrap();
        let env = db.create_environment("dev", None).unwrap();
        let row = sqlite_row("ds-keep", &env.id, &make_file(&dir));
        db.insert_datasource(&row).unwrap();
        let manager = DbSourceManager::new(db.clone(), crypto, data_dir.clone());
        manager.on_source_created(&row).await;
        let before = wait_state(&manager, &row, "online").await;
        assert_eq!(before.state, "online");
        assert!(before.connected_at.is_some());

        // Non-connection fields: keep the live connection untouched.
        let mut meta = row.clone();
        meta.name = "renamed".into();
        meta.max_rows = 500;
        meta.mode = DbAccessMode::Readwrite.as_str().into();
        meta.description = Some("basic info only".into());
        db.update_datasource(&meta).unwrap();
        assert!(!manager.on_source_updated(&row, &meta, "admin").await);
        let after = manager.runtime(&meta);
        assert_eq!(after.state, "online");
        assert_eq!(after.connected_at, before.connected_at);

        // Connection field changed: pool is reset/reconnected.
        let mut changed = meta.clone();
        changed.sqlite_path = dir.path().join("another.sqlite").to_string_lossy().to_string();
        db.update_datasource(&changed).unwrap();
        assert!(manager.on_source_updated(&meta, &changed, "admin").await);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn sqlite_test_source_reports_missing_file() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("gateway");
        std::fs::create_dir_all(&data_dir).unwrap();
        let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
        let db = Db::open(&data_dir.join("gateway.db")).unwrap();
        let env = db.create_environment("dev", None).unwrap();
        let row = sqlite_row("ds-missing", &env.id, "/definitely/not/here.sqlite");
        let manager = DbSourceManager::new(db, crypto, data_dir);
        let err = manager.test_source(&row, "admin", None, false).await.unwrap_err();
        assert_eq!(err.kind, DbErrorKind::Connection);
        assert!(err.message.contains("不存在"));
    }

    #[tokio::test]
    async fn test_source_succeeds_for_existing_sqlite_file() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("gateway");
        std::fs::create_dir_all(&data_dir).unwrap();
        let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
        let db = Db::open(&data_dir.join("gateway.db")).unwrap();
        let env = db.create_environment("dev", None).unwrap();
        let row = sqlite_row("ds-2", &env.id, &make_file(&dir));
        let manager = DbSourceManager::new(db, crypto, data_dir);
        let res = manager.test_source(&row, "admin", None, true).await.unwrap();
        assert!(res.ok);
        assert_eq!(res.message, "连接成功");
    }
}

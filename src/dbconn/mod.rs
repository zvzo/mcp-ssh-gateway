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

use crate::audit::AuditEvent;
use crate::crypto::Crypto;
use crate::db::format_iso;
use crate::db::Db;
use crate::models::DataSourceRow;
use crate::models::DataSourceRuntime;
use crate::models::DbType;
use chrono::DateTime;
use chrono::Utc;
use parking_lot::RwLock;
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::sleep;
use tokio::time::timeout;
use tokio::time::Instant;
use tokio_util::compat::TokioAsyncWriteCompatExt;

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

fn mongodb_uri(
    row: &DataSourceRow,
    password: Option<&str>,
    database: &str,
    connect_secs: u64,
    auth_source: Option<&str>,
) -> String {
    let mut uri = String::from("mongodb://");
    if !row.username.is_empty() || password.is_some() {
        uri.push_str(&percent_encode(&row.username));
        uri.push(':');
        uri.push_str(&percent_encode(password.unwrap_or("")));
        uri.push('@');
    }
    uri.push_str(&format!("{}:{}", row.host, row.port));
    uri.push('/');
    if !database.is_empty() {
        uri.push_str(&percent_encode(database));
    }
    uri.push_str(&format!(
        "?connectTimeoutMS={}&serverSelectionTimeoutMS={}&appName=ssh-mcp-gateway",
        connect_secs * 1000,
        connect_secs * 1000
    ));
    let effective_auth_source = auth_source.or(if !row.username.is_empty() && database.is_empty() {
        Some("admin")
    } else {
        None
    });
    if let Some(src) = effective_auth_source {
        uri.push_str("&authSource=");
        uri.push_str(&percent_encode(src));
    }
    uri
}

fn is_mongodb_auth_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("authentication failed")
        || lower.contains("authenticationfailed")
        || lower.contains("scram failure")
}

async fn mongodb_connect(
    row: &DataSourceRow,
    password: Option<&str>,
    database: &str,
    connect_secs: u64,
    auth_source: Option<&str>,
) -> Result<mongodb::Client, String> {
    let t = Duration::from_secs(connect_secs);
    let uri = mongodb_uri(row, password, database, connect_secs, auth_source);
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
    Ok(client)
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
                let pool = timeout(
                    t,
                    sqlx::postgres::PgPoolOptions::new()
                        .max_connections(1)
                        .min_connections(1)
                        .acquire_timeout(t)
                        .connect_with(opts),
                )
                .await
                .map_err(|_| format!("连接 PostgreSQL 超时（{connect_secs} 秒）"))?
                .map_err(|e| format!("连接 PostgreSQL 失败：{}", one_line(&e.to_string(), 300)))?;
                timeout(t, sqlx::query("SELECT 1").execute(&pool))
                    .await
                    .map_err(|_| "PostgreSQL 探测超时".to_string())?
                    .map_err(|e| {
                        format!("PostgreSQL 探测失败：{}", one_line(&e.to_string(), 300))
                    })?;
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
                    .ssl_mode(sqlx::mysql::MySqlSslMode::Preferred)
                    // MySQL-compatible engines such as Apache Doris / StarRocks
                    // reject sqlx's default init statements:
                    // `SET sql_mode=(SELECT CONCAT(@@sql_mode, ...))`
                    // (`Set statement does't support non-constant expr`) and
                    // `SET NAMES ... COLLATE ...` is not always accepted.
                    // Disable all connection-init SETs so the session keeps
                    // the server's default time zone (consistent with LAN
                    // clients and other tools) and utf8mb4 is negotiated via
                    // the handshake collation instead.
                    .pipes_as_concat(false)
                    .no_engine_substitution(false)
                    .charset("utf8mb4")
                    .collation("utf8mb4_general_ci")
                    .set_names(false)
                    .timezone(None);
                if !database.is_empty() {
                    opts = opts.database(database);
                }
                if let Some(pw) = password {
                    opts = opts.password(pw);
                }
                let pool = timeout(
                    t,
                    sqlx::mysql::MySqlPoolOptions::new()
                        .max_connections(1)
                        .min_connections(1)
                        .acquire_timeout(t)
                        .connect_with(opts),
                )
                .await
                .map_err(|_| format!("连接 MySQL 超时（{connect_secs} 秒）"))?
                .map_err(|e| format!("连接 MySQL 失败：{}", one_line(&e.to_string(), 300)))?;
                // Use the text protocol (`raw_sql` -> COM_QUERY) instead of
                // prepared statements: MySQL-compatible engines such as
                // Apache Doris return a shorter PrepareOk packet that sqlx
                // rejects (`PrepareOk expected 12 bytes but got 10 bytes`).
                timeout(t, sqlx::raw_sql("SELECT 1").execute(&pool))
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
                    .map_err(|e| format!("SQL Server 探测失败：{}", one_line(&e.to_string(), 300)))?
                    .into_first_result()
                    .await
                    .map_err(|e| {
                        format!("SQL Server 探测失败：{}", one_line(&e.to_string(), 300))
                    })?;
                Ok(Probe::Mssql(Box::new(client)))
            }
            DbType::Mongodb => {
                let database = override_db.unwrap_or(if row.database_name.is_empty() {
                    ""
                } else {
                    row.database_name.as_str()
                });
                // A username stored outside the default database (for example
                // `root` created in `admin`) fails SCRAM when the URI carries a
                // database path, because the driver then defaults authSource to
                // that database. Try the implicit auth source first (keeps
                // database-local users working) and fall back to `admin` on an
                // authentication failure.
                let client = match mongodb_connect(row, password, database, connect_secs, None).await
                {
                    Ok(c) => c,
                    Err(err)
                        if !row.username.is_empty()
                            && !database.is_empty()
                            && is_mongodb_auth_error(&err) =>
                    {
                        match mongodb_connect(
                            row,
                            password,
                            database,
                            connect_secs,
                            Some("admin"),
                        )
                        .await
                        {
                            Ok(c) => c,
                            Err(_) => return Err(err),
                        }
                    }
                    Err(err) => return Err(err),
                };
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
                let client = redis::Client::open(uri).map_err(|e| {
                    format!("Redis 连接参数无效：{}", one_line(&e.to_string(), 300))
                })?;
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
                timeout(limit, sqlx::raw_sql("SELECT 1").execute(&*pool))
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
                    .map_err(|e| format!("SQL Server 探测失败：{}", one_line(&e.to_string(), 300)))?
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
    /// Serializes on-demand upstream login per datasource so concurrent LAN /
    /// MCP requests for the same database never spend duplicate credentials.
    pool_connect: AsyncMutex<()>,
    pub(super) wire_pools: Arc<wire::WirePoolSet>,
    pub(super) lan: lan_proxy::LanSlot,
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
            pool_connect: AsyncMutex::new(()),
            wire_pools: Arc::new(wire::WirePoolSet::new()),
            lan: lan_proxy::LanSlot::new(),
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

    #[allow(clippy::too_many_arguments)]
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
            .datasource(
                &row.id,
                &row.name,
                &row.environment_id,
                &row.environment_name,
            )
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
            conn.lan.stop().await;
            conn.wire_pools.clear().await;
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
            conn.lan.stop().await;
            conn.wire_pools.clear().await;
            if let Some(task) = conn.supervisor.lock().await.take() {
                task.abort();
            }
        }
    }

    /// Resolve, authorize and return the persistent upstream pool for a single
    /// `(datasource, database)` pair. Logs in at most once per database and
    /// reuses the live session afterwards, so one-time upstream credentials are
    /// never spent on repeated database switches.
    pub(super) async fn wire_pool_for_database(
        &self,
        row: &DataSourceRow,
        requested: Option<&str>,
    ) -> Result<Arc<wire::WirePool>, DbError> {
        if !row.db_type().supports_lan_gateway() {
            return Err(DbError::new(
                DbErrorKind::Config,
                "该类型不支持持久化线协议会话",
            ));
        }
        let db_key = row
            .resolve_database(requested)
            .map_err(|e| DbError::new(DbErrorKind::Config, e))?
            .unwrap_or_default();
        let conn = self.entry(&row.id);
        if !row.enabled
            || conn.removed.load(Ordering::SeqCst)
            || conn.manual_disconnect.load(Ordering::SeqCst)
        {
            return Err(DbError::new(
                DbErrorKind::Disabled,
                "数据源未连接或已停用",
            ));
        }
        if let Some(pool) = conn.wire_pools.get(&db_key) {
            if pool.live_count() > 0 {
                return Ok(pool);
            }
        }
        let _connect_guard = conn.pool_connect.lock().await;
        if let Some(pool) = conn.wire_pools.get(&db_key) {
            if pool.live_count() > 0 {
                return Ok(pool);
            }
        }
        let password = self
            .decrypt_password(row)
            .map_err(|e| DbError::new(DbErrorKind::Config, e))?;
        let t = Duration::from_secs(row.connect_timeout_secs.clamp(1, 60) as u64 + 2);
        let session = timeout(
            t,
            wire::WireSession::connect_to(row, password.as_deref(), Some(&db_key)),
        )
        .await
        .map_err(|_| DbError::new(DbErrorKind::Connection, "连接数据库超时"))?
        .map_err(|e| DbError::new(DbErrorKind::Connection, e))?;
        let pool = conn.wire_pools.get_or_create(&db_key);
        pool.push_fresh(session).await;
        let default_key = row
            .resolve_database(None)
            .unwrap_or_default()
            .unwrap_or_default();
        if db_key == default_key {
            let target = row.lan_pool_size.clamp(1, 16) as usize;
            for _ in 1..target {
                if conn.manual_disconnect.load(Ordering::SeqCst)
                    || self.shutdown.load(Ordering::SeqCst)
                {
                    break;
                }
                match timeout(
                    t,
                    wire::WireSession::connect_to(row, password.as_deref(), Some(&db_key)),
                )
                .await
                {
                    Ok(Ok(s)) => pool.push_fresh(s).await,
                    _ => break,
                }
            }
        }
        conn.set_rt(|r| {
            r.state = "online";
            r.connected_at = Some(Utc::now());
            r.last_keepalive_at = Some(Utc::now());
            r.last_error = None;
            r.keepalive_failures = 0;
        });
        self.audit(
            row,
            "connect",
            "info",
            "success",
            "system",
            None,
            json!({
                "trigger": "ondemand",
                "database": db_key,
                "endpoint": row.endpoint_label(),
                "db_type": row.db_type,
                "pool_live": pool.live_count(),
            }),
        );
        Ok(pool)
    }

    /// Borrow a persistent wire session for MCP SQL tools for `target_db`.
    /// Returns `None` only for datasource types without persistent wire
    /// sessions (so callers can use their native probe).
    pub(super) async fn try_acquire_wire_for_sql(
        &self,
        row: &DataSourceRow,
        target_db: Option<&str>,
    ) -> Option<Result<wire::PooledWire, DbError>> {
        if !row.db_type().supports_lan_gateway() {
            return None;
        }
        let pool = match self.wire_pool_for_database(row, target_db).await {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        // A LAN client that keeps prepared statements open pins one upstream
        // session for the lifetime of its connection. Do not block MCP SQL for
        // the full query timeout (or fail) when every pooled session is pinned:
        // wait briefly, then fall back to the ephemeral probe path, which opens
        // its own connection.
        let wait = Duration::from_secs(row.timeout_seconds.clamp(5, 60) as u64)
            .min(Duration::from_millis(800));
        match pool.acquire(wait).await {
            Ok(g) => Some(Ok(g)),
            Err(e) if e.contains("连接池正忙") => None,
            Err(e) => Some(Err(DbError::new(DbErrorKind::Connection, e))),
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

        let rt = self
            .wait_settled(&conn, Duration::from_secs(timeout_secs + 3))
            .await;
        if rt.state == "online" {
            let latency = rt.last_latency_ms.unwrap_or(0);
            self.audit(
                &row,
                if force_reconnect {
                    "reconnect"
                } else {
                    "connect"
                },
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
            if force_reconnect {
                "reconnect"
            } else {
                "connect"
            },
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
            r.state = if row.enabled {
                "disconnected"
            } else {
                "disabled"
            };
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
        // When testing the already-saved configuration of an online datasource,
        // probe the kept-alive session instead of spending another one-time
        // upstream credential on a fresh login.
        let saved_config_matches = self
            .db
            .get_datasource(&row.id)
            .ok()
            .flatten()
            .map(|saved| !source_connection_changed(&saved, row))
            .unwrap_or(false);
        if saved_config_matches && row.db_type().supports_lan_gateway() {
            if let Some(borrowed) = self.try_acquire_wire_for_sql(row, None).await {
                let mut guard = borrowed?;
                let res = timeout(
                    Duration::from_secs(connect_secs + 5),
                    guard.as_mut().ping(Duration::from_secs(connect_secs)),
                )
                .await;
                let ok = matches!(res, Ok(Ok(_)));
                if guard.as_ref().is_broken() {
                    guard.discard();
                } else {
                    guard.return_clean().await;
                }
                let latency_ms = started.elapsed().as_millis() as u64;
                if write_audit {
                    self.audit(
                        row,
                        "test",
                        if ok { "info" } else { "warn" },
                        if ok { "success" } else { "error" },
                        actor,
                        source_ip,
                        json!({
                            "latency_ms": latency_ms,
                            "endpoint": row.endpoint_label(),
                            "db_type": row.db_type,
                            "via": "keepalive_session",
                        }),
                    );
                }
                return if ok {
                    Ok(DbTestResult {
                        ok: true,
                        latency_ms,
                        message: "保活连接探测成功".into(),
                    })
                } else {
                    Err(DbError::new(
                        DbErrorKind::Connection,
                        "保活连接探测失败，请检查上游数据库状态或重新连接",
                    ))
                };
            }
        }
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

            let uses_wire_pool = row.db_type().supports_lan_gateway();

            if conn.manual_disconnect.load(Ordering::SeqCst) {
                conn.desired.store(false, Ordering::SeqCst);
            }
            if !conn.desired.load(Ordering::SeqCst) {
                let want = if row.enabled {
                    "disconnected"
                } else {
                    "disabled"
                };
                let had_live = probe.take().is_some() || conn.wire_pools.live_count() > 0;
                conn.wire_pools.clear().await;
                if had_live {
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
                conn.wire_pools.clear().await;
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
                conn.wire_pools.clear().await;
            }

            let needs_connect = if uses_wire_pool {
                conn.wire_pools.live_count() == 0
            } else {
                probe.is_none()
            };

            if needs_connect {
                probe = None;
                conn.wire_pools.clear().await;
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
                if uses_wire_pool {
                    let password_res = self.decrypt_password(&row);
                    let attempt = match password_res {
                        Ok(password) => {
                            let res = timeout(
                                Duration::from_secs(
                                    row.connect_timeout_secs.clamp(1, 60) as u64 + 2,
                                ),
                                wire::WireSession::connect(&row, password.as_deref()),
                            )
                            .await
                            .unwrap_or_else(|_| Err("连接数据库超时".to_string()));
                            match res {
                                Ok(first_sess) => Ok((first_sess, password)),
                                Err(e) => Err(e),
                            }
                        }
                        Err(e) => Err(e),
                    };
                    match attempt {
                        Ok((first_sess, password)) => {
                            if conn.manual_disconnect.load(Ordering::SeqCst) {
                                drop(first_sess);
                                conn.desired.store(false, Ordering::SeqCst);
                                let want = if row.enabled {
                                    "disconnected"
                                } else {
                                    "disabled"
                                };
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
                            let default_key = row
                                .resolve_database(None)
                                .unwrap_or_default()
                                .unwrap_or_default();
                            let default_pool = conn.wire_pools.get_or_create(&default_key);
                            default_pool.push_fresh(first_sess).await;
                            // Best-effort pre-warm extra slots when pool_size > 1;
                            // if upstream uses a strict 1-login credential, keep slot #1 alive.
                            let target_pool = row.lan_pool_size.clamp(1, 16) as usize;
                            for _ in 1..target_pool {
                                if conn.manual_disconnect.load(Ordering::SeqCst)
                                    || self.shutdown.load(Ordering::SeqCst)
                                {
                                    break;
                                }
                                let extra = timeout(
                                    Duration::from_secs(
                                        row.connect_timeout_secs.clamp(1, 60) as u64 + 2,
                                    ),
                                    wire::WireSession::connect(&row, password.as_deref()),
                                )
                                .await;
                                match extra {
                                    Ok(Ok(s)) => default_pool.push_fresh(s).await,
                                    _ => break,
                                }
                            }
                            let latency =
                                started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                            let trigger = if ever_connected { "reconnect" } else { "auto" };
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
                                        "pool_live": conn.wire_pools.live_count(),
                                    }),
                                );
                            }
                        }
                        Err(message) => {
                            if conn.manual_disconnect.load(Ordering::SeqCst) {
                                conn.desired.store(false, Ordering::SeqCst);
                                let want = if row.enabled {
                                    "disconnected"
                                } else {
                                    "disabled"
                                };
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
                } else {
                    let attempt = match self.decrypt_password(&row) {
                        Ok(password) => timeout(
                            Duration::from_secs(row.connect_timeout_secs.clamp(1, 60) as u64 + 2),
                            Probe::connect(&row, password.as_deref(), &self.data_dir),
                        )
                        .await
                        .unwrap_or_else(|_| Err("连接数据库超时".to_string())),
                        Err(e) => Err(e),
                    };
                    match attempt {
                        Ok(p) => {
                            if conn.manual_disconnect.load(Ordering::SeqCst) {
                                drop(p);
                                conn.desired.store(false, Ordering::SeqCst);
                                let want = if row.enabled {
                                    "disconnected"
                                } else {
                                    "disabled"
                                };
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
                            let latency =
                                started.elapsed().as_millis().min(u32::MAX as u128) as u32;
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
                                let want = if row.enabled {
                                    "disconnected"
                                } else {
                                    "disabled"
                                };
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

            let ping_timeout =
                Duration::from_secs((row.keepalive_interval_secs as u64).clamp(3, 15));
            let res: Result<Result<u32, String>, ()> = if uses_wire_pool {
                let keys = conn.wire_pools.keys();
                if keys.is_empty() {
                    Ok(Err("持久化连接已断开".to_string()))
                } else {
                    let mut max_latency = 0u32;
                    let mut error: Option<String> = None;
                    let mut timed_out = false;
                    let mut busy_only = true;
                    for db in keys {
                        let Some(pool) = conn.wire_pools.get(&db) else {
                            continue;
                        };
                        if pool.live_count() == 0 {
                            conn.wire_pools.remove(&db).await;
                            error = Some(format!("数据库 {db} 的持久化连接已断开"));
                            continue;
                        }
                        let Some(mut guard) = pool.try_acquire().await else {
                            // This database's sessions are busy serving LAN / MCP;
                            // active traffic keeps the upstream socket alive.
                            continue;
                        };
                        busy_only = false;
                        match timeout(ping_timeout, guard.as_mut().ping(Duration::from_secs(10)))
                            .await
                        {
                            Ok(Ok(lat)) => {
                                guard.return_clean().await;
                                max_latency = max_latency.max(lat);
                            }
                            Ok(Err(e)) => {
                                guard.discard();
                                error = Some(e);
                            }
                            Err(_) => {
                                guard.discard();
                                timed_out = true;
                            }
                        }
                    }
                    if busy_only && error.is_none() {
                        conn.set_rt(|r| {
                            r.state = "online";
                            r.keepalive_failures = 0;
                            r.last_keepalive_at = Some(Utc::now());
                            r.last_error = None;
                        });
                        continue;
                    }
                    if timed_out {
                        Err(())
                    } else if let Some(e) = error {
                        Ok(Err(e))
                    } else {
                        Ok(Ok(max_latency))
                    }
                }
            } else {
                let Some(p) = probe.as_mut() else { continue };
                timeout(ping_timeout, p.ping(Duration::from_secs(10)))
                    .await
                    .map_err(|_| ())
            };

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
                if failures >= row.keepalive_max_missed || (uses_wire_pool && conn.wire_pools.live_count() == 0) {
                    probe = None;
                    conn.wire_pools.clear().await;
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
        conn.wire_pools.clear().await;
        tracing::debug!("datasource supervisor stopped");
    }
}

mod lan_guard;
mod lan_proxy;
mod mysql_wire;
mod pg_wire;
mod redis_wire;
mod sql;
mod wire;

#[cfg(test)]
mod tests;

//! Database datasource configuration, runtime state and query results.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::host::validate_identifier;

// ---------------------------------------------------------------------------
// Database datasources (phase 1: config, connectivity and keepalive only)
// ---------------------------------------------------------------------------

pub const DEFAULT_DB_KEEPALIVE_INTERVAL_SECS: u32 = 30;
pub const DEFAULT_DB_KEEPALIVE_MAX_MISSED: u32 = 3;
pub const DEFAULT_DB_CONNECT_TIMEOUT_SECS: u32 = 10;
pub const DEFAULT_DB_QUERY_TIMEOUT_SECS: u32 = 15;
pub const DEFAULT_DB_MAX_ROWS: u32 = 100;
pub const DEFAULT_DB_LAN_POOL_SIZE: u32 = 1;
pub const MAX_DB_LAN_POOL_SIZE: u32 = 16;
pub const MAX_DATA_SOURCES: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DbType {
    #[serde(rename = "postgres")]
    Postgres,
    #[serde(rename = "mysql")]
    MySql,
    #[serde(rename = "sqlite")]
    Sqlite,
    #[serde(rename = "mssql")]
    Mssql,
    #[serde(rename = "mongodb")]
    Mongodb,
    #[serde(rename = "redis")]
    Redis,
}

impl DbType {
    pub fn as_str(self) -> &'static str {
        match self {
            DbType::Postgres => "postgres",
            DbType::MySql => "mysql",
            DbType::Sqlite => "sqlite",
            DbType::Mssql => "mssql",
            DbType::Mongodb => "mongodb",
            DbType::Redis => "redis",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" => Ok(DbType::Postgres),
            "mysql" | "mariadb" => Ok(DbType::MySql),
            "sqlite" | "sqlite3" => Ok(DbType::Sqlite),
            "mssql" | "sqlserver" => Ok(DbType::Mssql),
            "mongodb" | "mongo" => Ok(DbType::Mongodb),
            "redis" => Ok(DbType::Redis),
            other => Err(format!("不支持的数据库类型：{other}")),
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            DbType::Postgres => 5432,
            DbType::MySql => 3306,
            DbType::Sqlite => 0,
            DbType::Mssql => 1433,
            DbType::Mongodb => 27017,
            DbType::Redis => 6379,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DbType::Postgres => "PostgreSQL",
            DbType::MySql => "MySQL / MariaDB",
            DbType::Sqlite => "SQLite",
            DbType::Mssql => "SQL Server",
            DbType::Mongodb => "MongoDB",
            DbType::Redis => "Redis",
        }
    }

    pub fn supports_lan_gateway(self) -> bool {
        matches!(self, DbType::Postgres | DbType::MySql | DbType::Redis)
    }

    pub fn default_lan_port(self) -> u16 {
        match self {
            DbType::Postgres => 15432,
            DbType::MySql => 13306,
            DbType::Redis => 16379,
            _ => 0,
        }
    }
}

/// LAN direct-connect IP control mode for a datasource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbLanIpMode {
    Inherit,
    All,
    Whitelist,
    Blacklist,
}

impl DbLanIpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::All => "all",
            Self::Whitelist => "whitelist",
            Self::Blacklist => "blacklist",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "inherit" => Ok(Self::Inherit),
            "all" => Ok(Self::All),
            "whitelist" => Ok(Self::Whitelist),
            "blacklist" => Ok(Self::Blacklist),
            other => Err(format!(
                "不支持的局域网 IP 访问模式：{other}（可选 inherit / all / whitelist / blacklist）"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbAccessMode {
    Readonly,
    Readwrite,
}

impl DbAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DbAccessMode::Readonly => "readonly",
            DbAccessMode::Readwrite => "readwrite",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "readonly" | "read_only" => Ok(DbAccessMode::Readonly),
            "readwrite" | "read_write" => Ok(DbAccessMode::Readwrite),
            other => Err(format!(
                "不支持的访问模式：{other}（可选 readonly / readwrite）"
            )),
        }
    }
}

/// Raw datasource payload accepted by the admin API.
#[derive(Debug, Clone, Deserialize)]
pub struct DataSourceInput {
    pub environment_id: String,
    pub name: String,
    pub db_type: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub database_name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub sqlite_path: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub max_rows: Option<u32>,
    #[serde(default)]
    pub timeout_seconds: Option<u32>,
    #[serde(default)]
    pub connect_timeout_secs: Option<u32>,
    #[serde(default)]
    pub keepalive_enabled: Option<bool>,
    #[serde(default)]
    pub keepalive_interval_secs: Option<u32>,
    #[serde(default)]
    pub keepalive_max_missed: Option<u32>,
    #[serde(default)]
    pub allowed_databases: Option<Vec<String>>,
    #[serde(default)]
    pub masked_columns: Option<Vec<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub lan_enabled: Option<bool>,
    #[serde(default)]
    pub lan_port: Option<u16>,
    #[serde(default)]
    pub lan_username: Option<String>,
    #[serde(default)]
    pub lan_password: Option<String>,
    #[serde(default)]
    pub lan_pool_size: Option<u32>,
    #[serde(default)]
    pub lan_access_mode: Option<String>,
    #[serde(default)]
    pub lan_ip_mode: Option<String>,
    #[serde(default)]
    pub lan_whitelist: Option<Vec<String>>,
}

/// Validated datasource payload with concrete defaults.
#[derive(Debug, Clone)]
pub struct ValidatedDataSourceInput {
    pub environment_id: String,
    pub name: String,
    pub db_type: DbType,
    pub host: String,
    pub port: u16,
    pub database_name: String,
    pub username: String,
    pub password: Option<String>,
    pub sqlite_path: String,
    pub mode: DbAccessMode,
    pub max_rows: u32,
    pub timeout_seconds: u32,
    pub connect_timeout_secs: u32,
    pub keepalive_enabled: bool,
    pub keepalive_interval_secs: u32,
    pub keepalive_max_missed: u32,
    pub allowed_databases: Vec<String>,
    pub masked_columns: Vec<String>,
    pub enabled: bool,
    pub description: Option<String>,
    pub lan_enabled: bool,
    pub lan_port: u16,
    pub lan_username: String,
    pub lan_password: Option<String>,
    pub lan_pool_size: u32,
    pub lan_access_mode: DbAccessMode,
    pub lan_ip_mode: DbLanIpMode,
    pub lan_whitelist: Vec<String>,
}

fn clean_string_list(
    values: &[String],
    label: &str,
    max_items: usize,
) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in values {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        if item.chars().count() > 128 {
            return Err(format!("{label}中的单项不能超过 128 个字符"));
        }
        if item.chars().any(|c| c.is_control()) {
            return Err(format!("{label}不能包含控制字符"));
        }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(item)) {
            out.push(item.to_string());
        }
        if out.len() > max_items {
            return Err(format!("{label}最多 {max_items} 项"));
        }
    }
    Ok(out)
}

impl DataSourceInput {
    pub fn validate(&self) -> Result<ValidatedDataSourceInput, String> {
        let environment_id = self.environment_id.trim().to_string();
        if environment_id.is_empty() {
            return Err("必须选择所属环境".into());
        }
        let name = validate_identifier(&self.name, "数据源名称", 64)?;
        let db_type = DbType::parse(&self.db_type)?;

        let mut host = self.host.clone().unwrap_or_default().trim().to_string();
        let mut username = self.username.clone().unwrap_or_default().trim().to_string();
        let mut sqlite_path = self
            .sqlite_path
            .clone()
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut port = self.port.unwrap_or(0);

        match db_type {
            DbType::Sqlite => {
                if sqlite_path.is_empty() {
                    return Err("SQLite 数据源必须填写数据库文件路径".into());
                }
                if sqlite_path.chars().count() > 1024 {
                    return Err("SQLite 文件路径过长".into());
                }
                if sqlite_path.chars().any(|c| c.is_control()) {
                    return Err("SQLite 文件路径不能包含控制字符".into());
                }
                host.clear();
                username.clear();
                port = 0;
            }
            _ => {
                if host.is_empty() {
                    return Err("数据库主机地址不能为空".into());
                }
                if host.len() > 253
                    || host
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace() || c == '/')
                {
                    return Err("数据库主机地址格式不合法".into());
                }
                sqlite_path.clear();
                if port == 0 {
                    port = db_type.default_port();
                }
                if username.chars().count() > 128
                    || username
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err("数据库用户名格式不合法".into());
                }
                if matches!(db_type, DbType::Postgres | DbType::MySql | DbType::Mssql)
                    && username.is_empty()
                {
                    return Err("该数据库类型必须填写用户名".into());
                }
            }
        }

        let database_name = self
            .database_name
            .clone()
            .unwrap_or_default()
            .trim()
            .to_string();
        if database_name.chars().count() > 128 {
            return Err("默认数据库名不能超过 128 个字符".into());
        }
        if database_name.chars().any(|c| c.is_control()) {
            return Err("默认数据库名不能包含控制字符".into());
        }

        let password = self
            .password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(pw) = &password {
            if pw.chars().count() > 512 {
                return Err("数据库密码过长".into());
            }
        }

        let mode = DbAccessMode::parse(self.mode.as_deref().unwrap_or("readonly"))?;

        let max_rows = self.max_rows.unwrap_or(DEFAULT_DB_MAX_ROWS);
        if !(1..=10_000).contains(&max_rows) {
            return Err("最大返回行数必须在 1-10000 之间".into());
        }
        let timeout_seconds = self
            .timeout_seconds
            .unwrap_or(DEFAULT_DB_QUERY_TIMEOUT_SECS);
        if !(1..=300).contains(&timeout_seconds) {
            return Err("查询超时必须在 1-300 秒之间".into());
        }
        let connect_timeout_secs = self
            .connect_timeout_secs
            .unwrap_or(DEFAULT_DB_CONNECT_TIMEOUT_SECS);
        if !(1..=60).contains(&connect_timeout_secs) {
            return Err("连接超时必须在 1-60 秒之间".into());
        }
        let keepalive_interval_secs = self
            .keepalive_interval_secs
            .unwrap_or(DEFAULT_DB_KEEPALIVE_INTERVAL_SECS);
        if !(5..=600).contains(&keepalive_interval_secs) {
            return Err("保活间隔必须在 5-600 秒之间".into());
        }
        let keepalive_max_missed = self
            .keepalive_max_missed
            .unwrap_or(DEFAULT_DB_KEEPALIVE_MAX_MISSED);
        if !(1..=10).contains(&keepalive_max_missed) {
            return Err("保活最大连续失败次数必须在 1-10 之间".into());
        }

        let allowed_databases = clean_string_list(
            self.allowed_databases.as_deref().unwrap_or(&[]),
            "允许访问的数据库",
            64,
        )?;
        let masked_columns =
            clean_string_list(self.masked_columns.as_deref().unwrap_or(&[]), "脱敏列", 200)?;

        let description = self
            .description
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(desc) = &description {
            if desc.chars().count() > 500 {
                return Err("备注不能超过 500 个字符".into());
            }
        }

        let lan_enabled = self.lan_enabled.unwrap_or(false);
        if lan_enabled && !db_type.supports_lan_gateway() {
            return Err(format!(
                "{} 暂不支持数据库局域网直连网关（当前支持 PostgreSQL、MySQL / MariaDB、Redis）",
                db_type.label()
            ));
        }
        if lan_enabled && !self.keepalive_enabled.unwrap_or(true) {
            return Err("开启局域网网关时必须同时启用保活与自动重连，以复用上游持久化连接".into());
        }
        let lan_port = self.lan_port.unwrap_or(0);
        if lan_enabled && lan_port == 0 {
            return Err("开启数据库局域网网关时必须指定监听端口（1-65535）".into());
        }
        let lan_username = self
            .lan_username
            .clone()
            .unwrap_or_default()
            .trim()
            .to_string();
        if lan_username.chars().count() > 128
            || lan_username
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("局域网网关用户名格式不合法".into());
        }
        let lan_password = self
            .lan_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(lpw) = &lan_password {
            if lpw.chars().count() > 512 || lpw.chars().any(|c| c.is_control()) {
                return Err("局域网网关密码格式不合法或过长".into());
            }
        } else if lan_enabled {
            return Err("开启局域网网关时必须设置独立的局域网连接密码（不能与 MCP 令牌或上游数据库密码共用）".into());
        }
        let lan_pool_size = self.lan_pool_size.unwrap_or(DEFAULT_DB_LAN_POOL_SIZE);
        if !(1..=MAX_DB_LAN_POOL_SIZE).contains(&lan_pool_size) {
            return Err(format!(
                "局域网网关上游连接池大小必须在 1-{MAX_DB_LAN_POOL_SIZE} 之间"
            ));
        }
        let lan_access_mode =
            DbAccessMode::parse(self.lan_access_mode.as_deref().unwrap_or("readwrite"))?;
        if lan_enabled && db_type == DbType::Redis && lan_access_mode == DbAccessMode::Readonly {
            return Err("Redis 局域网直连网关仅支持读写直通模式（readwrite）".into());
        }
        if lan_enabled && db_type == DbType::Redis && mode == DbAccessMode::Readonly {
            return Err(
                "Redis 数据源访问模式为只读（readonly）时不能开启局域网直连网关（Redis 直连仅支持读写直通）；请将访问模式改为 readwrite 或关闭局域网网关"
                    .into(),
            );
        }
        let lan_ip_mode = DbLanIpMode::parse(self.lan_ip_mode.as_deref().unwrap_or("inherit"))?;
        let lan_whitelist = match self.lan_whitelist.as_ref() {
            Some(lines) => crate::netaccess::normalize_rule_list(lines)
                .map_err(|e| format!("局域网网关白名单规则无效：{e}"))?,
            None => Vec::new(),
        };
        if lan_enabled && lan_ip_mode == DbLanIpMode::Whitelist && lan_whitelist.is_empty() {
            return Err("局域网网关自定义白名单模式下至少需要填写一条允许的 IP、网段或范围".into());
        }

        Ok(ValidatedDataSourceInput {
            environment_id,
            name,
            db_type,
            host,
            port,
            database_name,
            username,
            password,
            sqlite_path,
            mode,
            max_rows,
            timeout_seconds,
            connect_timeout_secs,
            keepalive_enabled: self.keepalive_enabled.unwrap_or(true),
            keepalive_interval_secs,
            keepalive_max_missed,
            allowed_databases,
            masked_columns,
            enabled: self.enabled.unwrap_or(true),
            description,
            lan_enabled,
            lan_port,
            lan_username,
            lan_password,
            lan_pool_size,
            lan_access_mode,
            lan_ip_mode,
            lan_whitelist,
        })
    }
}

/// Raw datasource row including encrypted secret material. Never serialize directly.
#[derive(Debug, Clone)]
pub struct DataSourceRow {
    pub id: String,
    pub environment_id: String,
    pub environment_name: String,
    pub name: String,
    pub db_type: String,
    pub host: String,
    pub port: u16,
    pub database_name: String,
    pub username: String,
    pub password_enc: Option<String>,
    pub sqlite_path: String,
    pub extra_options: String,
    pub mode: String,
    pub max_rows: u32,
    pub timeout_seconds: u32,
    pub connect_timeout_secs: u32,
    pub keepalive_enabled: bool,
    pub keepalive_interval_secs: u32,
    pub keepalive_max_missed: u32,
    pub allowed_databases: Vec<String>,
    pub masked_columns: Vec<String>,
    pub enabled: bool,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub lan_enabled: bool,
    pub lan_port: u16,
    pub lan_username: String,
    pub lan_password_enc: Option<String>,
    pub lan_pool_size: u32,
    pub lan_access_mode: String,
    pub lan_ip_mode: String,
    pub lan_whitelist: Vec<String>,
}

impl DataSourceRow {
    pub fn db_type(&self) -> DbType {
        DbType::parse(&self.db_type).unwrap_or(DbType::Postgres)
    }

    pub fn mode(&self) -> DbAccessMode {
        DbAccessMode::parse(&self.mode).unwrap_or(DbAccessMode::Readonly)
    }

    pub fn lan_access_mode(&self) -> DbAccessMode {
        DbAccessMode::parse(&self.lan_access_mode).unwrap_or(DbAccessMode::Readwrite)
    }

    pub fn lan_ip_mode(&self) -> DbLanIpMode {
        DbLanIpMode::parse(&self.lan_ip_mode).unwrap_or(DbLanIpMode::Inherit)
    }

    fn database_allowed(&self, database: &str) -> bool {
        self.allowed_databases.is_empty()
            || self
                .allowed_databases
                .iter()
                .any(|d| d.eq_ignore_ascii_case(database))
    }

    /// Resolve and authorise the target database for a tool call.
    ///
    /// - `None` means "use the datasource's default database".
    /// - Enforces the `allowed_databases` allow-list (when configured).
    /// - SQLite only has the `main` database.
    pub fn resolve_database(&self, requested: Option<&str>) -> Result<Option<String>, String> {
        let req = requested.map(str::trim).filter(|s| !s.is_empty());
        if let Some(r) = req {
            if r.chars().count() > 128 || r.chars().any(|c| c.is_control()) {
                return Err("数据库名称不合法".into());
            }
        }
        match self.db_type() {
            DbType::Sqlite => {
                if let Some(r) = req {
                    if !r.eq_ignore_ascii_case("main") {
                        return Err("SQLite 仅支持 main 数据库".into());
                    }
                }
                if !self.database_allowed("main") {
                    return Err("SQLite 数据源未在 allowed_databases 中允许 main 数据库".into());
                }
                Ok(None)
            }
            DbType::Postgres => {
                let eff = req
                    .or(if self.database_name.is_empty() {
                        None
                    } else {
                        Some(self.database_name.as_str())
                    })
                    .unwrap_or("postgres");
                if !self.database_allowed(eff) {
                    return Err(format!(
                        "数据库 {eff} 不在该数据源允许访问的列表（allowed_databases）中"
                    ));
                }
                Ok(Some(eff.to_string()))
            }
            _ => {
                let eff = req.or(if self.database_name.is_empty() {
                    None
                } else {
                    Some(self.database_name.as_str())
                });
                match eff {
                    Some(db) => {
                        if !self.database_allowed(db) {
                            return Err(format!(
                                "数据库 {db} 不在该数据源允许访问的列表（allowed_databases）中"
                            ));
                        }
                        Ok(Some(db.to_string()))
                    }
                    None => {
                        if !self.allowed_databases.is_empty() {
                            return Err(format!(
                                "请通过 database 参数指定数据库（允许：{}）",
                                self.allowed_databases.join("、")
                            ));
                        }
                        Ok(None)
                    }
                }
            }
        }
    }

    /// Resolve the effective SQLite file path (relative paths are rooted at the data dir).
    pub fn sqlite_path_resolved(&self, data_dir: &std::path::Path) -> std::path::PathBuf {
        let p = std::path::PathBuf::from(&self.sqlite_path);
        if p.is_absolute() {
            p
        } else {
            data_dir.join(p)
        }
    }

    /// Short endpoint label for UI / audit target (never includes secrets).
    pub fn endpoint_label(&self) -> String {
        match self.db_type() {
            DbType::Sqlite => self.sqlite_path.clone(),
            _ => {
                let auth = if self.username.is_empty() {
                    String::new()
                } else {
                    format!("{}@", self.username)
                };
                let db = if self.database_name.is_empty() {
                    String::new()
                } else {
                    format!("/{}", self.database_name)
                };
                format!("{auth}{}:{}{db}", self.host, self.port)
            }
        }
    }

    pub fn to_view(
        &self,
        runtime: DataSourceRuntime,
        lan_runtime: DataSourceLanRuntime,
    ) -> DataSourceView {
        DataSourceView {
            id: self.id.clone(),
            environment_id: self.environment_id.clone(),
            environment_name: self.environment_name.clone(),
            name: self.name.clone(),
            db_type: self.db_type.clone(),
            host: self.host.clone(),
            port: self.port,
            database_name: self.database_name.clone(),
            username: self.username.clone(),
            has_password: self.password_enc.is_some(),
            sqlite_path: self.sqlite_path.clone(),
            mode: self.mode.clone(),
            max_rows: self.max_rows,
            timeout_seconds: self.timeout_seconds,
            connect_timeout_secs: self.connect_timeout_secs,
            keepalive_enabled: self.keepalive_enabled,
            keepalive_interval_secs: self.keepalive_interval_secs,
            keepalive_max_missed: self.keepalive_max_missed,
            allowed_databases: self.allowed_databases.clone(),
            masked_columns: self.masked_columns.clone(),
            enabled: self.enabled,
            description: self.description.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            runtime,
            lan_enabled: self.lan_enabled,
            lan_port: self.lan_port,
            lan_username: self.lan_username.clone(),
            has_lan_password: self.lan_password_enc.is_some(),
            lan_pool_size: self.lan_pool_size.max(1),
            lan_access_mode: self.lan_access_mode.clone(),
            lan_ip_mode: self.lan_ip_mode.clone(),
            lan_whitelist: self.lan_whitelist.clone(),
            lan_supported: self.db_type().supports_lan_gateway(),
            lan_runtime,
        }
    }
}

/// Live runtime status of a datasource's LAN direct-connect gateway listener.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DataSourceLanRuntime {
    pub active: bool,
    pub bind: Option<String>,
    pub active_clients: u32,
    pub total_connections: u64,
    pub error: Option<String>,
    pub addresses: Vec<String>,
}

/// Live connectivity / keepalive status of a datasource connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataSourceRuntime {
    /// disabled | disconnected | connecting | online | degraded | reconnecting | offline
    pub state: String,
    pub connected_at: Option<String>,
    pub last_keepalive_at: Option<String>,
    pub last_latency_ms: Option<u32>,
    pub last_error: Option<String>,
    pub keepalive_failures: u32,
    pub reconnect_attempts: u32,
}

impl Default for DataSourceRuntime {
    fn default() -> Self {
        Self {
            state: "disconnected".into(),
            connected_at: None,
            last_keepalive_at: None,
            last_latency_ms: None,
            last_error: None,
            keepalive_failures: 0,
            reconnect_attempts: 0,
        }
    }
}

impl DataSourceRuntime {
    pub fn disabled() -> Self {
        Self {
            state: "disabled".into(),
            ..Default::default()
        }
    }
}

/// Public (API/UI) representation of a database datasource. Never contains secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataSourceView {
    pub id: String,
    pub environment_id: String,
    pub environment_name: String,
    pub name: String,
    pub db_type: String,
    pub host: String,
    pub port: u16,
    pub database_name: String,
    pub username: String,
    pub has_password: bool,
    pub sqlite_path: String,
    /// readonly | readwrite
    pub mode: String,
    pub max_rows: u32,
    pub timeout_seconds: u32,
    pub connect_timeout_secs: u32,
    pub keepalive_enabled: bool,
    pub keepalive_interval_secs: u32,
    pub keepalive_max_missed: u32,
    pub allowed_databases: Vec<String>,
    pub masked_columns: Vec<String>,
    pub enabled: bool,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub runtime: DataSourceRuntime,
    pub lan_enabled: bool,
    pub lan_port: u16,
    pub lan_username: String,
    pub has_lan_password: bool,
    pub lan_pool_size: u32,
    pub lan_access_mode: String,
    pub lan_ip_mode: String,
    pub lan_whitelist: Vec<String>,
    pub lan_supported: bool,
    pub lan_runtime: DataSourceLanRuntime,
}

// ---------------------------------------------------------------------------
// Database query / write results (MCP DB tools)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbQueryResult {
    pub columns: Vec<String>,
    /// Row values as JSON (null / number / bool / string).
    pub rows: Vec<Vec<Value>>,
    pub row_count: usize,
    /// True when more rows existed than the configured limit.
    pub truncated: bool,
    pub duration_ms: u64,
    pub statement_kind: String,
    /// Columns whose values were replaced by `***` because of masking rules.
    pub masked_columns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbExecResult {
    pub statement_kind: String,
    pub affected_rows: u64,
    pub duration_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbTableInfo {
    pub database: Option<String>,
    pub schema: Option<String>,
    pub name: String,
    /// table | view | materialized_view | system | collection ...
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbColumnInfo {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub primary_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbTableDescription {
    pub database: Option<String>,
    pub schema: Option<String>,
    pub table: String,
    pub columns: Vec<DbColumnInfo>,
    #[serde(default)]
    pub indexes: Vec<String>,
}

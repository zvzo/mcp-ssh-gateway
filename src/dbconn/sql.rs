//! SQL execution layer for the MCP database tools: metadata inspection,
//! read-only queries, audited writes and dialect-specific row mapping.

use crate::audit::AuditEvent;
use crate::models::DataSourceRow;
use crate::models::DbAccessMode;
use crate::models::DbColumnInfo;
use crate::models::DbExecResult;
use crate::models::DbQueryResult;
use crate::models::DbTableDescription;
use crate::models::DbTableInfo;
use crate::models::DbType;
use crate::sqlguard;
use chrono::Utc;
use futures_util::TryStreamExt;
use serde_json::json;
use serde_json::Value;
use sqlx::{Column as _, Connection as _, Row as _, TypeInfo as _};
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::timeout;
use tokio::time::Instant;

use super::{one_line, DbError, DbErrorKind, DbSourceManager, Probe};
use super::wire::{WireExecData, WireQueryData};

// ---------------------------------------------------------------------------
// SQL execution layer for the MCP database tools
// ---------------------------------------------------------------------------

fn trim_sql(sql: &str) -> &str {
    sql.trim().trim_end_matches(';').trim_end()
}

fn quote_sqlite_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// SQL string literal for metadata queries (only validated identifiers /
/// database names are passed in). MySQL additionally treats backslashes as
/// escape characters unless NO_BACKSLASH_ESCAPES is enabled.
fn sql_str_lit(raw: &str, mysql: bool) -> String {
    let escaped = if mysql {
        raw.replace('\\', "\\\\").replace('\'', "''")
    } else {
        raw.replace('\'', "''")
    };
    format!("'{escaped}'")
}

fn json_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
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

/// SQL Server `date` / `datetime2` day offsets count from 0001-01-01, while
/// legacy `datetime` / `smalldatetime` count from 1900-01-01.
fn mssql_date_from_days(days: i64, start_year: i32) -> String {
    let base = chrono::NaiveDate::from_ymd_opt(start_year, 1, 1).expect("valid base date");
    base.checked_add_signed(chrono::Duration::days(days))
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| format!("<invalid-date:{days}>"))
}

/// Format a SQL Server `time`/`datetime2` time part. `increments` counts
/// 10^-scale seconds since midnight.
fn mssql_time_from_increments(increments: u64, scale: u8) -> String {
    let scale = scale.min(9) as u32;
    let nanos = increments.saturating_mul(10u64.pow(9 - scale));
    mssql_time_from_nanos(nanos, scale)
}

fn mssql_time_from_nanos(nanos: u64, scale: u32) -> String {
    let secs = (nanos / 1_000_000_000) % 86_400;
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if scale == 0 {
        return format!("{h:02}:{m:02}:{s:02}");
    }
    let frac = format!("{:09}", nanos % 1_000_000_000);
    format!("{h:02}:{m:02}:{s:02}.{}", &frac[..scale as usize])
}

/// Format legacy `datetime` (1/300 second ticks since midnight) as a string.
fn mssql_datetime_time_from_fragments(fragments: u32) -> String {
    let secs = (fragments / 300) % 86_400;
    let millis = ((fragments % 300) as u64 * 1000 + 150) / 300;
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    format!("{h:02}:{m:02}:{s:02}.{millis:03}")
}

fn mssql_datetime2_string(date_days: u32, increments: u64, scale: u8) -> String {
    format!(
        "{} {}",
        mssql_date_from_days(date_days as i64, 1),
        mssql_time_from_increments(increments, scale)
    )
}

fn mssql_offset_string(offset_minutes: i16) -> String {
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let total = offset_minutes.unsigned_abs();
    format!("{sign}{:02}:{:02}", total / 60, total % 60)
}

/// TDS transmits `datetimeoffset` as UTC wall time plus the offset; shift the
/// UTC value by the offset before formatting the local date/time part.
fn mssql_datetimeoffset_string(
    utc_date_days: u32,
    increments: u64,
    scale: u8,
    offset_minutes: i16,
) -> String {
    let scale = scale.min(9) as u32;
    let utc_nanos = increments.saturating_mul(10u64.pow(9 - scale));
    let total_nanos =
        utc_nanos as i128 + offset_minutes as i128 * 60_000_000_000i128;
    let day_nanos = 86_400_000_000_000i128;
    let day_shift = total_nanos.div_euclid(day_nanos);
    let time_nanos = total_nanos.rem_euclid(day_nanos) as u64;
    format!(
        "{} {} {}",
        mssql_date_from_days(utc_date_days as i64 + day_shift as i64, 1),
        mssql_time_from_nanos(time_nanos, scale),
        mssql_offset_string(offset_minutes)
    )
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
        C::String(x) => x
            .map(|s| Value::String(s.into_owned()))
            .unwrap_or(Value::Null),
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
            .map(|v| {
                Value::String(format!(
                    "{} {}",
                    mssql_date_from_days(v.days() as i64, 1900),
                    mssql_datetime_time_from_fragments(v.seconds_fragments())
                ))
            })
            .unwrap_or(Value::Null),
        C::SmallDateTime(x) => x
            .map(|v| {
                let secs = (v.seconds_fragments() as u32 * 60).min(86_399);
                Value::String(format!(
                    "{} {:02}:{:02}:{:02}",
                    mssql_date_from_days(v.days() as i64, 1900),
                    secs / 3600,
                    (secs % 3600) / 60,
                    secs % 60
                ))
            })
            .unwrap_or(Value::Null),
        C::Date(x) => x
            .map(|v| Value::String(mssql_date_from_days(v.days() as i64, 1)))
            .unwrap_or(Value::Null),
        C::Time(x) => x
            .map(|v| Value::String(mssql_time_from_increments(v.increments(), v.scale())))
            .unwrap_or(Value::Null),
        C::DateTime2(x) => x
            .map(|v| {
                Value::String(mssql_datetime2_string(
                    v.date().days(),
                    v.time().increments(),
                    v.time().scale(),
                ))
            })
            .unwrap_or(Value::Null),
        C::DateTimeOffset(x) => x
            .map(|v| {
                let dt2 = v.datetime2();
                Value::String(mssql_datetimeoffset_string(
                    dt2.date().days(),
                    dt2.time().increments(),
                    dt2.time().scale(),
                    v.offset(),
                ))
            })
            .unwrap_or(Value::Null),
    }
}

pub(super) fn mssql_rows_to_values(rows: Vec<tiberius::Row>) -> (Vec<String>, Vec<Vec<Value>>) {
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
    // sqlx's compat check rejects decoding DECIMAL (and engine-specific types
    // such as Doris LARGEINT) as String even though the MySQL text protocol
    // delivers them as plain UTF-8 digits (`DECIMAL(10,2)` -> "100.50").
    // Bypass the compat check so these columns keep their value instead of
    // rendering as `<unsupported:...>`.
    if let Ok(v) = row.try_get_unchecked::<Option<String>, _>(i) {
        return match v {
            Some(s) => Value::String(s),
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

fn mysql_row_to_values(row: &sqlx::mysql::MySqlRow) -> Vec<Value> {
    (0..row.columns().len())
        .map(|i| mysql_value(row, i))
        .collect()
}

/// Run a SQL statement over the MySQL text protocol (`sqlx::raw_sql` ->
/// `COM_QUERY`) and collect the rows. Prepared statements are avoided on
/// purpose: engines such as Apache Doris / StarRocks reply with a 10-byte
/// `PrepareOk` packet (missing `warning_count`), which sqlx rejects with
/// `PrepareOk expected 12 bytes but got 10 bytes`.
pub(super) async fn mysql_collect_raw(
    conn: &mut sqlx::MySqlConnection,
    sql: &str,
    max_rows: usize,
) -> Result<(Vec<String>, Vec<Vec<Value>>, bool), String> {
    let mut stream = sqlx::Executor::fetch(conn, sqlx::raw_sql(sql));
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
    Ok((columns, rows, truncated))
}

/// Run a read-only query over the text protocol, wrapped in a best-effort
/// `START TRANSACTION READ ONLY`.
///
/// The upstream read-only transaction is only a defence-in-depth layer: the
/// gateway-side `sqlguard` already validates read-only SQL. MySQL requires
/// `SET TRANSACTION READ ONLY` to run before the transaction starts, so use
/// the single-statement form (MySQL 8.0 supports it; issuing
/// `SET TRANSACTION ...` after `START TRANSACTION` fails with ERROR 1568).
/// MySQL-compatible engines that reject it (e.g. Doris: `mismatched input
/// 'READ'`) fall back to executing the statement directly on the connection.
pub(super) async fn mysql_collect_readonly(
    conn: &mut sqlx::MySqlConnection,
    sql: &str,
    max_rows: usize,
) -> Result<(Vec<String>, Vec<Vec<Value>>, bool), String> {
    let tx_started = sqlx::Executor::execute(
        &mut *conn,
        sqlx::raw_sql("START TRANSACTION READ ONLY"),
    )
    .await
    .is_ok();
    let res = mysql_collect_raw(&mut *conn, sql, max_rows).await;
    if tx_started {
        let _ = sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("ROLLBACK")).await;
    }
    res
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

/// Column names, rows and a truncation flag returned by a SQLite query.
type SqliteQueryResult = Result<(Vec<String>, Vec<Vec<Value>>, bool), String>;

fn sqlite_query_blocking(path: PathBuf, sql: String, max_rows: usize) -> SqliteQueryResult {
    let conn = rusqlite::Connection::open_with_flags(&path, sqlite_ro_flags())
        .map_err(|e| format!("打开 SQLite 文件失败：{}", one_line(&e.to_string(), 300)))?;
    conn.busy_timeout(Duration::from_millis(3000)).ok();
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("SQL 错误：{}", one_line(&e.to_string(), 300)))?;
    let columns: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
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

    fn query_limits(
        &self,
        row: &DataSourceRow,
        max_rows: Option<u32>,
        timeout_secs: Option<u32>,
    ) -> (usize, Duration) {
        let cap_rows = row.max_rows.clamp(1, 10_000);
        let rows = max_rows.unwrap_or(cap_rows).clamp(1, cap_rows) as usize;
        let cap_secs = row.timeout_seconds.clamp(1, 300);
        let secs = timeout_secs.unwrap_or(cap_secs).clamp(1, cap_secs);
        (rows, Duration::from_secs(secs as u64))
    }

    /// Run a query on the kept-alive upstream wire session when one exists.
    /// Returns `None` when no persistent session is available, letting callers
    /// fall back to an ephemeral probe; returns `Some(Err)` when a session is
    /// live but busy so we never spend an extra one-time upstream credential.
    async fn try_wire_query(
        &self,
        row: &DataSourceRow,
        target_db: Option<&str>,
        sql: &str,
        max_rows: usize,
        limit: Duration,
    ) -> Option<Result<DbQueryResult, DbError>> {
        let borrowed = self.try_acquire_wire_for_sql(row, target_db).await?;
        let mut guard = match borrowed {
            Ok(g) => g,
            Err(e) => return Some(Err(e)),
        };
        let started = Instant::now();
        let res = match timeout(limit, guard.as_mut().query_simple(sql, max_rows)).await {
            Ok(Ok(WireQueryData {
                columns,
                rows,
                truncated,
            })) => Ok(DbQueryResult {
                row_count: rows.len(),
                columns,
                rows,
                truncated,
                duration_ms: started.elapsed().as_millis() as u64,
                statement_kind: "SELECT".into(),
                masked_columns: Vec::new(),
            }),
            Ok(Err(e)) => Err(DbError::new(DbErrorKind::Internal, e)),
            Err(_) => Err(DbError::new(
                DbErrorKind::Connection,
                format!("查询超时（{} 秒）", limit.as_secs()),
            )),
        };
        if guard.as_ref().is_broken() {
            guard.discard();
        } else {
            guard.return_clean().await;
        }
        Some(res)
    }

    async fn try_wire_execute(
        &self,
        row: &DataSourceRow,
        target_db: Option<&str>,
        sql: &str,
        limit: Duration,
    ) -> Option<Result<u64, DbError>> {
        let borrowed = self.try_acquire_wire_for_sql(row, target_db).await?;
        let mut guard = match borrowed {
            Ok(g) => g,
            Err(e) => return Some(Err(e)),
        };
        let res = match timeout(limit, guard.as_mut().execute_simple(sql)).await {
            Ok(Ok(WireExecData { affected_rows })) => Ok(affected_rows),
            Ok(Err(e)) => Err(DbError::new(DbErrorKind::Internal, e)),
            Err(_) => Err(DbError::new(
                DbErrorKind::Connection,
                format!("执行超时（{} 秒）", limit.as_secs()),
            )),
        };
        if guard.as_ref().is_broken() {
            guard.discard();
        } else {
            guard.return_clean().await;
        }
        Some(res)
    }

    /// Metadata helper: reuses the kept-alive wire session when possible,
    /// otherwise runs the same SQL on a short-lived probe.
    async fn run_sql_rows(
        &self,
        row: &DataSourceRow,
        target_db: Option<&str>,
        sql: &str,
        max_rows: usize,
        limit: Duration,
    ) -> Result<Vec<Vec<Value>>, DbError> {
        if let Some(res) = self
            .try_wire_query(row, target_db, sql, max_rows, limit)
            .await
        {
            return res.map(|r| r.rows);
        }
        let probe = self.open_probe(row, target_db).await?;
        let fut = async {
            match probe {
                Probe::Postgres(pool) => {
                    let mut stream = sqlx::query(sql).fetch(&pool);
                    let mut rows = Vec::new();
                    while let Some(r) = stream
                        .try_next()
                        .await
                        .map_err(|e| format!("查询失败：{}", one_line(&e.to_string(), 300)))?
                    {
                        if rows.len() >= max_rows {
                            break;
                        }
                        rows.push(pg_row_to_values(&r));
                    }
                    Ok::<_, String>(rows)
                }
                Probe::MySql(pool) => {
                    let mut conn = pool
                        .acquire()
                        .await
                        .map_err(|e| format!("获取连接失败：{}", one_line(&e.to_string(), 300)))?;
                    mysql_collect_raw(&mut conn, sql, max_rows)
                        .await
                        .map(|(_, rows, _)| rows)
                }
                _ => Err("不支持的数据库类型".into()),
            }
        };
        timeout(limit, fut)
            .await
            .map_err(|_| {
                DbError::new(
                    DbErrorKind::Connection,
                    format!("查询超时（{} 秒）", limit.as_secs()),
                )
            })?
            .map_err(|e| DbError::new(DbErrorKind::Internal, e))
    }

    /// List databases visible to the datasource (filtered by `allowed_databases`).
    pub async fn list_databases(&self, row: &DataSourceRow) -> Result<Vec<String>, DbError> {
        Self::ensure_relational(row)?;
        let (_, limit) = self.query_limits(row, None, None);
        let mut names: Vec<String> = match row.db_type() {
            DbType::Sqlite => vec!["main".to_string()],
            DbType::Postgres => {
                let rows = self
                    .run_sql_rows(
                        row,
                        None,
                        "SELECT datname FROM pg_database WHERE datistemplate = false AND datallowconn = true ORDER BY datname",
                        10_000,
                        limit,
                    )
                    .await?;
                rows.iter()
                    .filter_map(|r| r.first())
                    .map(json_str)
                    .collect()
            }
            DbType::MySql => {
                let rows = self
                    .run_sql_rows(row, None, "SHOW DATABASES", 10_000, limit)
                    .await?;
                rows.iter()
                    .filter_map(|r| r.first())
                    .map(json_str)
                    .collect()
            }
            DbType::Mssql => {
                let mut probe = self.open_probe(row, None).await?;
                let Probe::Mssql(client) = &mut probe else {
                    return Err(DbError::new(
                        DbErrorKind::Internal,
                        "内部错误：连接类型不匹配",
                    ));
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
                    DbError::new(
                        DbErrorKind::Internal,
                        format!("列出数据库失败：{}", one_line(&e.to_string(), 300)),
                    )
                })?;
                let rows = stream.into_first_result().await.map_err(|e| {
                    DbError::new(
                        DbErrorKind::Internal,
                        format!("列出数据库失败：{}", one_line(&e.to_string(), 300)),
                    )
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
                let sql = match &schema {
                    Some(s) => format!(
                        "SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema') AND table_schema = {} ORDER BY table_schema, table_name",
                        sql_str_lit(s, false)
                    ),
                    None => "SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY table_schema, table_name".to_string(),
                };
                let rows = self
                    .run_sql_rows(row, effective.as_deref(), &sql, 10_000, limit)
                    .await?;
                Ok(rows
                    .iter()
                    .map(|r| {
                        let ttype = r.get(2).map(json_str).unwrap_or_default();
                        DbTableInfo {
                            database: effective.clone(),
                            schema: r.get(0).map(json_str),
                            name: r.get(1).map(json_str).unwrap_or_default(),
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
                let sql = match &schema {
                    Some(s) => format!(
                        "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = {} AND TABLE_SCHEMA = {} ORDER BY TABLE_NAME",
                        sql_str_lit(&db, true),
                        sql_str_lit(s, true)
                    ),
                    None => format!(
                        "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = {} ORDER BY TABLE_NAME",
                        sql_str_lit(&db, true)
                    ),
                };
                let rows = self
                    .run_sql_rows(row, effective.as_deref(), &sql, 10_000, limit)
                    .await?;
                Ok(rows
                    .iter()
                    .map(|r| {
                        let ttype = r.get(2).map(json_str).unwrap_or_default();
                        DbTableInfo {
                            database: Some(db.clone()),
                            schema: Some(db.clone()),
                            name: r.get(1).map(json_str).unwrap_or_default(),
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
                    return Err(DbError::new(
                        DbErrorKind::Internal,
                        "内部错误：连接类型不匹配",
                    ));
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
                        .map_err(|e| {
                            DbError::new(
                                DbErrorKind::Internal,
                                format!("列出表失败：{}", one_line(&e.to_string(), 300)),
                            )
                        })?;
                    stream.into_first_result().await.map_err(|e| {
                        DbError::new(
                            DbErrorKind::Internal,
                            format!("列出表失败：{}", one_line(&e.to_string(), 300)),
                        )
                    })?
                } else {
                    let stream = timeout(limit, client.query(sql, &[]))
                        .await
                        .map_err(|_| DbError::new(DbErrorKind::Connection, "列出表超时"))?
                        .map_err(|e| {
                            DbError::new(
                                DbErrorKind::Internal,
                                format!("列出表失败：{}", one_line(&e.to_string(), 300)),
                            )
                        })?;
                    stream.into_first_result().await.map_err(|e| {
                        DbError::new(
                            DbErrorKind::Internal,
                            format!("列出表失败：{}", one_line(&e.to_string(), 300)),
                        )
                    })?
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
                            .map_err(|e| {
                                format!("打开 SQLite 文件失败：{}", one_line(&e.to_string(), 300))
                            })?;
                        let pragma =
                            format!("PRAGMA table_info({})", quote_sqlite_ident(&table_owned));
                        let mut stmt = conn.prepare(&pragma).map_err(|e| {
                            format!("读取表结构失败：{}", one_line(&e.to_string(), 300))
                        })?;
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
                            .map_err(|e| {
                                format!("读取表结构失败：{}", one_line(&e.to_string(), 300))
                            })?;
                        let mut columns = Vec::new();
                        for c in mapped {
                            columns.push(c.map_err(|e| {
                                format!("读取表结构失败：{}", one_line(&e.to_string(), 300))
                            })?);
                        }
                        if columns.is_empty() {
                            return Err(format!("表不存在或没有列：{table_owned}"));
                        }
                        let mut indexes = Vec::new();
                        let idx_pragma =
                            format!("PRAGMA index_list({})", quote_sqlite_ident(&table_owned));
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
                .map_err(|e| {
                    DbError::new(DbErrorKind::Internal, format!("读取表结构任务失败：{e}"))
                })?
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
                let tbl = sql_str_lit(&table, false);
                let schema_val = match &schema {
                    Some(s) => s.clone(),
                    None => {
                        let rows = self
                            .run_sql_rows(
                                row,
                                effective.as_deref(),
                                &format!("SELECT table_schema FROM information_schema.tables WHERE table_name = {tbl} AND table_schema NOT IN ('pg_catalog','information_schema') ORDER BY CASE WHEN table_schema = 'public' THEN 0 ELSE 1 END, table_schema LIMIT 1"),
                                1,
                                limit,
                            )
                            .await?;
                        let Some(found) = rows.first().and_then(|r| r.first()).map(json_str) else {
                            return Err(DbError::new(
                                DbErrorKind::NotFound,
                                format!("表不存在：{table}"),
                            ));
                        };
                        found
                    }
                };
                let sch = sql_str_lit(&schema_val, false);
                let col_rows = self
                    .run_sql_rows(
                        row,
                        effective.as_deref(),
                        &format!("SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE table_schema = {sch} AND table_name = {tbl} ORDER BY ordinal_position"),
                        10_000,
                        limit,
                    )
                    .await?;
                let pk_rows = self
                    .run_sql_rows(
                        row,
                        effective.as_deref(),
                        &format!("SELECT kcu.column_name FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema AND tc.table_name = kcu.table_name WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = {sch} AND tc.table_name = {tbl}"),
                        10_000,
                        limit,
                    )
                    .await?;
                let idx_rows = self
                    .run_sql_rows(
                        row,
                        effective.as_deref(),
                        &format!("SELECT indexname FROM pg_indexes WHERE schemaname = {sch} AND tablename = {tbl} ORDER BY indexname"),
                        10_000,
                        limit,
                    )
                    .await?;
                let pks: Vec<String> = pk_rows
                    .iter()
                    .filter_map(|r| r.first())
                    .map(json_str)
                    .collect();
                let indexes: Vec<String> = idx_rows
                    .iter()
                    .filter_map(|r| r.first())
                    .map(json_str)
                    .collect();
                let columns: Vec<DbColumnInfo> = col_rows
                    .iter()
                    .map(|r| {
                        let name = r.get(0).map(json_str).unwrap_or_default();
                        let data_type = r.get(1).map(json_str).unwrap_or_default();
                        let is_nullable = r.get(2).map(json_str).unwrap_or_default();
                        let default = r.get(3).filter(|v| !v.is_null()).map(json_str);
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
                    return Err(DbError::new(
                        DbErrorKind::NotFound,
                        format!("表不存在或没有列：{schema_val}.{table}"),
                    ));
                }
                Ok(DbTableDescription {
                    database: effective.clone(),
                    schema: Some(schema_val),
                    table,
                    columns,
                    indexes,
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
                let sch = sql_str_lit(&db, true);
                let tbl = sql_str_lit(&table, true);
                let col_rows = self
                    .run_sql_rows(
                        row,
                        effective.as_deref(),
                        &format!("SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT, COLUMN_KEY FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = {sch} AND TABLE_NAME = {tbl} ORDER BY ORDINAL_POSITION"),
                        10_000,
                        limit,
                    )
                    .await?;
                let idx_rows = self
                    .run_sql_rows(
                        row,
                        effective.as_deref(),
                        &format!("SELECT DISTINCT INDEX_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = {sch} AND TABLE_NAME = {tbl} ORDER BY INDEX_NAME"),
                        10_000,
                        limit,
                    )
                    .await?;
                let indexes: Vec<String> = idx_rows
                    .iter()
                    .filter_map(|r| r.first())
                    .map(json_str)
                    .collect();
                let columns: Vec<DbColumnInfo> = col_rows
                    .iter()
                    .map(|r| {
                        let name = r.get(0).map(json_str).unwrap_or_default();
                        let data_type = r.get(1).map(json_str).unwrap_or_default();
                        let is_nullable = r.get(2).map(json_str).unwrap_or_default();
                        let default = r.get(3).filter(|v| !v.is_null()).map(json_str);
                        let key = r.get(4).map(json_str).unwrap_or_default();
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
                    return Err(DbError::new(
                        DbErrorKind::NotFound,
                        format!("表不存在或没有列：{db}.{table}"),
                    ));
                }
                Ok(DbTableDescription {
                    database: effective.clone(),
                    schema: Some(db),
                    table,
                    columns,
                    indexes,
                })
            }
            DbType::Mssql => {
                let schema_val = schema.clone().unwrap_or_else(|| "dbo".into());
                let mut probe = self.open_probe(row, effective.as_deref()).await?;
                let Probe::Mssql(client) = &mut probe else {
                    return Err(DbError::new(
                        DbErrorKind::Internal,
                        "内部错误：连接类型不匹配",
                    ));
                };
                let col_sql = "SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_DEFAULT FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = @P1 AND TABLE_NAME = @P2 ORDER BY ORDINAL_POSITION";
                let params: Vec<&dyn tiberius::ToSql> = vec![&schema_val, &table];
                let col_rows = timeout(limit, async {
                    let stream = client.query(col_sql, &params).await?;
                    stream.into_first_result().await
                })
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, "读取表结构超时"))?
                .map_err(|e| {
                    DbError::new(
                        DbErrorKind::Internal,
                        format!("读取表结构失败：{}", one_line(&e.to_string(), 300)),
                    )
                })?;
                let pk_sql = "SELECT kcu.COLUMN_NAME FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE kcu ON tc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME AND tc.TABLE_SCHEMA = kcu.TABLE_SCHEMA AND tc.TABLE_NAME = kcu.TABLE_NAME WHERE tc.CONSTRAINT_TYPE = 'PRIMARY KEY' AND tc.TABLE_SCHEMA = @P1 AND tc.TABLE_NAME = @P2";
                let pk_rows = timeout(limit, async {
                    let stream = client.query(pk_sql, &params).await?;
                    stream.into_first_result().await
                })
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, "读取表结构超时"))?
                .map_err(|e| {
                    DbError::new(
                        DbErrorKind::Internal,
                        format!("读取表结构失败：{}", one_line(&e.to_string(), 300)),
                    )
                })?;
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
                    return Err(DbError::new(
                        DbErrorKind::NotFound,
                        format!("表不存在或没有列：{schema_val}.{table}"),
                    ));
                }
                let idx_sql = "SELECT DISTINCT i.name FROM sys.indexes i JOIN sys.tables t ON i.object_id = t.object_id JOIN sys.schemas s ON t.schema_id = s.schema_id WHERE s.name = @P1 AND t.name = @P2 AND i.name IS NOT NULL ORDER BY i.name";
                let idx_rows = timeout(limit, async {
                    let stream = client.query(idx_sql, &params).await?;
                    stream.into_first_result().await
                })
                .await
                .map_err(|_| DbError::new(DbErrorKind::Connection, "读取表结构超时"))?
                .map_err(|e| {
                    DbError::new(
                        DbErrorKind::Internal,
                        format!("读取表结构失败：{}", one_line(&e.to_string(), 300)),
                    )
                })?;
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
                    tokio::task::spawn_blocking(move || {
                        sqlite_query_blocking(path, trimmed, max_rows)
                    }),
                )
                .await
                .map_err(|_| {
                    DbError::new(
                        DbErrorKind::Connection,
                        format!("查询超时（{} 秒）", limit.as_secs()),
                    )
                })?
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
                if let Some(res) = self
                    .try_wire_query(row, effective_db, &trimmed, max_rows, limit)
                    .await
                {
                    let mut result = res?;
                    apply_masking(&mut result, &row.masked_columns);
                    return Ok(result);
                }
                let probe = self.open_probe(row, effective_db).await?;
                let Probe::Postgres(pool) = probe else {
                    return Err(DbError::new(
                        DbErrorKind::Internal,
                        "内部错误：连接类型不匹配",
                    ));
                };
                let fut = async {
                    let mut conn = pool
                        .acquire()
                        .await
                        .map_err(|e| format!("获取连接失败：{}", one_line(&e.to_string(), 300)))?;
                    let mut tx = conn.begin().await.map_err(|e| {
                        format!("开启只读事务失败：{}", one_line(&e.to_string(), 300))
                    })?;
                    sqlx::query("SET TRANSACTION READ ONLY")
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            format!("设置只读事务失败：{}", one_line(&e.to_string(), 300))
                        })?;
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
                    .map_err(|_| {
                        DbError::new(
                            DbErrorKind::Connection,
                            format!("查询超时（{} 秒）", limit.as_secs()),
                        )
                    })?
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
                if let Some(res) = self
                    .try_wire_query(row, effective_db, &trimmed, max_rows, limit)
                    .await
                {
                    let mut result = res?;
                    apply_masking(&mut result, &row.masked_columns);
                    return Ok(result);
                }
                let probe = self.open_probe(row, effective_db).await?;
                let Probe::MySql(pool) = probe else {
                    return Err(DbError::new(
                        DbErrorKind::Internal,
                        "内部错误：连接类型不匹配",
                    ));
                };
                let fut = async {
                    let mut conn = pool
                        .acquire()
                        .await
                        .map_err(|e| format!("获取连接失败：{}", one_line(&e.to_string(), 300)))?;
                    mysql_collect_readonly(&mut conn, &trimmed, max_rows).await
                };
                let (columns, rows, truncated) = timeout(limit, fut)
                    .await
                    .map_err(|_| {
                        DbError::new(
                            DbErrorKind::Connection,
                            format!("查询超时（{} 秒）", limit.as_secs()),
                        )
                    })?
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
                    return Err(DbError::new(
                        DbErrorKind::Internal,
                        "内部错误：连接类型不匹配",
                    ));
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
                    .map_err(|_| {
                        DbError::new(
                            DbErrorKind::Connection,
                            format!("查询超时（{} 秒）", limit.as_secs()),
                        )
                    })?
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
                            let (rows_limit, limit) =
                                self.query_limits(row, max_rows, timeout_secs);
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
                    .datasource(
                        &row.id,
                        &row.name,
                        &row.environment_id,
                        &row.environment_name,
                    )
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
                    .datasource(
                        &row.id,
                        &row.name,
                        &row.environment_id,
                        &row.environment_name,
                    )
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
                        let conn =
                            rusqlite::Connection::open_with_flags(&path, flags).map_err(|e| {
                                format!("打开 SQLite 文件失败：{}", one_line(&e.to_string(), 300))
                            })?;
                        conn.busy_timeout(Duration::from_millis(3000)).ok();
                        let changed = conn
                            .execute(&trimmed, rusqlite::params![])
                            .map_err(|e| format!("执行失败：{}", one_line(&e.to_string(), 300)))?;
                        Ok(changed as u64)
                    }),
                )
                .await
                .map_err(|_| {
                    DbError::new(
                        DbErrorKind::Connection,
                        format!("执行超时（{} 秒）", limit.as_secs()),
                    )
                })?
                .map_err(|e| DbError::new(DbErrorKind::Internal, format!("执行任务失败：{e}")))?
                .map_err(|e| DbError::new(DbErrorKind::Internal, e))?
            }
            DbType::Postgres | DbType::MySql => {
                if let Some(res) = self
                    .try_wire_execute(row, effective_db, &trimmed, limit)
                    .await
                {
                    return Ok(DbExecResult {
                        statement_kind: kind_label.to_string(),
                        affected_rows: res?,
                        duration_ms: started.elapsed().as_millis() as u64,
                        message: String::new(),
                    });
                }
                let probe = self.open_probe(row, effective_db).await?;
                match probe {
                    Probe::Postgres(pool) => timeout(limit, sqlx::query(&trimmed).execute(&pool))
                        .await
                        .map_err(|_| {
                            DbError::new(
                                DbErrorKind::Connection,
                                format!("执行超时（{} 秒）", limit.as_secs()),
                            )
                        })?
                        .map_err(|e| {
                            DbError::new(
                                DbErrorKind::Internal,
                                format!("执行失败：{}", one_line(&e.to_string(), 300)),
                            )
                        })?
                        .rows_affected(),
                    Probe::MySql(pool) => timeout(
                        limit,
                        sqlx::Executor::execute(&pool, sqlx::raw_sql(&trimmed)),
                    )
                        .await
                        .map_err(|_| {
                            DbError::new(
                                DbErrorKind::Connection,
                                format!("执行超时（{} 秒）", limit.as_secs()),
                            )
                        })?
                        .map_err(|e| {
                            DbError::new(
                                DbErrorKind::Internal,
                                format!("执行失败：{}", one_line(&e.to_string(), 300)),
                            )
                        })?
                        .rows_affected(),
                    _ => {
                        return Err(DbError::new(
                            DbErrorKind::Internal,
                            "内部错误：连接类型不匹配",
                        ))
                    }
                }
            }
            DbType::Mssql => {
                let mut probe = self.open_probe(row, effective_db).await?;
                let Probe::Mssql(client) = &mut probe else {
                    return Err(DbError::new(
                        DbErrorKind::Internal,
                        "内部错误：连接类型不匹配",
                    ));
                };
                let exec = timeout(limit, client.execute(&trimmed, &[]))
                    .await
                    .map_err(|_| {
                        DbError::new(
                            DbErrorKind::Connection,
                            format!("执行超时（{} 秒）", limit.as_secs()),
                        )
                    })?
                    .map_err(|e| {
                        DbError::new(
                            DbErrorKind::Internal,
                            format!("执行失败：{}", one_line(&e.to_string(), 300)),
                        )
                    })?;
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
                        // Re-read the datasource immediately before execution so a
                        // mode/enabled change made after the tool resolved the row
                        // still blocks the write (MCP requests are short-lived but
                        // approvals / concurrent admin edits can race).
                        match self.db.get_datasource(&row.id) {
                            Ok(Some(fresh)) => {
                                if !fresh.enabled {
                                    Err(DbError::new(
                                        DbErrorKind::Config,
                                        format!("数据源「{}」已停用，无法执行写入", fresh.name),
                                    ))
                                } else if fresh.mode() != DbAccessMode::Readwrite {
                                    Err(DbError::new(
                                        DbErrorKind::Config,
                                        format!(
                                            "数据源「{}」为只读模式（readonly），禁止执行写操作；请管理员在「数据库」页将其切换为读写模式",
                                            fresh.name
                                        ),
                                    ))
                                } else {
                                    let (_, limit) = self.query_limits(&fresh, None, None);
                                    self.execute_write_inner(
                                        &fresh,
                                        eff.as_deref(),
                                        sql,
                                        a.kind.label(),
                                        limit,
                                    )
                                    .await
                                }
                            }
                            Ok(None) => Err(DbError::new(
                                DbErrorKind::Config,
                                format!(
                                    "数据源「{}」不存在或已被删除，禁止执行写操作",
                                    row.name
                                ),
                            )),
                            Err(e) => Err(DbError::new(
                                DbErrorKind::Internal,
                                format!("读取数据源配置失败：{e}"),
                            )),
                        }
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
                    .datasource(
                        &row.id,
                        &row.name,
                        &row.environment_id,
                        &row.environment_name,
                    )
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
                    .datasource(
                        &row.id,
                        &row.name,
                        &row.environment_id,
                        &row.environment_name,
                    )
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

    #[test]
    fn mssql_temporal_values_are_formatted_as_strings() {
        // date / datetime2 day offsets start at 0001-01-01.
        assert_eq!(mssql_date_from_days(0, 1), "0001-01-01");
        assert_eq!(mssql_date_from_days(739_975, 1), "2026-12-26");
        // datetime / smalldatetime day offsets start at 1900-01-01.
        assert_eq!(mssql_date_from_days(46_380, 1900), "2026-12-26");

        assert_eq!(
            mssql_time_from_increments(45_296_789, 3),
            "12:34:56.789"
        );
        assert_eq!(mssql_time_from_increments(0, 0), "00:00:00");
        assert_eq!(
            mssql_time_from_increments(450_000_000_000, 7),
            "12:30:00.0000000"
        );
        assert_eq!(
            mssql_datetime_time_from_fragments(13_588_800),
            "12:34:56.000"
        );
        assert_eq!(
            mssql_datetime2_string(739_975, 450_000_000_000, 7),
            "2026-12-26 12:30:00.0000000"
        );
        assert_eq!(mssql_offset_string(480), "+08:00");
        assert_eq!(mssql_offset_string(-330), "-05:30");
        assert_eq!(mssql_offset_string(0), "+00:00");
        // datetimeoffset carries UTC wall time on the wire: +08:00 shifts it.
        assert_eq!(
            mssql_datetimeoffset_string(739_975, 1_649_678, 2, 480),
            "2026-12-26 12:34:56.78 +08:00"
        );
        // Negative offsets can move the local date to the previous day.
        assert_eq!(
            mssql_datetimeoffset_string(739_975, 3_600, 0, -120),
            "2026-12-25 23:00:00 -02:00"
        );
    }
}

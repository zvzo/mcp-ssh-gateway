//! Database tools (metadata inspection, read-only queries and audited writes).

use crate::audit::truncate_chars;
use crate::dbconn::DbErrorKind;
use crate::gateway::create_db_approval;
use crate::gateway::datasource_view;
use crate::gateway::AppState;
use crate::gateway::McpAuth;
use crate::models::DataSourceRow;
use crate::models::DbAccessMode;
use crate::models::DbQueryResult;
use crate::models::DbTableInfo;
use crate::models::GrantAccess;
use crate::models::GrantResourceType;
use crate::sqlguard;
use serde_json::json;
use serde_json::Value;

use super::super::protocol::{
    optional_string, optional_u64, required_string, tool_err, tool_ok, RpcError, INTERNAL_ERROR,
};

pub(crate) fn find_datasource_row(
    state: &AppState,
    ident: &str,
    environment: Option<&str>,
) -> Result<DataSourceRow, String> {
    let rows = state
        .db()
        .list_datasources()
        .map_err(|e| format!("读取数据源失败：{e}"))?;
    let ident = ident.trim();
    if let Some(row) = rows.iter().find(|r| r.id == ident) {
        return Ok(row.clone());
    }
    // Accept "环境/数据源" notation as well as a plain name.
    let (env_part, name_part) = match ident.split_once('/') {
        Some((e, n)) if !e.trim().is_empty() && !n.trim().is_empty() => (Some(e.trim()), n.trim()),
        _ => (environment.map(str::trim).filter(|s| !s.is_empty()), ident),
    };
    let matched: Vec<DataSourceRow> = rows
        .into_iter()
        .filter(|r| {
            r.name.eq_ignore_ascii_case(name_part)
                && match env_part {
                    Some(e) => r.environment_name.eq_ignore_ascii_case(e) || r.environment_id == e,
                    None => true,
                }
        })
        .collect();
    match matched.len() {
        0 => Err(format!("未找到数据源：{ident}")),
        1 => Ok(matched.into_iter().next().unwrap()),
        _ => {
            let names: Vec<String> = matched
                .iter()
                .map(|r| format!("{}/{}", r.environment_name, r.name))
                .collect();
            Err(format!(
                "数据源名称 {ident} 在多个环境中存在，请通过 environment 参数指定（候选：{}）",
                names.join("、")
            ))
        }
    }
}

fn ds_brief(row: &DataSourceRow) -> Value {
    json!({
        "id": row.id,
        "name": row.name,
        "environment_id": row.environment_id,
        "environment_name": row.environment_name,
        "db_type": row.db_type,
        "mode": row.mode().as_str(),
        "enabled": row.enabled,
    })
}

/// Build a structured tool error for database tools.
fn ds_tool_err(msg: String, extra: Value) -> (Value, bool) {
    let mut structured = json!({"status": "error", "executed": false, "error": msg});
    if let (Some(obj), Some(extra_obj)) = (structured.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    (tool_err(msg, structured), false)
}

fn db_error_kind_label(kind: &DbErrorKind) -> &'static str {
    match kind {
        DbErrorKind::Disabled => "disabled",
        DbErrorKind::NotFound => "not_found",
        DbErrorKind::Config => "config",
        DbErrorKind::Connection => "connection",
        DbErrorKind::Internal => "internal",
    }
}

fn ds_authorized(auth: &McpAuth, row: &DataSourceRow, required: GrantAccess) -> bool {
    auth.grants.can_access(
        GrantResourceType::Datasource,
        &row.id,
        Some(&row.environment_id),
        required,
    )
}

pub(super) fn tool_list_datasources(
    state: &AppState,
    auth: &McpAuth,
    args: &Value,
) -> Result<Value, RpcError> {
    let env_filter = optional_string(args, "environment")?;
    let env_q = env_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rows = state
        .db()
        .list_datasources()
        .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("读取数据源失败：{e}")))?;
    let mut items: Vec<Value> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    for row in &rows {
        if let Some(q) = env_q {
            if !(row.environment_id == q || row.environment_name.eq_ignore_ascii_case(q)) {
                continue;
            }
        }
        if !ds_authorized(auth, row, GrantAccess::Read) {
            continue;
        }
        let view = datasource_view(state, row);
        let endpoint = row.endpoint_label();
        let allowed = if row.allowed_databases.is_empty() {
            "all".to_string()
        } else {
            row.allowed_databases.join(",")
        };
        lines.push(format!(
            "- [{}/{}] {} (id={}) type={} mode={} state={}{} endpoint={} allowed_databases=[{}] max_rows={} timeout={}s masked={}{}{}",
            row.environment_name,
            row.name,
            row.db_type,
            row.id,
            row.db_type,
            row.mode().as_str(),
            view.runtime.state,
            if row.enabled { "" } else { " (disabled)" },
            endpoint,
            allowed,
            row.max_rows,
            row.timeout_seconds,
            if row.masked_columns.is_empty() {
                "-".to_string()
            } else {
                row.masked_columns.join(",")
            },
            row.description
                .as_ref()
                .map(|d| format!(" desc={d}"))
                .unwrap_or_default(),
            view.runtime
                .last_error
                .as_ref()
                .map(|e| format!(" last_error={e}"))
                .unwrap_or_default()
        ));
        items.push(json!({
            "id": row.id,
            "name": row.name,
            "environment_id": row.environment_id,
            "environment_name": row.environment_name,
            "db_type": row.db_type,
            "mode": row.mode().as_str(),
            "enabled": row.enabled,
            "endpoint": endpoint,
            "database_name": row.database_name,
            "state": view.runtime.state,
            "connected_at": view.runtime.connected_at,
            "last_keepalive_at": view.runtime.last_keepalive_at,
            "last_error": view.runtime.last_error,
            "allowed_databases": row.allowed_databases,
            "masked_columns": row.masked_columns,
            "max_rows": row.max_rows,
            "timeout_seconds": row.timeout_seconds,
            "description": row.description,
        }));
    }
    let text = if lines.is_empty() {
        "没有符合条件的数据库数据源。".to_string()
    } else {
        format!("共 {} 个数据源：\n{}", lines.len(), lines.join("\n"))
    };
    Ok(tool_ok(text, json!({"datasources": items})))
}

fn resolve_ds_or_err(
    state: &AppState,
    auth: &McpAuth,
    args: &Value,
    required: GrantAccess,
) -> Result<DataSourceRow, (Value, bool)> {
    let ident = match required_string(args, "datasource") {
        Ok(v) => v,
        Err(e) => return Err(ds_tool_err(e.message, json!({}))),
    };
    let env = optional_string(args, "environment").ok().flatten();
    match find_datasource_row(state, &ident, env.as_deref()) {
        Ok(row) if !ds_authorized(auth, &row, required) => Err(ds_tool_err(
            format!("未找到数据源：{ident}"),
            json!({"datasource": ident}),
        )),
        Ok(row) => Ok(row),
        Err(msg) => Err(ds_tool_err(msg, json!({"datasource": ident}))),
    }
}

pub(super) async fn tool_list_databases(
    state: &AppState,
    auth: &McpAuth,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let row = match resolve_ds_or_err(state, auth, args, GrantAccess::Read) {
        Ok(r) => r,
        Err(e) => return Ok(e),
    };
    if !row.enabled {
        return Ok(ds_tool_err(
            format!(
                "数据源 {}/{} 已停用，无法访问",
                row.environment_name, row.name
            ),
            json!({"datasource": ds_brief(&row)}),
        ));
    }
    match state.db_sources().list_databases(&row).await {
        Ok(dbs) => {
            let text = format!(
                "数据源 {}/{}（{}）可访问的数据库（{} 个）：\n{}",
                row.environment_name,
                row.name,
                row.db_type,
                dbs.len(),
                if dbs.is_empty() {
                    "-".to_string()
                } else {
                    dbs.join("\n")
                }
            );
            Ok((
                tool_ok(
                    text,
                    json!({
                        "status": "ok",
                        "datasource": ds_brief(&row),
                        "databases": dbs,
                    }),
                ),
                false,
            ))
        }
        Err(e) => Ok(ds_tool_err(
            format!("列出数据库失败：{}", e.message),
            json!({
                "error_kind": db_error_kind_label(&e.kind),
                "datasource": ds_brief(&row),
            }),
        )),
    }
}

pub(super) async fn tool_list_tables(
    state: &AppState,
    auth: &McpAuth,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let row = match resolve_ds_or_err(state, auth, args, GrantAccess::Read) {
        Ok(r) => r,
        Err(e) => return Ok(e),
    };
    let database = optional_string(args, "database")?;
    let schema = optional_string(args, "schema")?;
    let limit = optional_u64(args, "limit", 500, 1, 2000)? as usize;
    if !row.enabled {
        return Ok(ds_tool_err(
            format!(
                "数据源 {}/{} 已停用，无法访问",
                row.environment_name, row.name
            ),
            json!({"datasource": ds_brief(&row)}),
        ));
    }
    match state
        .db_sources()
        .list_tables(&row, database.as_deref(), schema.as_deref())
        .await
    {
        Ok(all) => {
            let total = all.len();
            let truncated = total > limit;
            let tables: Vec<DbTableInfo> = all.into_iter().take(limit).collect();
            let mut lines = Vec::new();
            for t in &tables {
                let full = match (&t.schema, &t.database) {
                    (Some(s), Some(d)) => format!("{d}.{s}.{}", t.name),
                    (Some(s), None) => format!("{s}.{}", t.name),
                    (None, Some(d)) => format!("{d}.{}", t.name),
                    (None, None) => t.name.clone(),
                };
                lines.push(format!("- {full} ({})", t.kind));
            }
            let text = if lines.is_empty() {
                "没有找到任何表或视图。".to_string()
            } else {
                format!(
                    "共 {total} 个表/视图{}：\n{}",
                    if truncated {
                        format!("（仅返回前 {limit} 个）")
                    } else {
                        String::new()
                    },
                    lines.join("\n")
                )
            };
            Ok((
                tool_ok(
                    text,
                    json!({
                        "status": "ok",
                        "datasource": ds_brief(&row),
                        "database": row.resolve_database(database.as_deref()).ok().flatten(),
                        "schema": schema,
                        "total": total,
                        "truncated": truncated,
                        "tables": tables,
                    }),
                ),
                false,
            ))
        }
        Err(e) => Ok(ds_tool_err(
            format!("列出表失败：{}", e.message),
            json!({
                "error_kind": db_error_kind_label(&e.kind),
                "datasource": ds_brief(&row),
            }),
        )),
    }
}

pub(super) async fn tool_describe_table(
    state: &AppState,
    auth: &McpAuth,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let row = match resolve_ds_or_err(state, auth, args, GrantAccess::Read) {
        Ok(r) => r,
        Err(e) => return Ok(e),
    };
    let table = required_string(args, "table")?;
    let database = optional_string(args, "database")?;
    let schema = optional_string(args, "schema")?;
    if !row.enabled {
        return Ok(ds_tool_err(
            format!(
                "数据源 {}/{} 已停用，无法访问",
                row.environment_name, row.name
            ),
            json!({"datasource": ds_brief(&row), "table": table}),
        ));
    }
    match state
        .db_sources()
        .describe_table(&row, database.as_deref(), schema.as_deref(), &table)
        .await
    {
        Ok(desc) => {
            let mut lines = Vec::new();
            lines.push(format!(
                "表 {}（{}）：{} 列{}",
                desc.table,
                desc.database.as_deref().unwrap_or("-"),
                desc.columns.len(),
                if desc.indexes.is_empty() {
                    String::new()
                } else {
                    format!("，{} 个索引", desc.indexes.len())
                }
            ));
            for c in &desc.columns {
                lines.push(format!(
                    "- {}{} {}{}{}",
                    c.name,
                    if c.primary_key { " [PK]" } else { "" },
                    c.data_type,
                    if c.nullable { " NULL" } else { " NOT NULL" },
                    c.default
                        .as_ref()
                        .map(|d| format!(" DEFAULT {d}"))
                        .unwrap_or_default()
                ));
            }
            for idx in &desc.indexes {
                lines.push(format!("索引: {idx}"));
            }
            let text = lines.join("\n");
            let table_name = desc.table.clone();
            Ok((
                tool_ok(
                    text,
                    json!({
                        "status": "ok",
                        "datasource": ds_brief(&row),
                        "table": table_name,
                        "description": desc,
                    }),
                ),
                false,
            ))
        }
        Err(e) => Ok(ds_tool_err(
            format!("查看表结构失败：{}", e.message),
            json!({
                "error_kind": db_error_kind_label(&e.kind),
                "datasource": ds_brief(&row),
                "table": table,
            }),
        )),
    }
}

fn format_query_text(r: &DbQueryResult) -> String {
    let mut out = format!(
        "只读查询成功（{}，耗时 {} ms，返回 {} 行{}）。\n",
        r.statement_kind,
        r.duration_ms,
        r.row_count,
        if r.truncated {
            "，已达到上限：还有更多行未返回"
        } else {
            ""
        }
    );
    if !r.masked_columns.is_empty() {
        out.push_str(&format!("已脱敏列：{}\n", r.masked_columns.join(", ")));
    }
    if r.columns.is_empty() {
        return out;
    }
    out.push_str(&format!("列: {}\n", r.columns.join(", ")));
    const MAX_TEXT_ROWS: usize = 50;
    for (idx, row) in r.rows.iter().enumerate().take(MAX_TEXT_ROWS) {
        let mut obj = serde_json::Map::new();
        for (i, col) in r.columns.iter().enumerate() {
            obj.insert(col.clone(), row.get(i).cloned().unwrap_or(Value::Null));
        }
        out.push_str(&format!(
            "{}: {}\n",
            idx + 1,
            truncate_chars(&Value::Object(obj).to_string(), 800)
        ));
    }
    if r.rows.len() > MAX_TEXT_ROWS {
        out.push_str(&format!(
            "... 其余 {} 行见 structuredContent.rows\n",
            r.rows.len() - MAX_TEXT_ROWS
        ));
    }
    out
}

pub(super) async fn tool_query_readonly(
    state: &AppState,
    auth: &McpAuth,
    source_ip: Option<&str>,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let actor = auth.actor.as_str();
    let row = match resolve_ds_or_err(state, auth, args, GrantAccess::Read) {
        Ok(r) => r,
        Err(e) => return Ok(e),
    };
    let sql = required_string(args, "sql")?;
    let database = optional_string(args, "database")?;
    let justification = optional_string(args, "justification")?;
    if let Some(j) = &justification {
        if j.chars().count() > 1000 {
            return Err(RpcError::invalid("参数 justification 不能超过 1000 个字符"));
        }
    }
    let max_rows = match args.get("max_rows") {
        None | Some(Value::Null) => None,
        _ => Some(optional_u64(args, "max_rows", 100, 1, 10_000)? as u32),
    };
    let timeout_secs = match args.get("timeout_secs") {
        None | Some(Value::Null) => None,
        _ => Some(optional_u64(args, "timeout_secs", 15, 1, 300)? as u32),
    };
    if !row.enabled {
        return Ok(ds_tool_err(
            format!(
                "数据源 {}/{} 已停用，无法查询",
                row.environment_name, row.name
            ),
            json!({"datasource": ds_brief(&row)}),
        ));
    }
    let effective_db = match row.resolve_database(database.as_deref()) {
        Ok(v) => v,
        Err(e) => return Ok(ds_tool_err(e, json!({"datasource": ds_brief(&row)}))),
    };
    let extra = json!({
        "via": "mcp",
        "tool": "query_readonly",
        "justification": justification,
    });
    match state
        .db_sources()
        .query_readonly_audited(
            &row,
            effective_db.as_deref(),
            &sql,
            max_rows,
            timeout_secs,
            actor,
            source_ip,
            extra,
        )
        .await
    {
        Ok(res) => {
            let text = format!(
                "{} / {}（数据库：{}）\n{}",
                row.environment_name,
                row.name,
                effective_db.as_deref().unwrap_or("-"),
                format_query_text(&res)
            );
            Ok((
                tool_ok(
                    text,
                    json!({
                        "status": "ok",
                        "executed": true,
                        "datasource": ds_brief(&row),
                        "database": effective_db,
                        "sql": sql,
                        "columns": res.columns,
                        "rows": res.rows,
                        "row_count": res.row_count,
                        "truncated": res.truncated,
                        "duration_ms": res.duration_ms,
                        "statement_kind": res.statement_kind,
                        "masked_columns": res.masked_columns,
                    }),
                ),
                true,
            ))
        }
        Err(e) => Ok((
            tool_err(
                format!("只读查询失败：{}", e.message),
                json!({
                    "status": "error",
                    "executed": false,
                    "error": e.message,
                    "error_kind": db_error_kind_label(&e.kind),
                    "datasource": ds_brief(&row),
                    "database": effective_db,
                }),
            ),
            true,
        )),
    }
}

pub(super) async fn tool_execute_write(
    state: &AppState,
    auth: &McpAuth,
    source_ip: Option<&str>,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let actor = auth.actor.as_str();
    let token_id = auth.token_id.as_str();
    let row = match resolve_ds_or_err(state, auth, args, GrantAccess::Write) {
        Ok(r) => r,
        Err(e) => return Ok(e),
    };
    let sql = required_string(args, "sql")?;
    let database = optional_string(args, "database")?;
    let justification = optional_string(args, "justification")?;
    if let Some(j) = &justification {
        if j.chars().count() > 1000 {
            return Err(RpcError::invalid("参数 justification 不能超过 1000 个字符"));
        }
    }
    if !row.enabled {
        return Ok(ds_tool_err(
            format!(
                "数据源 {}/{} 已停用，无法执行写入",
                row.environment_name, row.name
            ),
            json!({"datasource": ds_brief(&row), "sql": sql}),
        ));
    }
    let assessment = match sqlguard::assess_with_disabled(&sql, &state.db().disabled_sql_rules()) {
        Ok(a) => a,
        Err(e) => {
            return Ok(ds_tool_err(
                format!("SQL 校验失败，未执行：{e}"),
                json!({"datasource": ds_brief(&row), "sql": sql}),
            ))
        }
    };
    if !assessment.is_write {
        return Ok(ds_tool_err(
            "execute_write 仅用于写入语句（INSERT / UPDATE / DELETE 及 DDL）；只读查询请使用 query_readonly"
                .to_string(),
            json!({"datasource": ds_brief(&row), "sql": sql}),
        ));
    }
    if row.mode() != DbAccessMode::Readwrite {
        return Ok(ds_tool_err(
            format!(
                "数据源「{}」为只读模式（readonly），禁止执行写操作；请管理员在「数据库」页将其切换为读写模式",
                row.name
            ),
            json!({"datasource": ds_brief(&row), "sql": sql}),
        ));
    }
    let effective_db = match row.resolve_database(database.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            return Ok(ds_tool_err(
                e,
                json!({"datasource": ds_brief(&row), "sql": sql}),
            ))
        }
    };

    // Dangerous write — never execute here; create an approval request.
    if assessment.requires_approval {
        let matches = assessment.reasons.clone();
        return Ok(
            match create_db_approval(
                state,
                &row,
                effective_db.as_deref(),
                &sql,
                actor,
                token_id,
                source_ip,
                justification.as_deref(),
                &matches,
            ) {
                Ok(view) => {
                    let rule_names: Vec<String> = matches
                        .iter()
                        .map(|m| format!("{}（{}）", m.rule_name, m.rule_id))
                        .collect();
                    let text = format!(
                    "未执行：SQL 命中危险操作规则，已拦截并创建人工审批单。\n\
                     approval_id: {}\n\
                     目标数据源: {}/{}{}\n\
                     命中规则: {}\n\
                     过期时间: {}（超时 {} 秒；超时未处理将自动拒绝，SQL 不会执行）\n\
                     接下来请调用 get_approval(approval_id=\"{}\") 查询结果：人工批准后系统会自动执行原 SQL；被拒绝或超时则不会执行。不要假设已执行，也不要重复提交。",
                    view.id,
                    row.environment_name,
                    row.name,
                    effective_db
                        .as_ref()
                        .map(|d| format!("（数据库：{d}）"))
                        .unwrap_or_default(),
                    if rule_names.is_empty() {
                        "-".to_string()
                    } else {
                        rule_names.join("、")
                    },
                    view.expires_at,
                    view.timeout_secs,
                    view.id
                );
                    (
                        tool_ok(
                            text,
                            json!({
                                "status": "approval_required",
                                "executed": false,
                                "approval_required": true,
                                "approval_id": view.id,
                                "expires_at": view.expires_at,
                                "timeout_secs": view.timeout_secs,
                                "kind": "db",
                                "datasource": ds_brief(&row),
                                "database": effective_db,
                                "sql": sql,
                                "justification": view.justification,
                                "matches": matches,
                                "message": "SQL 命中危险操作规则，未执行；等待人工在管理界面批准后由网关执行，超时未处理自动拒绝。",
                            }),
                        ),
                        true,
                    )
                }
                Err(e) => (
                    tool_err(
                        format!("创建审批单失败，SQL 未执行：{e}"),
                        json!({
                            "status": "error",
                            "executed": false,
                            "error": e,
                            "datasource": ds_brief(&row),
                            "database": effective_db,
                            "sql": sql,
                            "matches": matches,
                        }),
                    ),
                    false,
                ),
            },
        );
    }

    let extra = json!({
        "via": "mcp",
        "tool": "execute_write",
        "justification": justification,
    });
    match state
        .db_sources()
        .execute_write_audited(&row, effective_db.as_deref(), &sql, actor, source_ip, extra)
        .await
    {
        Ok(res) => {
            let text = format!(
                "写入成功：{} / {}（数据库：{}）\n{}（耗时 {} ms，影响 {} 行）",
                row.environment_name,
                row.name,
                effective_db.as_deref().unwrap_or("-"),
                res.message,
                res.duration_ms,
                res.affected_rows
            );
            Ok((
                tool_ok(
                    text,
                    json!({
                        "status": "executed",
                        "executed": true,
                        "approval_required": false,
                        "datasource": ds_brief(&row),
                        "database": effective_db,
                        "sql": sql,
                        "statement_kind": res.statement_kind,
                        "affected_rows": res.affected_rows,
                        "duration_ms": res.duration_ms,
                        "message": res.message,
                    }),
                ),
                true,
            ))
        }
        Err(e) => Ok((
            tool_err(
                format!("写入失败：{}", e.message),
                json!({
                    "status": "error",
                    "executed": false,
                    "error": e.message,
                    "error_kind": db_error_kind_label(&e.kind),
                    "datasource": ds_brief(&row),
                    "database": effective_db,
                    "sql": sql,
                }),
            ),
            true,
        )),
    }
}

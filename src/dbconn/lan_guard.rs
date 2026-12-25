//! Runtime read-only guard for LAN direct-connect clients.
//!
//! LAN clients bypass the MCP SQL tools, so a read-only LAN session must be
//! enforced at the proxy layer itself:
//! - the effective mode is re-evaluated for every statement so changing the
//!   datasource / LAN access mode takes effect on already-open connections;
//! - read-only sessions only allow single read queries (classified with the
//!   conservative `sqlguard` lexer) plus non-writing transaction/session
//!   control statements;
//! - statements that would switch the session back to read-write
//!   (`SET default_transaction_read_only = off`, `READ WRITE`, ...), multiple
//!   statements and destructive DML/DDL are rejected before reaching upstream.

use crate::sqlguard;

/// Strip comments and the inner contents of string / quoted-identifier
/// literals, preserving semicolons and keyword tokens. This is a lightweight
/// lexical pass used only for the read-only policy checks below; actual query
/// classification is delegated to `sqlguard`.
fn mask_sql(sql: &str, mysql: bool) -> String {
    let bytes = sql.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        // Line comments: `--` (both dialects) and `#` (MySQL).
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            out.push(b' ');
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if mysql && b == b'#' {
            out.push(b' ');
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comments.
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push(b' ');
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // String literals and quoted identifiers: drop their inner content.
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            out.push(b'\'');
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && mysql && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if c == quote {
                    if i + 1 < bytes.len() && bytes[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(b'\'');
            continue;
        }
        // PostgreSQL dollar-quoted strings ($tag$ ... $tag$).
        if !mysql && b == b'$' {
            if let Some(end_tag) = bytes[i + 1..]
                .iter()
                .position(|&c| c == b'$')
                .map(|p| p + 1)
                .filter(|&p| bytes[i + 1..i + p].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_'))
            {
                let tag_end = i + end_tag + 1;
                let tag = &bytes[i..tag_end];
                let mut j = tag_end;
                let mut found = None;
                while j + tag.len() <= bytes.len() {
                    if &bytes[j..j + tag.len()] == tag {
                        found = Some(j + tag.len());
                        break;
                    }
                    j += 1;
                }
                if let Some(next) = found {
                    out.push(b' ');
                    i = next;
                    continue;
                }
            }
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Split masked SQL on top-level semicolons; return the non-empty statements.
fn split_statements(masked: &str) -> Vec<String> {
    masked
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn first_keyword(statement: &str) -> Option<String> {
    let trimmed = statement.trim_start();
    let mut end = 0usize;
    for (i, ch) in trimmed.char_indices() {
        if ch.is_ascii_alphabetic() || ch == '_' {
            end = i + ch.len_utf8();
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    Some(trimmed[..end].to_ascii_lowercase())
}

/// True when the masked statement attempts to switch the session/transaction
/// back to read-write. Strings and comments have already been removed, so only
/// real keywords can match. `READ ONLY` on its own only tightens the mode and
/// is therefore allowed; assignments to any `*_read_only` variable are
/// rejected because the masked value (e.g. `'off'`) can no longer be trusted.
fn toggles_read_only(masked_lower: &str) -> bool {
    let collapsed = masked_lower.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.contains("read_only")
        || collapsed.contains("read-only")
        || collapsed.contains("read write")
}

/// Validate a client SQL statement against the LAN read-only policy.
///
/// `mysql` selects MySQL/MariaDB lexical rules (backslash escapes, `#`
/// comments). Returns a human-readable reason when the statement must be
/// rejected.
pub(super) fn check_lan_readonly_sql(sql: &str, mysql: bool) -> Result<(), String> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err("只读模式不允许空 SQL".into());
    }
    let raw_lower = trimmed.to_ascii_lowercase();
    let masked = mask_sql(trimmed, mysql);
    let masked_lower = masked.to_ascii_lowercase();
    let statements = split_statements(&masked_lower);
    if statements.len() > 1 {
        return Err("当前连接为只读模式，不允许一次执行多条语句".into());
    }
    let stmt = statements
        .first()
        .ok_or_else(|| "当前连接为只读模式，SQL 语句为空".to_string())?;
    let keyword = first_keyword(stmt)
        .ok_or_else(|| "当前连接为只读模式，无法识别 SQL 语句".to_string())?;

    match keyword.as_str() {
        "select" | "with" | "show" | "describe" | "desc" | "explain" | "values" | "table" => {
            if masked_lower.contains("set_config") && raw_lower.contains("read_only") {
                return Err("当前连接为只读模式，禁止修改只读事务相关配置".into());
            }
            match sqlguard::assess(trimmed) {
                Ok(a) if a.is_read_only => Ok(()),
                Ok(a) => Err(format!(
                    "当前连接为只读模式，禁止执行写操作（检测到 {}）",
                    a.kind.label()
                )),
                Err(e) => Err(format!("当前连接为只读模式，仅允许只读查询：{e}")),
            }
        }
        "begin" | "start" | "commit" | "end" | "rollback" | "abort" | "savepoint" | "release"
        | "set" | "use" | "deallocate" => {
            if toggles_read_only(&masked_lower) {
                return Err("当前连接为只读模式，禁止修改事务只读属性".into());
            }
            Ok(())
        }
        other => Err(format!(
            "当前连接为只读模式，禁止执行 {} 语句",
            other.to_ascii_uppercase()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::check_lan_readonly_sql;

    #[test]
    fn readonly_allows_queries_and_control_statements() {
        for sql in [
            "SELECT 1",
            "select * from users where id = 1;",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "SHOW TABLES",
            "DESCRIBE users",
            "EXPLAIN SELECT * FROM users",
            "BEGIN",
            "START TRANSACTION READ ONLY",
            "COMMIT",
            "ROLLBACK",
            "SET search_path TO public",
            "SET TIME ZONE 'UTC'",
            "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
            "USE app",
            "SELECT 'read write; DROP TABLE x' AS note",
            "SELECT $$ ; UPDATE x SET y = 1 $$ AS body",
        ] {
            assert!(
                check_lan_readonly_sql(sql, false).is_ok(),
                "expected allowed: {sql}"
            );
        }
    }

    #[test]
    fn readonly_rejects_writes_and_escape_hatches() {
        for sql in [
            "INSERT INTO t(a) VALUES (1)",
            "UPDATE t SET a = 1 WHERE id = 1",
            "DELETE FROM t WHERE id = 1",
            "CREATE TABLE x(id int)",
            "DROP TABLE users",
            "TRUNCATE TABLE users",
            "CALL do_something()",
            "COPY t FROM '/tmp/x.csv'",
            "SELECT 1; UPDATE t SET a = 1",
            "SET default_transaction_read_only = off",
            "SET SESSION TRANSACTION READ WRITE",
            "SET transaction_read_only = 0",
            "BEGIN READ WRITE",
            "START TRANSACTION READ WRITE",
            "RESET ALL",
            "DISCARD ALL",
            "SELECT set_config('default_transaction_read_only', 'off', false)",
            "SELECT * FROM t FOR UPDATE",
            "EXPLAIN ANALYZE DELETE FROM t",
            /* mysql-style comments */
            "/* SET */ INSERT INTO t VALUES (1)",
            "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
        ] {
            assert!(
                check_lan_readonly_sql(sql, false).is_err(),
                "expected rejected: {sql}"
            );
        }
        assert!(check_lan_readonly_sql("INSERT INTO t VALUES (1)", true).is_err());
        assert!(check_lan_readonly_sql("SET SESSION tx_read_only = 0", true).is_err());
        assert!(check_lan_readonly_sql(
            "SET SESSION TRANSACTION READ WRITE",
            true
        )
        .is_err());
        assert!(check_lan_readonly_sql("SELECT 1; DELETE FROM t", true).is_err());
        assert!(check_lan_readonly_sql("SELECT 1 # ; DELETE FROM t", true).is_ok());
    }
}

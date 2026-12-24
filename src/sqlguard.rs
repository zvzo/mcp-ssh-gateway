//! SQL guardrails for the database MCP tools.
//!
//! A deliberately conservative lexer/classifier (not a full parser):
//! - strips comments, string literals, quoted identifiers and dollar-quoted
//!   bodies before looking at keywords, so `SELECT 'DROP TABLE x'` is still
//!   recognised as a read-only query;
//! - rejects multiple statements per call;
//! - classifies statements into read-only / write / DDL / privilege / call;
//! - flags write statements that must go through human approval by default
//!   (DDL, privilege changes, MERGE/CALL/COPY, UPDATE/DELETE without a
//!   meaningful WHERE clause).
//!
//! The database still enforces its own permissions on top of this (read-only
//! transactions / read-only SQLite connections for `query_readonly`).

use serde::Serialize;

use crate::db::Db;
use crate::models::{RuleAction, RuleMatch, RuleSeverity, SqlRuleView};

pub struct SqlRuleDef {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub example: &'static str,
    pub severity: RuleSeverity,
    pub category: &'static str,
}

const fn def(
    id: &'static str,
    name: &'static str,
    description: &'static str,
    example: &'static str,
    severity: RuleSeverity,
    category: &'static str,
) -> SqlRuleDef {
    SqlRuleDef {
        id,
        name,
        description,
        example,
        severity,
        category,
    }
}

/// Built-in SQL approval rules. All default to approval; each one can be
/// disabled individually on the rules page (persisted in settings).
const SQL_RULES: &[SqlRuleDef] = &[
    def(
        "sql.update.missing_where",
        "UPDATE 缺少 WHERE 条件",
        "批量更新整张表的数据，需要人工审批",
        "UPDATE users SET status = 'disabled'",
        RuleSeverity::High,
        "数据修改",
    ),
    def(
        "sql.delete.missing_where",
        "DELETE 缺少 WHERE 条件",
        "批量删除整张表的数据，需要人工审批",
        "DELETE FROM users",
        RuleSeverity::High,
        "数据修改",
    ),
    def(
        "sql.update.trivial_where",
        "UPDATE 的 WHERE 条件恒为真",
        "WHERE 条件恒为真（如 1 = 1 / TRUE），等同于全表更新，需要人工审批",
        "UPDATE users SET status = 'disabled' WHERE 1 = 1",
        RuleSeverity::High,
        "数据修改",
    ),
    def(
        "sql.delete.trivial_where",
        "DELETE 的 WHERE 条件恒为真",
        "WHERE 条件恒为真（如 1 = 1 / TRUE），等同于全表删除，需要人工审批",
        "DELETE FROM users WHERE TRUE",
        RuleSeverity::High,
        "数据修改",
    ),
    def(
        "sql.merge",
        "MERGE 批量写入",
        "MERGE 可能批量插入、更新或删除数据，需要人工审批",
        "MERGE INTO target t USING source s ON t.id = s.id WHEN MATCHED THEN UPDATE SET t.v = s.v",
        RuleSeverity::High,
        "数据修改",
    ),
    def(
        "sql.create",
        "CREATE 创建对象",
        "CREATE 会修改数据库结构，需要人工审批",
        "CREATE TABLE archive_users (id BIGINT PRIMARY KEY)",
        RuleSeverity::High,
        "结构变更",
    ),
    def(
        "sql.alter",
        "ALTER / RENAME 修改结构",
        "ALTER / RENAME 会修改数据库结构，需要人工审批",
        "ALTER TABLE users ADD COLUMN remark TEXT",
        RuleSeverity::High,
        "结构变更",
    ),
    def(
        "sql.drop",
        "DROP 删除对象",
        "DROP 会删除数据库对象及其数据，需要人工审批",
        "DROP TABLE users",
        RuleSeverity::Critical,
        "结构变更",
    ),
    def(
        "sql.truncate",
        "TRUNCATE 清空表",
        "TRUNCATE 会清空整张表的数据，需要人工审批",
        "TRUNCATE TABLE users",
        RuleSeverity::Critical,
        "结构变更",
    ),
    def(
        "sql.grant",
        "GRANT 授予权限",
        "GRANT 会授予额外权限，需要人工审批",
        "GRANT ALL ON app.* TO 'user'@'%'",
        RuleSeverity::Critical,
        "权限变更",
    ),
    def(
        "sql.revoke",
        "REVOKE 撤销权限",
        "REVOKE 会撤销权限，需要人工审批",
        "REVOKE SELECT ON app.* FROM 'user'@'%'",
        RuleSeverity::High,
        "权限变更",
    ),
    def(
        "sql.call",
        "调用存储过程 / 动态 SQL",
        "存储过程或动态 SQL 的内部行为无法静态检查，需要人工审批",
        "CALL archive_old_orders()",
        RuleSeverity::High,
        "过程调用",
    ),
    def(
        "sql.copy",
        "COPY 批量导入导出",
        "COPY 可批量读写服务器文件或表数据，需要人工审批",
        "COPY users FROM '/tmp/users.csv'",
        RuleSeverity::High,
        "数据导入导出",
    ),
];

/// Hard guardrails that are always enforced and cannot be disabled.
const SQL_GUARDRAILS: &[&str] = &[
    "只读查询仅允许单条 SELECT / SHOW / DESCRIBE / EXPLAIN；出现写关键字、FOR UPDATE、INTO OUTFILE、EXPLAIN ANALYZE 或多条语句会被直接拒绝。",
    "写入仅允许单条 INSERT / UPDATE / DELETE / MERGE / DDL / 权限变更 / CALL / COPY；事务、会话控制、ATTACH、PRAGMA、SET 等管理语句不支持。",
    "execute_write 仅对「读写」模式的数据源生效；命中已启用规则的危险写入须人工审批，批准后才执行；数据源脱敏、行数与超时限制始终生效。",
];

pub fn sql_def(id: &str) -> Option<&'static SqlRuleDef> {
    SQL_RULES.iter().find(|d| d.id == id)
}

fn rule_view(def: &SqlRuleDef, enabled: bool) -> SqlRuleView {
    SqlRuleView {
        id: def.id.to_string(),
        name: def.name.to_string(),
        description: def.description.to_string(),
        example: def.example.to_string(),
        severity: def.severity,
        action: RuleAction::Approval,
        category: def.category.to_string(),
        enabled,
        builtin: true,
    }
}

pub fn list_rules(db: &Db) -> Vec<SqlRuleView> {
    let disabled = db.disabled_sql_rules();
    SQL_RULES
        .iter()
        .map(|d| rule_view(d, !disabled.iter().any(|x| x == d.id)))
        .collect()
}

pub fn guardrails() -> &'static [&'static str] {
    SQL_GUARDRAILS
}

pub fn set_rule_enabled(db: &Db, id: &str, enabled: bool) -> Result<SqlRuleView, String> {
    let def = sql_def(id).ok_or_else(|| format!("SQL 规则不存在：{id}"))?;
    let mut disabled = db.disabled_sql_rules();
    if enabled {
        disabled.retain(|x| x != id);
    } else if !disabled.iter().any(|x| x == id) {
        disabled.push(id.to_string());
    }
    let json = serde_json::to_string(&disabled).map_err(|e| e.to_string())?;
    db.set_setting(crate::db::SETTING_DISABLED_SQL_RULES, &json)
        .map_err(|e| format!("failed to save SQL rule state: {e}"))?;
    Ok(rule_view(def, enabled))
}

#[derive(Debug, Clone, Serialize)]
pub struct SqlTestResult {
    pub sql: String,
    pub valid: bool,
    pub error: Option<String>,
    /// Statement label such as SELECT / UPDATE / DROP when `valid`.
    pub kind: Option<String>,
    pub is_read_only: bool,
    pub is_write: bool,
    pub requires_approval: bool,
    pub matches: Vec<RuleMatch>,
}

pub fn test_sql(db: &Db, sql: &str) -> SqlTestResult {
    match assess_with_db(db, sql) {
        Ok(a) => SqlTestResult {
            sql: sql.to_string(),
            valid: true,
            error: None,
            kind: Some(a.kind.label().to_string()),
            is_read_only: a.is_read_only,
            is_write: a.is_write,
            requires_approval: a.requires_approval,
            matches: a.reasons,
        },
        Err(e) => SqlTestResult {
            sql: sql.to_string(),
            valid: false,
            error: Some(e),
            kind: None,
            is_read_only: false,
            is_write: false,
            requires_approval: false,
            matches: Vec::new(),
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlKind {
    Select,
    Show,
    Describe,
    Explain,
    Insert,
    Update,
    Delete,
    Merge,
    Create,
    Alter,
    Drop,
    Truncate,
    Grant,
    Revoke,
    Call,
    Copy,
}

impl SqlKind {
    pub fn label(self) -> &'static str {
        match self {
            SqlKind::Select => "SELECT",
            SqlKind::Show => "SHOW",
            SqlKind::Describe => "DESCRIBE",
            SqlKind::Explain => "EXPLAIN",
            SqlKind::Insert => "INSERT",
            SqlKind::Update => "UPDATE",
            SqlKind::Delete => "DELETE",
            SqlKind::Merge => "MERGE",
            SqlKind::Create => "CREATE",
            SqlKind::Alter => "ALTER",
            SqlKind::Drop => "DROP",
            SqlKind::Truncate => "TRUNCATE",
            SqlKind::Grant => "GRANT",
            SqlKind::Revoke => "REVOKE",
            SqlKind::Call => "CALL",
            SqlKind::Copy => "COPY",
        }
    }

    pub fn is_read_only(self) -> bool {
        matches!(
            self,
            SqlKind::Select | SqlKind::Show | SqlKind::Describe | SqlKind::Explain
        )
    }

    /// True for statements accepted by `execute_write` (DML, DDL, privilege
    /// and procedure calls — the dangerous ones require approval).
    pub fn is_write(self) -> bool {
        !self.is_read_only()
    }
}

#[derive(Debug, Clone)]
pub struct SqlAssessment {
    pub kind: SqlKind,
    pub is_read_only: bool,
    pub is_write: bool,
    /// Dangerous write statement: must create an approval request instead of
    /// executing immediately.
    pub requires_approval: bool,
    /// Human readable reasons (also used as approval `matches`).
    pub reasons: Vec<RuleMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    /// Unquoted word: keywords and identifiers.
    Word,
    /// Quoted identifier ("x", `x`, [x]) — never treated as a keyword.
    Quoted,
    /// String literal.
    Str,
    Number,
    /// Punctuation / operator / parameter marker.
    Sym,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    /// Upper-cased text for Word tokens, raw text otherwise.
    text: String,
}

impl Tok {
    fn is_word(&self, kw: &str) -> bool {
        self.kind == TokKind::Word && self.text == kw
    }
    fn is_sym(&self, s: &str) -> bool {
        self.kind == TokKind::Sym && self.text == s
    }
    fn is_value_literal(&self) -> bool {
        matches!(self.kind, TokKind::Number | TokKind::Str)
    }
}

fn is_word_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// Tokenize SQL, skipping comments and keeping literals / quoted identifiers
/// as opaque tokens.
fn tokenize(sql: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = sql.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut out: Vec<Tok> = Vec::new();
    while i < n {
        let c = chars[i];
        // whitespace
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // line comment: -- ... or # ... (MySQL)
        if (c == '-' && i + 1 < n && chars[i + 1] == '-') || c == '#' {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // block comment (supports nesting like PostgreSQL)
        if c == '/' && i + 1 < n && chars[i + 1] == '*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if chars[i] == '/' && i + 1 < n && chars[i + 1] == '*' {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && i + 1 < n && chars[i + 1] == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                return Err("SQL 包含未闭合的块注释".into());
            }
            continue;
        }
        // string literal '...' (handles '' and backslash escapes)
        if c == '\'' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < n {
                if chars[i] == '\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if chars[i] == '\'' {
                    if i + 1 < n && chars[i + 1] == '\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL 包含未闭合的字符串字面量".into());
            }
            out.push(Tok {
                kind: TokKind::Str,
                text: chars[start..i].iter().collect(),
            });
            continue;
        }
        // quoted identifiers: "...", `...`, [...]
        if c == '"' || c == '`' {
            let quote = c;
            let start = i;
            i += 1;
            let mut closed = false;
            while i < n {
                if chars[i] == quote {
                    if i + 1 < n && chars[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL 包含未闭合的引号标识符".into());
            }
            out.push(Tok {
                kind: TokKind::Quoted,
                text: chars[start..i].iter().collect(),
            });
            continue;
        }
        if c == '[' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < n {
                if chars[i] == ']' {
                    if i + 1 < n && chars[i + 1] == ']' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if closed {
                out.push(Tok {
                    kind: TokKind::Quoted,
                    text: chars[start..i].iter().collect(),
                });
                continue;
            }
            // Not a quoted identifier: fall through and treat as symbol.
            i = start;
        }
        // dollar-quoted string: $tag$ ... $tag$
        if c == '$' {
            let mut j = i + 1;
            while j < n && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            if j < n && chars[j] == '$' {
                let tag: String = chars[i..=j].iter().collect();
                let rest: String = chars[j + 1..].iter().collect();
                if let Some(pos) = rest.find(&tag) {
                    let consumed = rest[..pos].chars().count() + tag.chars().count();
                    let end = j + 1 + consumed;
                    out.push(Tok {
                        kind: TokKind::Str,
                        text: chars[i..end].iter().collect(),
                    });
                    i = end;
                    continue;
                }
                return Err("SQL 包含未闭合的 $ 引号字符串".into());
            }
        }
        // word / keyword
        if is_word_start(c) {
            let start = i;
            i += 1;
            while i < n && is_word_char(chars[i]) {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            out.push(Tok {
                kind: TokKind::Word,
                text: word.to_ascii_uppercase(),
            });
            continue;
        }
        // number
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < n && (chars[i].is_ascii_alphanumeric() || chars[i] == '.' || chars[i] == '_')
            {
                i += 1;
            }
            out.push(Tok {
                kind: TokKind::Number,
                text: chars[start..i].iter().collect(),
            });
            continue;
        }
        // multi-char operators / symbols
        let two: String = if i + 1 < n {
            chars[i..i + 2].iter().collect()
        } else {
            String::new()
        };
        if matches!(
            two.as_str(),
            "::" | "!=" | "<>" | "<=" | ">=" | "||" | "->" | ":="
        ) {
            out.push(Tok {
                kind: TokKind::Sym,
                text: two,
            });
            i += 2;
            continue;
        }
        out.push(Tok {
            kind: TokKind::Sym,
            text: c.to_string(),
        });
        i += 1;
    }
    Ok(out)
}

/// Remove comments / borrow-checked tokens; reject empty input and multiple
/// statements.
fn prepare(sql: &str) -> Result<Vec<Tok>, String> {
    if sql.trim().is_empty() {
        return Err("SQL 语句不能为空".into());
    }
    let mut toks = tokenize(sql)?;
    // Allow a single trailing semicolon.
    while matches!(toks.last(), Some(t) if t.is_sym(";")) {
        toks.pop();
    }
    if toks.is_empty() {
        return Err("SQL 语句不能为空".into());
    }
    if toks.iter().any(|t| t.is_sym(";")) {
        return Err("一次只能执行一条 SQL 语句（检测到多条语句）".into());
    }
    Ok(toks)
}

fn reason(rule_id: &str, matched_text: &str) -> RuleMatch {
    let def = sql_def(rule_id).unwrap_or_else(|| panic!("unknown SQL rule id: {rule_id}"));
    RuleMatch {
        rule_id: def.id.to_string(),
        rule_name: def.name.to_string(),
        description: def.description.to_string(),
        severity: def.severity,
        action: RuleAction::Approval,
        matched_text: matched_text.to_string(),
        builtin: true,
        downgraded_from: None,
    }
}

fn shortest_snippet(sql: &str, max_chars: usize) -> String {
    let one: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    let t: String = one.chars().take(max_chars).collect();
    if one.chars().count() > max_chars {
        format!("{t}…")
    } else {
        t
    }
}

fn keyword_reason(tok: &Tok) -> String {
    tok.text.clone()
}

/// Keywords that must never appear inside a read-only query (outside string
/// literals and quoted identifiers).
const READONLY_FORBIDDEN: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "UPSERT",
    "REPLACE",
    "CREATE",
    "ALTER",
    "DROP",
    "TRUNCATE",
    "RENAME",
    "GRANT",
    "REVOKE",
    "CALL",
    "EXEC",
    "EXECUTE",
    "DO",
    "COPY",
    "ATTACH",
    "DETACH",
    "VACUUM",
    "REINDEX",
    "ANALYZE",
    "PRAGMA",
    "SET",
    "RESET",
    "LOCK",
    "UNLOCK",
    "BEGIN",
    "START",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "LISTEN",
    "NOTIFY",
    "LOAD",
    "HANDLER",
    "SHUTDOWN",
    "KILL",
    "FLUSH",
    "OPTIMIZE",
    "REPAIR",
    "INTO",
    "WAITFOR",
    "DBCC",
    "BACKUP",
    "RESTORE",
    "BULK",
    "OPENROWSET",
    "OPENQUERY",
    "OPENDATASOURCE",
    "OUTFILE",
    "DUMPFILE",
    "INFILE",
];

fn find_forbidden_readonly(toks: &[Tok]) -> Option<String> {
    for (idx, t) in toks.iter().enumerate() {
        if t.kind != TokKind::Word {
            continue;
        }
        if READONLY_FORBIDDEN.contains(&t.text.as_str()) {
            return Some(keyword_reason(t));
        }
        // Row locking clauses: FOR UPDATE / FOR SHARE / FOR KEY SHARE / FOR NO KEY UPDATE
        if t.text == "FOR" {
            if let Some(next) = toks.get(idx + 1) {
                if next.kind == TokKind::Word
                    && matches!(
                        next.text.as_str(),
                        "UPDATE" | "SHARE" | "KEY" | "NO" | "READ"
                    )
                    && next.text != "READ"
                {
                    return Some(format!("FOR {}", next.text));
                }
            }
        }
    }
    None
}

/// Find the first top-level (paren depth 0) keyword among `targets`.
fn first_top_level(toks: &[Tok], targets: &[&str]) -> Option<(usize, SqlKind)> {
    let mut depth = 0i32;
    for (i, t) in toks.iter().enumerate() {
        if t.is_sym("(") {
            depth += 1;
            continue;
        }
        if t.is_sym(")") {
            depth -= 1;
            continue;
        }
        if depth == 0 && t.kind == TokKind::Word {
            for (kw, kind) in [
                ("SELECT", SqlKind::Select),
                ("INSERT", SqlKind::Insert),
                ("UPDATE", SqlKind::Update),
                ("DELETE", SqlKind::Delete),
                ("MERGE", SqlKind::Merge),
            ] {
                if targets.contains(&kw) && t.text == kw {
                    return Some((i, kind));
                }
            }
        }
    }
    None
}

fn contains_dml(toks: &[Tok]) -> Option<String> {
    toks.iter()
        .find(|t| {
            t.kind == TokKind::Word
                && matches!(
                    t.text.as_str(),
                    "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "UPSERT" | "REPLACE"
                )
        })
        .map(|t| t.text.clone())
}

/// Locate the WHERE clause of an UPDATE/DELETE at paren depth 0 and return the
/// tokens of its condition (until ORDER/LIMIT/RETURNING at depth 0).
fn where_condition(toks: &[Tok]) -> Option<Vec<&Tok>> {
    let mut depth = 0i32;
    let mut start: Option<usize> = None;
    for (i, t) in toks.iter().enumerate() {
        if t.is_sym("(") {
            depth += 1;
            continue;
        }
        if t.is_sym(")") {
            depth -= 1;
            continue;
        }
        if depth != 0 || t.kind != TokKind::Word {
            continue;
        }
        if start.is_none() && t.text == "WHERE" {
            start = Some(i + 1);
            continue;
        }
        if let Some(start_idx) = start {
            if matches!(
                t.text.as_str(),
                "ORDER" | "LIMIT" | "RETURNING" | "OFFSET" | "FETCH" | "OPTION" | "FOR"
            ) {
                return Some(toks[start_idx..i].iter().collect());
            }
        }
    }
    start.map(|s| toks[s..].iter().collect())
}

fn strip_outer_parens(mut toks: Vec<&Tok>) -> Vec<&Tok> {
    loop {
        if toks.len() >= 2 && toks[0].is_sym("(") && toks[toks.len() - 1].is_sym(")") {
            // Only strip when the opening paren matches the final closing one.
            let mut depth = 0i32;
            let mut wraps_all = true;
            for (i, t) in toks.iter().enumerate() {
                if t.is_sym("(") {
                    depth += 1;
                } else if t.is_sym(")") {
                    depth -= 1;
                    if depth == 0 && i != toks.len() - 1 {
                        wraps_all = false;
                        break;
                    }
                }
            }
            if wraps_all && depth == 0 {
                toks = toks[1..toks.len() - 1].to_vec();
                continue;
            }
        }
        break;
    }
    toks
}

/// Split on top-level `OR` keywords.
fn split_top_level_or<'a>(toks: &[&'a Tok]) -> Vec<Vec<&'a Tok>> {
    let mut parts: Vec<Vec<&'a Tok>> = Vec::new();
    let mut cur: Vec<&'a Tok> = Vec::new();
    let mut depth = 0i32;
    for t in toks {
        if t.is_sym("(") {
            depth += 1;
        } else if t.is_sym(")") {
            depth -= 1;
        }
        if depth == 0 && t.is_word("OR") {
            parts.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(t);
    }
    parts.push(cur);
    parts
}

fn is_trivially_true(toks: &[&Tok]) -> bool {
    let t = strip_outer_parens(toks.to_vec());
    if t.len() == 1 {
        let one = t[0];
        if one.is_word("TRUE") {
            return true;
        }
        if one.kind == TokKind::Number {
            let cleaned = one.text.replace('_', "");
            if let Ok(v) = cleaned.parse::<f64>() {
                return v != 0.0;
            }
        }
        return false;
    }
    // NOT FALSE / NOT 0
    if t.len() == 2 && t[0].is_word("NOT") {
        if t[1].is_word("FALSE") {
            return true;
        }
        if t[1].kind == TokKind::Number {
            if let Ok(v) = t[1].text.replace('_', "").parse::<f64>() {
                return v == 0.0;
            }
        }
        return false;
    }
    // literal = literal (or literal <= literal) with identical values
    if t.len() == 3
        && t[0].is_value_literal()
        && t[2].is_value_literal()
        && (t[1].is_sym("=") || t[1].is_sym("<=") || t[1].is_sym(">="))
    {
        let a = t[0].text.replace('_', "").to_ascii_lowercase();
        let b = t[2].text.replace('_', "").to_ascii_lowercase();
        return a == b;
    }
    false
}

/// True when the WHERE condition is trivially always true (e.g. `1=1`,
/// `TRUE`, `'a'='a'`, `id = 1 OR 1=1`).
fn condition_always_true(cond: &[&Tok]) -> bool {
    if cond.is_empty() {
        return true;
    }
    split_top_level_or(cond)
        .iter()
        .any(|part| is_trivially_true(part))
}

fn approval_reason_for_dml(kind: SqlKind, toks: &[Tok], sql: &str) -> Option<Vec<RuleMatch>> {
    match kind {
        SqlKind::Update | SqlKind::Delete => {
            let id = format!("sql.{}.missing_where", kind.label().to_ascii_lowercase());
            match where_condition(toks) {
                None => Some(vec![reason(&id, &shortest_snippet(sql, 160))]),
                Some(cond) if condition_always_true(&cond) => {
                    let id = format!("sql.{}.trivial_where", kind.label().to_ascii_lowercase());
                    Some(vec![reason(&id, &shortest_snippet(sql, 160))])
                }
                Some(_) => None,
            }
        }
        SqlKind::Merge => Some(vec![reason("sql.merge", &shortest_snippet(sql, 160))]),
        _ => None,
    }
}

/// Classify a single SQL statement and decide whether it needs approval
/// (all built-in SQL rules enabled).
pub fn assess(sql: &str) -> Result<SqlAssessment, String> {
    assess_inner(sql)
}

/// Classify SQL while skipping approval rules listed in `disabled`.
pub fn assess_with_disabled(sql: &str, disabled: &[String]) -> Result<SqlAssessment, String> {
    let mut assessment = assess_inner(sql)?;
    if !disabled.is_empty() && !assessment.reasons.is_empty() {
        assessment
            .reasons
            .retain(|r| !disabled.iter().any(|id| id == &r.rule_id));
        assessment.requires_approval = !assessment.reasons.is_empty();
    }
    Ok(assessment)
}

/// Classify SQL using the persisted SQL rule toggles.
pub fn assess_with_db(db: &Db, sql: &str) -> Result<SqlAssessment, String> {
    let disabled = db.disabled_sql_rules();
    assess_with_disabled(sql, &disabled)
}

fn assess_inner(sql: &str) -> Result<SqlAssessment, String> {
    let toks = prepare(sql)?;
    let first = &toks[0];
    if first.kind != TokKind::Word {
        return Err("无法识别的 SQL 语句：必须以关键字开头".into());
    }
    let head = first.text.as_str();
    let snippet = shortest_snippet(sql, 160);

    // ---- read-only candidates ----
    match head {
        "SELECT" | "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN" | "VALUES" | "TABLE" => {
            // EXPLAIN ANALYZE executes the statement — never allow via read tool.
            if head == "EXPLAIN" && toks.iter().any(|t| t.is_word("ANALYZE")) {
                return Err("不允许执行 EXPLAIN ANALYZE（会实际执行语句）".into());
            }
            if let Some(kw) = find_forbidden_readonly(&toks) {
                return Err(format!(
                    "只读查询中不允许使用 {kw}（只允许单条只读查询语句）"
                ));
            }
            let kind = match head {
                "SHOW" => SqlKind::Show,
                "DESCRIBE" | "DESC" => SqlKind::Describe,
                "EXPLAIN" => SqlKind::Explain,
                _ => SqlKind::Select,
            };
            return Ok(SqlAssessment {
                kind,
                is_read_only: true,
                is_write: false,
                requires_approval: false,
                reasons: Vec::new(),
            });
        }
        "WITH" => {
            // Locate the main statement at depth 0 (after CTE definitions).
            let main = first_top_level(
                &toks[1..],
                &["SELECT", "INSERT", "UPDATE", "DELETE", "MERGE"],
            )
            .map(|(i, k)| (i + 1, k));
            match main {
                Some((_, SqlKind::Select)) => {
                    // Data-modifying CTEs (WITH x AS (DELETE ...)) are not supported.
                    if let Some(dml) = contains_dml(&toks) {
                        return Err(format!(
                            "包含 {dml} 的 WITH 语句暂不支持；只读查询请使用纯 SELECT 的 WITH，写入请直接使用 INSERT/UPDATE/DELETE"
                        ));
                    }
                    if let Some(kw) = find_forbidden_readonly(&toks) {
                        return Err(format!(
                            "只读查询中不允许使用 {kw}（只允许单条只读查询语句）"
                        ));
                    }
                    return Ok(SqlAssessment {
                        kind: SqlKind::Select,
                        is_read_only: true,
                        is_write: false,
                        requires_approval: false,
                        reasons: Vec::new(),
                    });
                }
                Some((_, kind))
                    if matches!(
                        kind,
                        SqlKind::Insert | SqlKind::Update | SqlKind::Delete | SqlKind::Merge
                    ) =>
                {
                    // `WITH ... UPDATE/DELETE` — treat as the underlying DML.
                    if kind.is_read_only() {
                        unreachable!();
                    }
                    let requires_approval = if kind == SqlKind::Insert {
                        false
                    } else {
                        // Use the tokens from the main DML keyword onward for WHERE analysis.
                        let main_idx = main.unwrap().0;
                        match approval_reason_for_dml(kind, &toks[main_idx..], sql) {
                            Some(_) => true,
                            None => {
                                return Ok(SqlAssessment {
                                    kind,
                                    is_read_only: false,
                                    is_write: true,
                                    requires_approval: false,
                                    reasons: Vec::new(),
                                });
                            }
                        }
                    };
                    let reasons = if requires_approval {
                        approval_reason_for_dml(kind, &toks[main.unwrap().0..], sql)
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    return Ok(SqlAssessment {
                        kind,
                        is_read_only: false,
                        is_write: true,
                        requires_approval,
                        reasons,
                    });
                }
                _ => {
                    return Err("WITH 语句必须包含 SELECT/INSERT/UPDATE/DELETE 主语句".into());
                }
            }
        }
        _ => {}
    }

    // ---- write / DDL / privilege / call statements ----
    let (kind, mut reasons): (SqlKind, Vec<RuleMatch>) = match head {
        "INSERT" | "REPLACE" => (SqlKind::Insert, Vec::new()),
        "UPDATE" => (SqlKind::Update, Vec::new()),
        "DELETE" => (SqlKind::Delete, Vec::new()),
        "MERGE" => (SqlKind::Merge, Vec::new()),
        "CREATE" => (SqlKind::Create, vec![reason("sql.create", &snippet)]),
        "ALTER" | "RENAME" => (SqlKind::Alter, vec![reason("sql.alter", &snippet)]),
        "DROP" => (SqlKind::Drop, vec![reason("sql.drop", &snippet)]),
        "TRUNCATE" => (SqlKind::Truncate, vec![reason("sql.truncate", &snippet)]),
        "GRANT" => (SqlKind::Grant, vec![reason("sql.grant", &snippet)]),
        "REVOKE" => (SqlKind::Revoke, vec![reason("sql.revoke", &snippet)]),
        "CALL" | "EXEC" | "EXECUTE" | "DO" => (SqlKind::Call, vec![reason("sql.call", &snippet)]),
        "COPY" => (SqlKind::Copy, vec![reason("sql.copy", &snippet)]),
        "VACUUM" | "REINDEX" | "ANALYZE" | "PRAGMA" | "SET" | "RESET" | "ATTACH" | "DETACH"
        | "BEGIN" | "START" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" | "USE" | "LOCK"
        | "UNLOCK" | "SHOW" => {
            return Err(format!(
                "不支持通过数据库工具执行 {head} 语句（仅支持只读查询与 DML/DDL 写操作）"
            ));
        }
        other => {
            return Err(format!("无法识别的 SQL 语句类型：{other}"));
        }
    };

    if matches!(kind, SqlKind::Update | SqlKind::Delete | SqlKind::Merge) && reasons.is_empty() {
        if let Some(r) = approval_reason_for_dml(kind, &toks, sql) {
            reasons = r;
        }
    }

    Ok(SqlAssessment {
        kind,
        is_read_only: false,
        is_write: true,
        requires_approval: !reasons.is_empty(),
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_queries_pass() {
        for sql in [
            "SELECT 1",
            "select id, name from users where id = 1;",
            "SELECT 'DROP TABLE users' AS s -- DELETE FROM x",
            "/* UPDATE t SET x=1 */ SELECT * FROM t",
            "SELECT \"update\" FROM \"delete\"",
            "WITH x AS (SELECT 1 AS a) SELECT * FROM x",
            "SHOW TABLES",
            "DESCRIBE users",
            "EXPLAIN SELECT * FROM users",
            "SELECT $$ ; DROP TABLE x; $$ AS body",
        ] {
            let a = assess(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert!(a.is_read_only, "{sql}");
            assert!(!a.requires_approval, "{sql}");
        }
    }

    #[test]
    fn read_only_rejects_write_and_multi_statement() {
        for sql in [
            "SELECT 1; DROP TABLE users",
            "SELECT * FROM t FOR UPDATE",
            "SELECT * FROM t INTO OUTFILE '/tmp/x'",
            "EXPLAIN ANALYZE DELETE FROM t",
            "SELECT 1; SELECT 2",
            "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
            "WITH x AS (SELECT 1) UPDATE t SET a = 1",
        ] {
            let res = assess(sql);
            match res {
                Err(_) => {}
                Ok(a) => assert!(!a.is_read_only, "{sql} should not be read-only"),
            }
        }
        assert!(assess("SELECT 1; DROP TABLE users").is_err());
        assert!(assess("SELECT * FROM t FOR UPDATE").is_err());
        assert!(assess("SELECT * FROM t INTO OUTFILE '/tmp/x'").is_err());
        assert!(assess("EXPLAIN ANALYZE DELETE FROM t").is_err());
        assert!(assess("  -- only comment").is_err());
        assert!(assess("SELECT 'unterminated").is_err());
    }

    #[test]
    fn simple_dml_does_not_need_approval() {
        let a = assess("INSERT INTO t(a) VALUES (1)").unwrap();
        assert_eq!(a.kind, SqlKind::Insert);
        assert!(!a.requires_approval);

        let a = assess("UPDATE t SET a = 1 WHERE id = 5").unwrap();
        assert_eq!(a.kind, SqlKind::Update);
        assert!(!a.requires_approval);

        let a = assess("DELETE FROM t WHERE id = 5 AND name = 'where'").unwrap();
        assert_eq!(a.kind, SqlKind::Delete);
        assert!(!a.requires_approval);

        // WHERE inside a subquery does not count as the outer WHERE.
        let a = assess("DELETE FROM t WHERE id IN (SELECT id FROM s WHERE x = 1)").unwrap();
        assert!(!a.requires_approval);

        // `UPDATE` as a quoted column name is fine in read-only queries.
        assert!(
            assess("SELECT `update` FROM `delete` WHERE id = 1")
                .unwrap()
                .is_read_only
        );
    }

    #[test]
    fn dangerous_dml_requires_approval() {
        for sql in [
            "UPDATE t SET a = 1",
            "DELETE FROM t",
            "UPDATE t SET a = 1 WHERE 1 = 1",
            "DELETE FROM t WHERE TRUE",
            "DELETE FROM t WHERE (1=1)",
            "UPDATE t SET a = 1 WHERE id = 1 OR 1 = 1",
            "DELETE FROM t WHERE 'a' = 'a'",
        ] {
            let a = assess(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert!(a.is_write, "{sql}");
            assert!(a.requires_approval, "{sql} should need approval");
            assert!(!a.reasons.is_empty(), "{sql}");
        }
        // A real condition after an always-true branch in AND is still not trivial.
        let a = assess("DELETE FROM t WHERE id = 1 AND 1 = 1").unwrap();
        assert!(!a.requires_approval);
    }

    #[test]
    fn ddl_and_privilege_require_approval() {
        for sql in [
            "DROP TABLE users",
            "TRUNCATE TABLE users",
            "ALTER TABLE users ADD COLUMN x INT",
            "CREATE INDEX idx ON users(email)",
            "GRANT ALL ON db.* TO 'u'@'%'",
            "REVOKE SELECT ON db.* FROM 'u'@'%'",
            "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE",
            "CALL do_something()",
            "COPY t FROM '/tmp/x.csv'",
        ] {
            let a = assess(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert!(a.is_write, "{sql}");
            assert!(a.requires_approval, "{sql} should need approval");
        }
    }

    #[test]
    fn unsupported_statements_are_rejected() {
        for sql in [
            "SET search_path TO public",
            "PRAGMA writable_schema = ON",
            "BEGIN",
            "COMMIT",
            "ATTACH DATABASE '/tmp/x.db' AS x",
            "USE other_db",
            "FOO BAR",
        ] {
            assert!(assess(sql).is_err(), "{sql} should be rejected");
        }
    }

    #[test]
    fn with_write_is_classified_as_write() {
        let a = assess("WITH x AS (SELECT 1) UPDATE t SET a = 1 WHERE id = 1").unwrap();
        assert_eq!(a.kind, SqlKind::Update);
        assert!(a.is_write);
        assert!(!a.requires_approval);
        let a = assess("WITH x AS (SELECT 1) DELETE FROM t").unwrap();
        assert_eq!(a.kind, SqlKind::Delete);
        assert!(a.requires_approval);
    }

    #[test]
    fn sql_rule_catalog_lists_all_rules() {
        let db = Db::open_in_memory().unwrap();
        let rules = list_rules(&db);
        assert_eq!(rules.len(), SQL_RULES.len());
        for id in [
            "sql.update.missing_where",
            "sql.delete.missing_where",
            "sql.update.trivial_where",
            "sql.delete.trivial_where",
            "sql.merge",
            "sql.create",
            "sql.alter",
            "sql.drop",
            "sql.truncate",
            "sql.grant",
            "sql.revoke",
            "sql.call",
            "sql.copy",
        ] {
            let rule = rules
                .iter()
                .find(|r| r.id == id)
                .unwrap_or_else(|| panic!("missing SQL rule {id}"));
            assert!(rule.enabled && rule.builtin);
            assert_eq!(rule.action, RuleAction::Approval);
            assert!(!rule.description.is_empty());
            assert!(!rule.example.is_empty());
        }
        assert!(!guardrails().is_empty());
    }

    #[test]
    fn sql_rules_can_be_disabled_and_reenabled() {
        let db = Db::open_in_memory().unwrap();
        // Disabling a rule skips its approval requirement.
        let updated = set_rule_enabled(&db, "sql.drop", false).unwrap();
        assert!(!updated.enabled);
        let a = assess_with_db(&db, "DROP TABLE users").unwrap();
        assert!(a.is_write);
        assert!(a.reasons.is_empty());
        assert!(!a.requires_approval);
        // Other rules stay active.
        let a = assess_with_db(&db, "TRUNCATE TABLE users").unwrap();
        assert!(a.requires_approval);
        assert_eq!(a.reasons[0].rule_id, "sql.truncate");
        let listed = list_rules(&db);
        assert!(!listed.iter().find(|r| r.id == "sql.drop").unwrap().enabled);
        assert!(
            listed
                .iter()
                .find(|r| r.id == "sql.truncate")
                .unwrap()
                .enabled
        );

        // Re-enabling restores approval, and the disabled list ends up empty.
        set_rule_enabled(&db, "sql.drop", true).unwrap();
        let a = assess_with_db(&db, "DROP TABLE users").unwrap();
        assert!(a.requires_approval);
        assert_eq!(a.reasons[0].rule_id, "sql.drop");
        assert!(db.disabled_sql_rules().is_empty());

        // Unknown rule IDs are rejected.
        assert!(set_rule_enabled(&db, "sql.nope", false).is_err());
    }

    #[test]
    fn disabled_dml_rules_fall_back_to_direct_write() {
        let db = Db::open_in_memory().unwrap();
        set_rule_enabled(&db, "sql.delete.missing_where", false).unwrap();
        let a = assess_with_db(&db, "DELETE FROM users").unwrap();
        assert!(a.is_write);
        assert!(!a.requires_approval);
        assert!(a.reasons.is_empty());
        // A different reason (trivial WHERE) is unaffected.
        set_rule_enabled(&db, "sql.delete.trivial_where", false).unwrap();
        let a = assess_with_db(&db, "DELETE FROM users WHERE TRUE").unwrap();
        assert!(!a.requires_approval);
    }

    #[test]
    fn sql_test_reports_validation_and_approval() {
        let db = Db::open_in_memory().unwrap();
        let r = test_sql(&db, "SELECT * FROM users WHERE id = 1");
        assert!(r.valid && r.is_read_only && !r.is_write && !r.requires_approval);
        assert_eq!(r.kind.as_deref(), Some("SELECT"));

        let r = test_sql(&db, "DELETE FROM users");
        assert!(r.valid && r.is_write && r.requires_approval);
        assert_eq!(r.kind.as_deref(), Some("DELETE"));
        assert_eq!(r.matches[0].rule_id, "sql.delete.missing_where");

        set_rule_enabled(&db, "sql.delete.missing_where", false).unwrap();
        let r = test_sql(&db, "DELETE FROM users");
        assert!(r.valid && r.is_write && !r.requires_approval && r.matches.is_empty());

        let r = test_sql(&db, "SET search_path TO public");
        assert!(!r.valid && r.error.is_some());
        assert!(!r.is_write && !r.requires_approval);
    }
}

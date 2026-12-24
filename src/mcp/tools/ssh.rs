//! SSH and shared gateway tools.

use crate::audit::truncate_chars;
use crate::audit::AuditEvent;
use crate::audit::AuditFilter;
use crate::db::HostRow;
use crate::gateway::audit_policy_alert;
use crate::gateway::create_approval;
use crate::gateway::execute_and_audit;
use crate::gateway::host_view;
use crate::gateway::list_host_views;
use crate::gateway::AppState;
use crate::models::ExecRequest;
use crate::models::HostView;
use crate::models::RuleAction;
use crate::models::RuleMatch;
use crate::models::MAX_OUTPUT_BYTES_LIMIT;
use crate::models::MIN_OUTPUT_BYTES_LIMIT;
use crate::policy;
use crate::ssh::SshErrorKind;
use serde_json::json;
use serde_json::Value;

use super::super::protocol::{
    optional_string, optional_u64, required_string, tool_err, tool_ok, RpcError, INTERNAL_ERROR,
};
use super::shared::format_exec_text;

fn host_brief(host: &HostRow) -> Value {
    json!({
        "id": host.id,
        "name": host.name,
        "environment_id": host.environment_id,
        "environment_name": host.environment_name,
        "address": format!("{}@{}:{}", host.username, host.host, host.port),
    })
}

fn lookup_error_text(err: crate::db::HostLookupError) -> String {
    match err {
        crate::db::HostLookupError::NotFound(id) => format!("未找到主机：{id}"),
        crate::db::HostLookupError::Ambiguous(name, candidates) => {
            format!(
                "主机名 {name} 在多个环境中存在，请通过 environment 参数指定（候选：{candidates}）"
            )
        }
    }
}

/// Dispatch a tool call. The boolean in the result is `true` when the tool
/// already wrote its own dedicated audit record (for example `ssh.exec`,
/// `policy.blocked` or `approval.requested`), in which case the generic
/// `mcp / tools/call` record is skipped so a single command does not appear
/// twice in the audit log.
pub(super) fn tool_list_environments(state: &AppState) -> Result<Value, RpcError> {
    let envs = state
        .db()
        .list_environments()
        .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("读取环境失败：{e}")))?;
    let hosts = list_host_views(state).unwrap_or_default();
    let mut out_envs = Vec::new();
    let mut lines = Vec::new();
    for env in envs {
        let env_hosts: Vec<Value> = hosts
            .iter()
            .filter(|h| h.environment_id == env.id)
            .map(|h| {
                json!({
                    "id": h.id,
                    "name": h.name,
                    "state": h.runtime.state,
                    "enabled": h.enabled,
                })
            })
            .collect();
        lines.push(format!(
            "- {} (id={}): {} 台主机{}",
            env.name,
            env.id,
            env.host_count,
            env.description
                .as_ref()
                .map(|d| format!(" — {d}"))
                .unwrap_or_default()
        ));
        out_envs.push(json!({
            "id": env.id,
            "name": env.name,
            "description": env.description,
            "host_count": env.host_count,
            "hosts": env_hosts,
        }));
    }
    let text = if lines.is_empty() {
        "尚未配置任何环境。".to_string()
    } else {
        lines.join("\n")
    };
    Ok(tool_ok(text, json!({"environments": out_envs})))
}

pub(super) fn tool_list_hosts(state: &AppState, args: &Value) -> Result<Value, RpcError> {
    let env_filter = optional_string(args, "environment")?;
    let hosts = list_host_views(state).map_err(|e| RpcError::new(INTERNAL_ERROR, e))?;
    let filtered: Vec<HostView> = if let Some(env_q) = env_filter {
        let envs = state
            .db()
            .list_environments()
            .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("读取环境失败：{e}")))?;
        let Some(env) = envs
            .into_iter()
            .find(|e| e.id == env_q || e.name.eq_ignore_ascii_case(env_q.trim()))
        else {
            let msg = format!("未找到环境：{env_q}");
            return Ok(tool_err(
                &msg,
                json!({"status": "error", "error": msg, "hosts": []}),
            ));
        };
        hosts
            .into_iter()
            .filter(|h| h.environment_id == env.id)
            .collect()
    } else {
        hosts
    };
    let mut lines = Vec::new();
    for h in &filtered {
        let target = format!("{}@{}:{}", h.username, h.host, h.port);
        lines.push(format!(
            "- [{}/{}] {} (id={}) state={}{} last_keepalive={}{}",
            h.environment_name,
            h.name,
            target,
            h.id,
            h.runtime.state,
            if h.enabled { "" } else { " (disabled)" },
            h.runtime.last_keepalive_at.as_deref().unwrap_or("never"),
            h.runtime
                .last_error
                .as_ref()
                .map(|e| format!(" last_error={e}"))
                .unwrap_or_default()
        ));
    }
    let text = if lines.is_empty() {
        "没有符合条件的主机。".to_string()
    } else {
        lines.join("\n")
    };
    Ok(tool_ok(text, json!({"hosts": filtered})))
}

pub(super) fn tool_host_status(state: &AppState, args: &Value) -> Result<Value, RpcError> {
    let host_ident = required_string(args, "host")?;
    let env = optional_string(args, "environment")?;
    match state.db().find_host(&host_ident, env.as_deref()) {
        Ok(row) => {
            let view = host_view(state, &row);
            let target = format!("{}@{}:{}", view.username, view.host, view.port);
            let text = format!(
                "[{}/{}] {} state={} connected_at={} last_keepalive_at={} keepalive_failures={} reconnect_attempts={} active_sessions={}{}",
                view.environment_name,
                view.name,
                target,
                view.runtime.state,
                view.runtime.connected_at.as_deref().unwrap_or("-"),
                view.runtime.last_keepalive_at.as_deref().unwrap_or("-"),
                view.runtime.keepalive_failures,
                view.runtime.reconnect_attempts,
                view.runtime.active_sessions,
                view.runtime
                    .last_error
                    .as_ref()
                    .map(|e| format!(" last_error={e}"))
                    .unwrap_or_default()
            );
            Ok(tool_ok(text, json!({"status": "ok", "host": view})))
        }
        Err(e) => {
            let msg = lookup_error_text(e);
            Ok(tool_err(
                &msg,
                json!({"status": "error", "error": msg, "executed": false}),
            ))
        }
    }
}

pub(super) async fn tool_ssh_exec(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    args: &Value,
) -> Result<(Value, bool), RpcError> {
    let host_ident = required_string(args, "host")?;
    let env = optional_string(args, "environment")?;
    let command = required_string(args, "command")?;
    let timeout_secs = optional_u64(args, "timeout_secs", 60, 1, 600)?;
    let max_output_bytes = optional_u64(
        args,
        "max_output_bytes",
        262_144,
        MIN_OUTPUT_BYTES_LIMIT as u64,
        MAX_OUTPUT_BYTES_LIMIT as u64,
    )? as usize;
    let justification = optional_string(args, "justification")?;
    if let Some(j) = &justification {
        if j.chars().count() > 1000 {
            return Err(RpcError::invalid("参数 justification 不能超过 1000 个字符"));
        }
    }

    let host = match state.db().find_host(&host_ident, env.as_deref()) {
        Ok(h) => h,
        Err(e) => {
            let msg = lookup_error_text(e);
            return Ok((
                tool_err(
                    &msg,
                    json!({"status": "error", "error": msg, "executed": false}),
                ),
                false,
            ));
        }
    };
    if !host.enabled {
        let msg = format!(
            "主机 {}/{} 已停用，无法执行命令",
            host.environment_name, host.name
        );
        return Ok((
            tool_err(
                &msg,
                json!({"status": "error", "error": msg, "executed": false, "host": host_brief(&host)}),
            ),
            false,
        ));
    }
    if command.trim().is_empty() {
        return Err(RpcError::invalid("参数 command 不能为空"));
    }

    // --- Policy evaluation (dangerous command interception) ---
    let matches = policy::evaluate_for_env(state.db(), Some(&host.environment_id), &command)
        .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("危险指令规则评估失败：{e}")))?;
    if !matches.is_empty() {
        let has_block = matches.iter().any(|m| m.action == RuleAction::Block);
        let has_approval = matches.iter().any(|m| m.action == RuleAction::Approval);
        if has_block || has_approval {
            return Ok(handle_dangerous_match(
                state,
                actor,
                source_ip,
                &host,
                &command,
                timeout_secs,
                max_output_bytes,
                justification.as_deref(),
                matches,
            ));
        }
        // Alert-only matches (including tier downgrades): record and proceed.
        audit_policy_alert(state, &host, &command, &matches, actor, source_ip, "mcp");
    }

    // --- Normal execution ---
    let req = ExecRequest {
        command: command.clone(),
        timeout_secs,
        max_output_bytes,
    };
    // Provenance recorded on the ssh.exec audit record (the generic mcp
    // tools/call record is skipped for ssh_exec to avoid one command showing
    // up twice in the audit log).
    let extra = json!({
        "via": "mcp",
        "justification": justification,
    });
    match execute_and_audit(state, &host, &req, actor, source_ip, extra).await {
        Ok(outcome) => {
            let structured = json!({
                "status": "executed",
                "executed": true,
                "approval_required": false,
                "host": host_brief(&host),
                "command": command,
                "exit_code": outcome.exit_code,
                "signal": outcome.signal,
                "timed_out": outcome.timed_out,
                "duration_ms": outcome.duration_ms,
                "stdout": outcome.stdout,
                "stderr": outcome.stderr,
                "stdout_truncated": outcome.stdout_truncated,
                "stderr_truncated": outcome.stderr_truncated,
            });
            let text = format!(
                "命令已在 {}/{} 上执行。\n{}",
                host.environment_name,
                host.name,
                format_exec_text(&outcome)
            );
            // execute_and_audit already wrote the ssh.exec record.
            Ok((tool_ok(text, structured), true))
        }
        Err(e) => {
            let msg = format!(
                "在 {}/{} 上执行命令失败：{}",
                host.environment_name, host.name, e.message
            );
            // execute_and_audit wrote an ssh.exec failure record.
            Ok((
                tool_err(
                    &msg,
                    json!({
                        "status": "error",
                        "executed": false,
                        "error": e.message,
                        "error_kind": format!("{:?}", e.kind).to_lowercase(),
                        "host": host_brief(&host),
                        "command": command,
                    }),
                ),
                true,
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_dangerous_match(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    host: &HostRow,
    command: &str,
    timeout_secs: u64,
    max_output_bytes: usize,
    justification: Option<&str>,
    matches: Vec<RuleMatch>,
) -> (Value, bool) {
    let block_rules: Vec<&RuleMatch> = matches
        .iter()
        .filter(|m| m.action == RuleAction::Block)
        .collect();

    if !block_rules.is_empty() {
        let rule_names: Vec<String> = block_rules
            .iter()
            .map(|m| format!("{}（{}）", m.rule_name, m.rule_id))
            .collect();
        let message = format!(
            "命令已被直接阻止规则拦截，不会执行，也不能通过审批绕过。命中规则：{}",
            rule_names.join("、")
        );
        let detail = json!({
            "outcome": "blocked",
            "host": host_brief(host),
            "matches": matches,
            "message": message,
        });
        let ev = AuditEvent::new("policy", "blocked", actor)
            .level("warn")
            .status("denied")
            .source_ip(source_ip.map(str::to_string))
            .host(
                &host.id,
                &host.name,
                &host.environment_id,
                &host.environment_name,
            )
            .command(command)
            .detail(detail);
        let _ = state.db().insert_audit(&ev);
        return (
            tool_err(
                format!(
                    "未执行（已阻止）：在 {}/{} 上运行该命令命中直接阻止规则：{}。请改用安全的替代方案，不要尝试绕过规则。",
                    host.environment_name,
                    host.name,
                    rule_names.join("、")
                ),
                json!({
                    "status": "blocked",
                    "executed": false,
                    "approval_allowed": false,
                    "host": host_brief(host),
                    "command": command,
                    "matches": matches,
                    "message": message,
                }),
            ),
            true,
        );
    }

    // Approval flow: never execute now; create a pending request instead.
    let timeout_secs = timeout_secs.max(1);
    let req = ExecRequest {
        command: command.to_string(),
        timeout_secs,
        max_output_bytes,
    };
    match create_approval(state, host, &req, &matches, actor, source_ip, justification) {
        Ok(view) => {
            let rule_names: Vec<String> = matches
                .iter()
                .map(|m| format!("{}（{}）", m.rule_name, m.rule_id))
                .collect();
            let text = format!(
                "未执行：命令命中危险指令规则，已被拦截并创建人工审批单。\n\
                 approval_id: {}\n\
                 目标主机: {}/{}\n\
                 命中规则: {}\n\
                 过期时间: {}（超时 {} 秒；超时未处理将自动拒绝，命令不会执行）\n\
                 接下来请调用 get_approval(approval_id=\"{}\") 查询结果：人工批准后系统会自动执行原命令并返回 stdout/stderr/exit_code；被拒绝或超时则不会执行。不要假设命令已执行，也不要重复提交同一命令。",
                view.id,
                host.environment_name,
                host.name,
                rule_names.join("、"),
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
                        "host": host_brief(host),
                        "command": command,
                        "justification": view.justification,
                        "matches": matches,
                        "message": "命中危险指令规则，命令未执行；等待人工在管理界面批准后由网关自动执行，超时未处理自动拒绝。",
                    }),
                ),
                true,
            )
        }
        Err(e) => (
            tool_err(
                format!("创建审批单失败，命令未执行：{e}"),
                json!({
                    "status": "error",
                    "executed": false,
                    "error": e,
                    "host": host_brief(host),
                    "command": command,
                    "matches": matches,
                }),
            ),
            false,
        ),
    }
}

pub(super) async fn tool_reconnect_host(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    args: &Value,
) -> Result<Value, RpcError> {
    let host_ident = required_string(args, "host")?;
    let env = optional_string(args, "environment")?;
    let host = match state.db().find_host(&host_ident, env.as_deref()) {
        Ok(h) => h,
        Err(e) => {
            let msg = lookup_error_text(e);
            return Ok(tool_err(&msg, json!({"status": "error", "error": msg})));
        }
    };
    match state
        .manager()
        .reconnect_host(&host.id, actor, source_ip)
        .await
    {
        Ok(row) => {
            let view = host_view(state, &row);
            let text = format!(
                "主机 {}/{} 重连成功，当前状态：{}。",
                view.environment_name, view.name, view.runtime.state
            );
            Ok(tool_ok(text, json!({"status": "connected", "host": view})))
        }
        Err(e) => {
            let msg = format!(
                "重连 {}/{} 失败：{}",
                host.environment_name, host.name, e.message
            );
            Ok(tool_err(
                &msg,
                json!({
                    "status": "error",
                    "error": e.message,
                    "error_kind": match e.kind {
                        SshErrorKind::Disabled => "disabled",
                        SshErrorKind::NotFound => "not_found",
                        SshErrorKind::Config => "config",
                        SshErrorKind::Connection => "connection",
                        SshErrorKind::Busy => "busy",
                        SshErrorKind::Internal => "internal",
                    },
                    "host": host_brief(&host),
                }),
            ))
        }
    }
}

pub(super) fn tool_list_audit_logs(state: &AppState, args: &Value) -> Result<Value, RpcError> {
    let limit = optional_u64(args, "limit", 20, 1, 100)?;
    let offset = optional_u64(args, "offset", 0, 0, 1_000_000)?;
    let category = optional_string(args, "category")?;
    let status = optional_string(args, "status")?;
    let environment = optional_string(args, "environment")?;
    let host = optional_string(args, "host")?;

    let env_row = if let Some(env_q) = environment.as_deref() {
        let envs = state
            .db()
            .list_environments()
            .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("读取环境失败：{e}")))?;
        match envs
            .into_iter()
            .find(|e| e.id == env_q || e.name.eq_ignore_ascii_case(env_q.trim()))
        {
            Some(e) => Some(e),
            None => {
                let msg = format!("未找到环境：{env_q}");
                return Ok(tool_err(
                    &msg,
                    json!({"status": "error", "error": msg, "logs": []}),
                ));
            }
        }
    } else {
        None
    };

    let mut host_id = None;
    if let Some(host_q) = host.as_deref() {
        let env_name = env_row.as_ref().map(|e| e.name.as_str());
        match state.db().find_host(host_q, env_name) {
            Ok(h) => host_id = Some(h.id),
            Err(e) => {
                let msg = lookup_error_text(e);
                return Ok(tool_err(
                    &msg,
                    json!({"status": "error", "error": msg, "logs": []}),
                ));
            }
        }
    }

    let filter = AuditFilter {
        category,
        status,
        level: None,
        environment_id: env_row.map(|e| e.id),
        host_id,
        q: None,
        since: None,
        limit: Some(limit as i64),
        offset: Some(offset as i64),
    };
    let page = state
        .db()
        .query_audit(&filter)
        .map_err(|e| RpcError::new(INTERNAL_ERROR, format!("查询审计日志失败：{e}")))?;
    let mut lines = Vec::new();
    for log in &page.items {
        lines.push(format!(
            "#{} {} [{}] {}.{} status={} actor={} host={}{}",
            log.id,
            log.ts,
            log.level,
            log.category,
            log.action,
            log.status,
            log.actor,
            log.host_name.as_deref().unwrap_or("-"),
            log.command
                .as_ref()
                .map(|c| format!(" cmd={}", truncate_chars(c, 120)))
                .unwrap_or_default()
        ));
    }
    let text = if lines.is_empty() {
        "没有符合条件的审计日志。".to_string()
    } else {
        format!(
            "共 {} 条，返回第 {} 条起 {} 条：\n{}",
            page.total,
            offset + 1,
            page.items.len(),
            lines.join("\n")
        )
    };
    Ok(tool_ok(
        text,
        json!({
            "total": page.total,
            "limit": page.limit,
            "offset": page.offset,
            "logs": page.items,
        }),
    ))
}

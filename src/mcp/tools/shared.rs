//! Tools shared by both SSH and database endpoints.

use crate::audit::truncate_chars;
use crate::audit::AuditEvent;
use crate::gateway::refresh_approval;
use crate::gateway::AppState;
use crate::gateway::McpAuth;
use crate::models::ApprovalStatus;
use crate::models::ApprovalView;
use crate::models::ExecOutcome;
use serde_json::json;
use serde_json::Value;

use super::super::protocol::{required_string, tool_err, tool_ok, RpcError, INTERNAL_ERROR};

pub(super) fn format_exec_text(outcome: &ExecOutcome) -> String {
    let mut s = format!(
        "exit_code={} duration_ms={}{}{}\n",
        outcome
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "null".into()),
        outcome.duration_ms,
        if outcome.timed_out {
            " timed_out=true"
        } else {
            ""
        },
        outcome
            .signal
            .as_ref()
            .map(|sig| format!(" signal={sig}"))
            .unwrap_or_default()
    );
    if !outcome.stdout.is_empty() {
        s.push_str("--- stdout ---\n");
        s.push_str(&outcome.stdout);
        if !s.ends_with('\n') {
            s.push('\n');
        }
        if outcome.stdout_truncated {
            s.push_str("[stdout truncated]\n");
        }
    }
    if !outcome.stderr.is_empty() {
        s.push_str("--- stderr ---\n");
        s.push_str(&outcome.stderr);
        if !s.ends_with('\n') {
            s.push('\n');
        }
        if outcome.stderr_truncated {
            s.push_str("[stderr truncated]\n");
        }
    }
    if outcome.timed_out {
        s.push_str(
            "[command timed out; remote process was interrupted with SIGINT where supported]\n",
        );
    }
    s
}

pub(super) fn approval_structured(view: &ApprovalView) -> Value {
    let is_db = view.kind == "db";
    let db_result_json = view
        .db_result
        .as_ref()
        .and_then(|r| serde_json::to_value(r).ok());
    let ssh_result_json = view
        .result
        .as_ref()
        .and_then(|r| serde_json::to_value(r).ok());
    let mut structured = json!({
        "status": view.status.as_str(),
        "kind": view.kind,
        "approval_id": view.id,
        "command": view.command,
        "sql": if is_db { Value::String(view.command.clone()) } else { Value::Null },
        "host": {
            "id": view.host_id,
            "name": view.host_name,
            "environment_id": view.environment_id,
            "environment_name": view.environment_name,
        },
        "datasource": if is_db {
            json!({
                "id": view.datasource_id,
                "name": view.datasource_name,
                "environment_id": view.environment_id,
                "environment_name": view.environment_name,
            })
        } else {
            Value::Null
        },
        "database": view.database,
        "requester": view.requester,
        "source_ip": view.source_ip,
        "justification": view.justification,
        "created_at": view.created_at,
        "expires_at": view.expires_at,
        "timeout_secs": view.timeout_secs,
        "matches": view.matches,
        "decided_at": view.decided_at,
        "decided_by": view.decided_by,
        "decision_note": view.decision_note,
        "executed": view.status == ApprovalStatus::Approved,
        "result": if is_db { db_result_json.clone() } else { ssh_result_json },
        "db_result": db_result_json,
        "error": view.error,
    });
    let message = match view.status {
        ApprovalStatus::Pending => "等待人工审批；超时未处理将自动拒绝。",
        ApprovalStatus::Approving => "人工已批准，正在执行，请稍后再次查询。",
        ApprovalStatus::Approved => "人工已批准并已执行。",
        ApprovalStatus::Failed => "人工已批准，但执行失败。",
        ApprovalStatus::Rejected => "审批已被人工拒绝，未执行。",
        ApprovalStatus::Expired => "超时未处理，系统已自动拒绝，未执行。",
    };
    structured["message"] = json!(message);
    structured
}

fn approval_not_found(id: &str) -> Result<Value, RpcError> {
    let msg = format!("审批单不存在：{id}");
    Ok(tool_err(
        &msg,
        json!({"status": "not_found", "approval_id": id, "error": msg, "executed": false}),
    ))
}

pub(super) fn tool_get_approval(
    state: &AppState,
    auth: &McpAuth,
    source_ip: Option<&str>,
    args: &Value,
) -> Result<Value, RpcError> {
    let id = required_string(args, "approval_id")?;
    let id = id.trim();
    // Ownership is checked on the raw row before any command/SQL/output is
    // rendered. Legacy rows without a binding token_id and other tokens'
    // approvals both return the same `not_found` response to avoid existence
    // enumeration.
    let row = match state.db().get_approval(id) {
        Ok(Some(row)) => row,
        Ok(None) => return approval_not_found(id),
        Err(e) => {
            return Err(RpcError::new(
                INTERNAL_ERROR,
                format!("读取审批单失败：{e}"),
            ))
        }
    };
    if row.requester_token_id.as_deref() != Some(auth.token_id.as_str()) {
        let ev = AuditEvent::new("security", "mcp.forbidden", &auth.actor)
            .level("warn")
            .status("denied")
            .source_ip(source_ip.map(str::to_string))
            .detail(json!({
                "tool": "get_approval",
                "approval_id": id,
                "reason": "approval_not_owned",
            }));
        let _ = state.db().insert_audit(&ev);
        return approval_not_found(id);
    }
    let view = match refresh_approval(state, id) {
        Ok(Some(v)) => v,
        Ok(None) => return approval_not_found(id),
        Err(e) => return Err(RpcError::new(INTERNAL_ERROR, e)),
    };
    let structured = approval_structured(&view);
    let is_db = view.kind == "db";
    let target_line = if is_db {
        format!(
            "目标数据源：{}/{}{}\nSQL：{}",
            view.environment_name.as_deref().unwrap_or("-"),
            view.datasource_name.as_deref().unwrap_or("-"),
            view.database
                .as_ref()
                .map(|d| format!("（数据库：{d}）"))
                .unwrap_or_default(),
            truncate_chars(&view.command, 800)
        )
    } else {
        format!(
            "目标主机：{}/{}\n命令：{}",
            view.environment_name.as_deref().unwrap_or("-"),
            view.host_name,
            truncate_chars(&view.command, 500)
        )
    };
    let header = format!(
        "审批单 {}（{}）状态：{}（{}）\n{}\n",
        view.id,
        if is_db {
            "数据库写入"
        } else {
            "SSH 命令"
        },
        view.status.as_str(),
        crate::gateway::status_label(view.status),
        target_line
    );
    match view.status {
        ApprovalStatus::Pending => Ok(tool_ok(
            format!(
                "{header}尚未处理。审批截止时间 {}{}。请稍后再次调用 get_approval 查询；超时未处理会自动拒绝且不会执行命令。",
                view.expires_at,
                view.justification
                    .as_ref()
                    .map(|j| format!("\n申请说明：{j}"))
                    .unwrap_or_default()
            ),
            structured,
        )),
        ApprovalStatus::Approving => Ok(tool_ok(
            format!("{header}人工已批准，命令正在执行，请稍后再次查询。"),
            structured,
        )),
        ApprovalStatus::Approved => {
            if let Some(res) = &view.db_result {
                return Ok(tool_ok(
                    format!(
                        "{header}人工已批准并执行（批准人：{}，时间：{}）。\n{}（{}，影响 {} 行，耗时 {} ms）",
                        view.decided_by.as_deref().unwrap_or("-"),
                        view.decided_at.as_deref().unwrap_or("-"),
                        res.statement_kind,
                        res.message,
                        res.affected_rows,
                        res.duration_ms
                    ),
                    structured,
                ));
            }
            let outcome = view.result.clone().unwrap_or_default();
            Ok(tool_ok(
                format!(
                    "{header}人工已批准并执行（批准人：{}，时间：{}）。\n{}",
                    view.decided_by.as_deref().unwrap_or("-"),
                    view.decided_at.as_deref().unwrap_or("-"),
                    format_exec_text(&outcome)
                ),
                structured,
            ))
        }
        ApprovalStatus::Failed => Ok(tool_err(
            format!(
                "{header}人工已批准，但命令执行失败：{}",
                view.error.as_deref().unwrap_or("未知错误")
            ),
            structured,
        )),
        ApprovalStatus::Rejected => Ok(tool_err(
            format!(
                "{header}已被人工拒绝，命令未执行。拒绝人：{}，时间：{}，备注：{}",
                view.decided_by.as_deref().unwrap_or("-"),
                view.decided_at.as_deref().unwrap_or("-"),
                view.decision_note.as_deref().unwrap_or("无")
            ),
            structured,
        )),
        ApprovalStatus::Expired => Ok(tool_err(
            format!(
                "{header}超时未处理，系统已于 {} 自动拒绝（deadline {}），命令未执行。",
                view.decided_at.as_deref().unwrap_or("-"),
                view.expires_at
            ),
            structured,
        )),
    }
}

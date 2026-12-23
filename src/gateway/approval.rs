//! Human approval workflow: request -> decision -> execute or auto-reject.

// `ApprovalActionError` carries `ApprovalView` so callers can render the
// rejected/expired approval without an extra query; boxing it would change the
// public error shape used by the REST layer.
#![allow(clippy::result_large_err)]

use super::execute_and_audit;
use crate::audit::truncate_chars;
use crate::audit::AuditEvent;
use crate::db::format_iso;
use crate::db::new_id;
use crate::db::now_iso;
use crate::db::HostRow;
use crate::models::ApprovalPage;
use crate::models::ApprovalRow;
use crate::models::ApprovalStatus;
use crate::models::ApprovalView;
use crate::models::DataSourceRow;
use crate::models::ExecRequest;
use crate::models::RuleMatch;
use crate::ssh::SshError;
use crate::ssh::SshErrorKind;
use chrono::Utc;
use serde_json::json;
use serde_json::Value;

use super::AppState;

// ---------------------------------------------------------------------------
// Approval workflow
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum ApprovalActionError {
    NotFound,
    Expired(ApprovalView),
    Conflict(ApprovalView),
    Internal(String),
}

impl ApprovalActionError {
    pub fn message(&self) -> String {
        match self {
            ApprovalActionError::NotFound => "审批单不存在".into(),
            ApprovalActionError::Expired(v) => {
                format!("审批单已超时（{}），系统已自动拒绝，无法再执行", v.id)
            }
            ApprovalActionError::Conflict(v) => format!(
                "审批单当前状态为 {}，无法执行该操作",
                status_label(v.status)
            ),
            ApprovalActionError::Internal(m) => m.clone(),
        }
    }
}

pub fn status_label(status: ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "待审批",
        ApprovalStatus::Approving => "执行中",
        ApprovalStatus::Approved => "已批准并执行",
        ApprovalStatus::Failed => "执行失败",
        ApprovalStatus::Rejected => "已拒绝",
        ApprovalStatus::Expired => "超时自动拒绝",
    }
}

fn approval_audit_base(
    action: &str,
    actor: &str,
    view: &ApprovalView,
    source_ip: Option<&str>,
) -> AuditEvent {
    let mut ev = AuditEvent::new("approval", action, actor)
        .source_ip(source_ip.map(str::to_string))
        .command(&view.command);
    if view.kind == "db" {
        if let (Some(did), Some(dname)) = (&view.datasource_id, &view.datasource_name) {
            ev = ev.datasource(
                did,
                dname,
                view.environment_id.as_deref().unwrap_or(""),
                view.environment_name.as_deref().unwrap_or(""),
            );
        }
        return ev;
    }
    if let (Some(eid), hid) = (&view.environment_id, &view.host_id) {
        ev = ev.host(
            hid,
            &view.host_name,
            eid,
            view.environment_name.as_deref().unwrap_or(""),
        );
    } else {
        ev.environment_id = view.environment_id.clone();
        ev.environment_name = view.environment_name.clone();
        ev.host_id = Some(view.host_id.clone());
        ev.host_name = Some(view.host_name.clone());
    }
    ev
}

fn approval_audit_detail(approval_id: &str, requested_by: &str) -> Value {
    json!({
        "approval_id": approval_id,
        "requested_by": requested_by,
    })
}

/// Create an approval request for a command that matched at least one
/// approval-action rule. The command is NOT executed here.
#[allow(clippy::too_many_arguments)]
pub fn create_approval(
    state: &AppState,
    host: &HostRow,
    req: &ExecRequest,
    matches: &[RuleMatch],
    requester: &str,
    source_ip: Option<&str>,
    justification: Option<&str>,
) -> Result<ApprovalView, String> {
    let timeout_secs = state.db().approval_timeout_secs();
    let now = Utc::now();
    let expires_at = now + chrono::Duration::seconds(timeout_secs as i64);
    let id = new_id();
    let justification = justification
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 1000));
    let row = ApprovalRow {
        id: id.clone(),
        kind: "ssh".into(),
        created_at: format_iso(now),
        expires_at: format_iso(expires_at),
        status: ApprovalStatus::Pending.as_str().to_string(),
        host_id: host.id.clone(),
        host_name: host.name.clone(),
        environment_id: Some(host.environment_id.clone()),
        environment_name: Some(host.environment_name.clone()),
        datasource_id: None,
        datasource_name: None,
        database: None,
        requester: requester.to_string(),
        source_ip: source_ip.map(str::to_string),
        justification: justification.clone(),
        command: req.command.clone(),
        timeout_secs,
        max_output_bytes: req.max_output_bytes,
        matches: serde_json::to_value(matches).unwrap_or_else(|_| json!([])),
        decided_at: None,
        decided_by: None,
        decision_note: None,
        result: None,
        error: None,
    };
    state
        .db()
        .insert_approval(&row)
        .map_err(|e| format!("创建审批单失败：{e}"))?;
    let view = row.into_view();
    let detail = json!({
        "approval_id": id,
        "expires_at": view.expires_at,
        "timeout_secs": timeout_secs,
        "requested_by": requester,
        "justification": justification,
        "matches": matches,
        "message": "命中危险指令规则，命令已拦截并进入人工审批；超时未处理将自动拒绝",
    });
    let ev = approval_audit_base("requested", requester, &view, source_ip)
        .level("warn")
        .status("pending")
        .detail(detail);
    let _ = state.db().insert_audit(&ev);
    Ok(view)
}

/// Create an approval request for a dangerous database write statement. The
/// SQL is NOT executed here; it runs only after an administrator approves.
#[allow(clippy::too_many_arguments)]
pub fn create_db_approval(
    state: &AppState,
    ds: &DataSourceRow,
    database: Option<&str>,
    sql: &str,
    requester: &str,
    source_ip: Option<&str>,
    justification: Option<&str>,
    matches: &[RuleMatch],
) -> Result<ApprovalView, String> {
    let timeout_secs = state.db().approval_timeout_secs();
    let now = Utc::now();
    let expires_at = now + chrono::Duration::seconds(timeout_secs as i64);
    let id = new_id();
    let justification = justification
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 1000));
    let row = ApprovalRow {
        id: id.clone(),
        kind: "db".into(),
        created_at: format_iso(now),
        expires_at: format_iso(expires_at),
        status: ApprovalStatus::Pending.as_str().to_string(),
        host_id: String::new(),
        host_name: String::new(),
        environment_id: Some(ds.environment_id.clone()),
        environment_name: Some(ds.environment_name.clone()),
        datasource_id: Some(ds.id.clone()),
        datasource_name: Some(ds.name.clone()),
        database: database.map(str::to_string),
        requester: requester.to_string(),
        source_ip: source_ip.map(str::to_string),
        justification: justification.clone(),
        command: sql.to_string(),
        timeout_secs,
        max_output_bytes: 0,
        matches: serde_json::to_value(matches).unwrap_or_else(|_| json!([])),
        decided_at: None,
        decided_by: None,
        decision_note: None,
        result: None,
        error: None,
    };
    state
        .db()
        .insert_approval(&row)
        .map_err(|e| format!("创建审批单失败：{e}"))?;
    let view = row.into_view();
    let detail = json!({
        "approval_id": id,
        "kind": "db",
        "datasource_id": ds.id,
        "datasource_name": ds.name,
        "database": database,
        "expires_at": view.expires_at,
        "timeout_secs": timeout_secs,
        "requested_by": requester,
        "justification": justification,
        "matches": matches,
        "message": "数据库写入语句命中危险操作规则，已转入人工审批；超时未处理将自动拒绝",
    });
    let ev = approval_audit_base("requested", requester, &view, source_ip)
        .level("warn")
        .status("pending")
        .detail(detail);
    let _ = state.db().insert_audit(&ev);
    Ok(view)
}

async fn approve_db_approval(
    state: &AppState,
    row: &ApprovalRow,
    approver: &str,
    note: Option<&str>,
    source_ip: Option<&str>,
) -> Result<ApprovalView, ApprovalActionError> {
    let db = state.db();
    let before = row.clone().into_view();
    let extra = json!({
        "approval_id": row.id,
        "requested_by": row.requester,
        "approved_by": approver,
        "decision_note": note,
        "approval_kind": "db",
    });
    let outcome: Result<crate::models::DbExecResult, crate::dbconn::DbError> =
        match row.datasource_id.as_deref() {
            Some(ds_id) => match db.get_datasource(ds_id) {
                Ok(Some(ds)) => {
                    state
                        .db_sources()
                        .execute_write_audited(
                            &ds,
                            row.database.as_deref(),
                            &row.command,
                            approver,
                            source_ip,
                            extra,
                        )
                        .await
                }
                Ok(None) => Err(crate::dbconn::DbError {
                    kind: crate::dbconn::DbErrorKind::NotFound,
                    message: "数据源已不存在，无法执行已批准的 SQL".into(),
                }),
                Err(e) => Err(crate::dbconn::DbError {
                    kind: crate::dbconn::DbErrorKind::Internal,
                    message: format!("读取数据源配置失败：{e}"),
                }),
            },
            None => Err(crate::dbconn::DbError {
                kind: crate::dbconn::DbErrorKind::Config,
                message: "审批单缺少目标数据源".into(),
            }),
        };

    match outcome {
        Ok(res) => {
            let res_json = serde_json::to_value(&res).ok();
            if let Err(e) =
                db.finalize_approval(&row.id, ApprovalStatus::Approved, res_json.as_ref(), None)
            {
                tracing::error!("failed to finalize approved db approval {}: {e}", row.id);
            }
            let mut detail = approval_audit_detail(&row.id, &row.requester);
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("kind".into(), json!("db"));
                obj.insert("decided_by".into(), json!(approver));
                obj.insert("decision_note".into(), json!(note));
                obj.insert("statement_kind".into(), json!(res.statement_kind));
                obj.insert("affected_rows".into(), json!(res.affected_rows));
                obj.insert("duration_ms".into(), json!(res.duration_ms));
                obj.insert("action".into(), json!("approved_and_executed"));
            }
            let ev = approval_audit_base("approved", approver, &before, source_ip)
                .level("info")
                .status("success")
                .duration_ms(res.duration_ms)
                .detail(detail);
            let _ = db.insert_audit(&ev);
        }
        Err(e) => {
            if let Err(err) =
                db.finalize_approval(&row.id, ApprovalStatus::Failed, None, Some(&e.message))
            {
                tracing::error!("failed to finalize failed db approval {}: {err}", row.id);
            }
            let mut detail = approval_audit_detail(&row.id, &row.requester);
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("kind".into(), json!("db"));
                obj.insert("decided_by".into(), json!(approver));
                obj.insert("decision_note".into(), json!(note));
                obj.insert("error".into(), json!(e.message));
                obj.insert("action".into(), json!("approved_but_execution_failed"));
            }
            let ev = approval_audit_base("approved", approver, &before, source_ip)
                .level("error")
                .status("error")
                .detail(detail);
            let _ = db.insert_audit(&ev);
        }
    }

    state
        .db()
        .get_approval(&row.id)
        .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
        .map(ApprovalRow::into_view)
        .ok_or(ApprovalActionError::NotFound)
}

fn audit_approval_expired(state: &AppState, row: &ApprovalRow) {
    let view = row.clone().into_view();
    let mut detail = approval_audit_detail(&view.id, &view.requester);
    if let Some(obj) = detail.as_object_mut() {
        obj.insert("expires_at".into(), json!(view.expires_at));
        obj.insert("decided_by".into(), json!("system"));
        obj.insert(
            "message".into(),
            json!("审批超时未处理，系统自动拒绝，命令未执行"),
        );
    }
    let ev = approval_audit_base("expired", "system", &view, None)
        .level("warn")
        .status("denied")
        .detail(detail);
    let _ = state.db().insert_audit(&ev);
}

/// Expire all due pending approvals. Called by the reaper task.
pub fn expire_due_approvals_once(state: &AppState) -> Result<usize, String> {
    let now = now_iso();
    let expired = state
        .db()
        .expire_due_approvals(&now)
        .map_err(|e| format!("超时审批扫描失败：{e}"))?;
    let count = expired.len();
    for row in expired {
        audit_approval_expired(state, &row);
    }
    Ok(count)
}

/// Load an approval and lazily expire it when its deadline has passed, so that
/// API/MCP clients never observe a stale "pending" state between reaper ticks.
pub fn refresh_approval(state: &AppState, id: &str) -> Result<Option<ApprovalView>, String> {
    let Some(row) = state
        .db()
        .get_approval(id)
        .map_err(|e| format!("读取审批单失败：{e}"))?
    else {
        return Ok(None);
    };
    if row.status == "pending" {
        let now = now_iso();
        if state
            .db()
            .expire_approval_if_due(id, &now)
            .map_err(|e| format!("更新审批单失败：{e}"))?
        {
            audit_approval_expired(state, &row);
            let fresh = state
                .db()
                .get_approval(id)
                .map_err(|e| format!("读取审批单失败：{e}"))?
                .map(ApprovalRow::into_view);
            return Ok(fresh);
        }
    }
    Ok(Some(row.into_view()))
}

pub fn list_approvals(
    state: &AppState,
    status: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<ApprovalPage, String> {
    // Lazily expire anything due before listing.
    expire_due_approvals_once(state)?;
    state
        .db()
        .list_approvals(status, limit, offset)
        .map_err(|e| format!("读取审批列表失败：{e}"))
}

/// Approve a pending request AND execute its exact stored command. The pending
/// state is claimed atomically, so double clicks or concurrent requests can
/// never execute twice. If execution fails, the approval ends in `failed`.
pub async fn approve_approval(
    state: &AppState,
    id: &str,
    approver: &str,
    note: Option<&str>,
    source_ip: Option<&str>,
) -> Result<ApprovalView, ApprovalActionError> {
    let db = state.db();
    let row = db
        .get_approval(id)
        .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
        .ok_or(ApprovalActionError::NotFound)?;

    if row.status != "pending" {
        let view = row.into_view();
        return if view.status == ApprovalStatus::Expired {
            Err(ApprovalActionError::Expired(view))
        } else {
            Err(ApprovalActionError::Conflict(view))
        };
    }

    let now = now_iso();
    // First give the expiry path a chance: an overdue request must never run.
    if db
        .expire_approval_if_due(id, &now)
        .map_err(|e| ApprovalActionError::Internal(format!("更新审批单失败：{e}")))?
    {
        audit_approval_expired(state, &row);
        let view = refresh_approval(state, id)
            .ok()
            .flatten()
            .unwrap_or_else(|| row.clone().into_view());
        return Err(ApprovalActionError::Expired(view));
    }

    let claimed = db
        .claim_approval(id, &now, approver)
        .map_err(|e| ApprovalActionError::Internal(format!("锁定审批单失败：{e}")))?;
    if !claimed {
        let latest = refresh_approval(state, id).ok().flatten();
        return match latest {
            Some(v) if v.status == ApprovalStatus::Expired => Err(ApprovalActionError::Expired(v)),
            Some(v) => Err(ApprovalActionError::Conflict(v)),
            None => Err(ApprovalActionError::NotFound),
        };
    }

    let note = note
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 500));
    if let Some(n) = &note {
        let _ = db.set_approval_note(id, n);
    }

    if row.kind == "db" {
        return approve_db_approval(state, &row, approver, note.as_deref(), source_ip).await;
    }

    let req = ExecRequest {
        command: row.command.clone(),
        timeout_secs: row.timeout_secs,
        max_output_bytes: row.max_output_bytes,
    };
    let extra = json!({
        "approval_id": id,
        "requested_by": row.requester,
        "approved_by": approver,
        "decision_note": note,
    });

    let outcome = match db.get_host_row(&row.host_id) {
        Ok(Some(host)) => execute_and_audit(state, &host, &req, approver, source_ip, extra).await,
        Ok(None) => Err(SshError {
            kind: SshErrorKind::NotFound,
            message: "主机已不存在，无法执行已批准的命令".into(),
        }),
        Err(e) => Err(SshError {
            kind: SshErrorKind::Internal,
            message: format!("读取主机配置失败：{e}"),
        }),
    };

    let before = row.clone().into_view();
    match outcome {
        Ok(exec) => {
            let exec_json = serde_json::to_value(&exec).ok();
            if let Err(e) =
                db.finalize_approval(id, ApprovalStatus::Approved, exec_json.as_ref(), None)
            {
                tracing::error!("failed to finalize approved approval {id}: {e}");
            }
            let mut detail = approval_audit_detail(id, &row.requester);
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("decided_by".into(), json!(approver));
                obj.insert("decision_note".into(), json!(note));
                obj.insert("exit_code".into(), json!(exec.exit_code));
                obj.insert("timed_out".into(), json!(exec.timed_out));
                obj.insert("duration_ms".into(), json!(exec.duration_ms));
                obj.insert("action".into(), json!("approved_and_executed"));
            }
            let level = if exec.timed_out { "warn" } else { "info" };
            let ev = approval_audit_base("approved", approver, &before, source_ip)
                .level(level)
                .status("success")
                .duration_ms(exec.duration_ms)
                .exit_code(exec.exit_code)
                .detail(detail);
            let _ = db.insert_audit(&ev);
        }
        Err(e) => {
            if let Err(err) =
                db.finalize_approval(id, ApprovalStatus::Failed, None, Some(&e.message))
            {
                tracing::error!("failed to finalize failed approval {id}: {err}");
            }
            let mut detail = approval_audit_detail(id, &row.requester);
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("decided_by".into(), json!(approver));
                obj.insert("decision_note".into(), json!(note));
                obj.insert("error".into(), json!(e.message));
                obj.insert("action".into(), json!("approved_but_execution_failed"));
            }
            let ev = approval_audit_base("approved", approver, &before, source_ip)
                .level("error")
                .status("error")
                .detail(detail);
            let _ = db.insert_audit(&ev);
        }
    }

    state
        .db()
        .get_approval(id)
        .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
        .map(ApprovalRow::into_view)
        .ok_or(ApprovalActionError::NotFound)
}

/// Reject a pending request. Overdue requests are transitioned to `expired`
/// (auto-rejected) instead of `rejected`.
pub fn reject_approval(
    state: &AppState,
    id: &str,
    rejecter: &str,
    note: Option<&str>,
    source_ip: Option<&str>,
) -> Result<ApprovalView, ApprovalActionError> {
    let db = state.db();
    let row = db
        .get_approval(id)
        .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
        .ok_or(ApprovalActionError::NotFound)?;

    if row.status != "pending" {
        let view = row.into_view();
        return if view.status == ApprovalStatus::Expired {
            Err(ApprovalActionError::Expired(view))
        } else {
            Err(ApprovalActionError::Conflict(view))
        };
    }

    let now = now_iso();
    if db
        .expire_approval_if_due(id, &now)
        .map_err(|e| ApprovalActionError::Internal(format!("更新审批单失败：{e}")))?
    {
        audit_approval_expired(state, &row);
        let view = refresh_approval(state, id)
            .ok()
            .flatten()
            .unwrap_or_else(|| row.clone().into_view());
        return Err(ApprovalActionError::Expired(view));
    }

    let note = note
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 500));
    let changed = db
        .reject_approval(id, &now, rejecter, note.as_deref())
        .map_err(|e| ApprovalActionError::Internal(format!("更新审批单失败：{e}")))?;
    if !changed {
        let latest = refresh_approval(state, id).ok().flatten();
        return match latest {
            Some(v) if v.status == ApprovalStatus::Expired => Err(ApprovalActionError::Expired(v)),
            Some(v) => Err(ApprovalActionError::Conflict(v)),
            None => Err(ApprovalActionError::NotFound),
        };
    }

    let view = row.into_view();
    let mut detail = approval_audit_detail(id, &view.requester);
    if let Some(obj) = detail.as_object_mut() {
        obj.insert("decided_by".into(), json!(rejecter));
        obj.insert("decision_note".into(), json!(note));
        obj.insert("message".into(), json!("审批被人工拒绝，命令未执行"));
    }
    let ev = approval_audit_base("rejected", rejecter, &view, source_ip)
        .level("info")
        .status("denied")
        .detail(detail);
    let _ = db.insert_audit(&ev);

    db.get_approval(id)
        .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
        .map(ApprovalRow::into_view)
        .ok_or(ApprovalActionError::NotFound)
}

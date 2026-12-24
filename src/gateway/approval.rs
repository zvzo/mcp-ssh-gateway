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

/// Snapshot bound to an approval at request time and re-verified before any
/// approval can execute its stored command.
struct ApprovalBinding {
    requester_token_id: Option<String>,
    command_hash: Option<String>,
    policy_tier_at_request: Option<String>,
    policy_fingerprint_at_request: Option<String>,
    target_fingerprint: Option<String>,
}

fn make_binding(
    state: &AppState,
    kind: &str,
    environment_id: Option<&str>,
    resource_id: &str,
    command: &str,
    requester_token_id: &str,
) -> Result<ApprovalBinding, String> {
    Ok(ApprovalBinding {
        requester_token_id: Some(requester_token_id.to_string()),
        command_hash: Some(ApprovalRow::digest(command)),
        policy_tier_at_request: Some(
            crate::policy::tier_for_environment(state.db(), environment_id)
                .as_str()
                .to_string(),
        ),
        policy_fingerprint_at_request: Some(crate::policy::snapshot_fingerprint(state.db())?),
        target_fingerprint: Some(ApprovalRow::target_fingerprint(
            kind,
            environment_id,
            resource_id,
        )),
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
    requester_token_id: &str,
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
    let binding = make_binding(
        state,
        "ssh",
        Some(&host.environment_id),
        &host.id,
        &req.command,
        requester_token_id,
    )?;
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
        requester_token_id: binding.requester_token_id,
        command_hash: binding.command_hash,
        policy_tier_at_request: binding.policy_tier_at_request,
        policy_fingerprint_at_request: binding.policy_fingerprint_at_request,
        target_fingerprint: binding.target_fingerprint,
        decided_session_id: None,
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
    requester_token_id: &str,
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
    let binding = make_binding(
        state,
        "db",
        Some(&ds.environment_id),
        &ds.id,
        sql,
        requester_token_id,
    )?;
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
        requester_token_id: binding.requester_token_id,
        command_hash: binding.command_hash,
        policy_tier_at_request: binding.policy_tier_at_request,
        policy_fingerprint_at_request: binding.policy_fingerprint_at_request,
        target_fingerprint: binding.target_fingerprint,
        decided_session_id: None,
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
    revalidated: &Value,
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
                if let Some(map) = revalidated.as_object() {
                    for (k, v) in map {
                        obj.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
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

/// Re-check the approval's immutable binding and current target/policy state
/// after `claim_approval` and before the stored command is executed. Any
/// failure is fail-closed: the approval is rejected and nothing runs.
fn revalidate_approval(
    state: &AppState,
    row: &ApprovalRow,
    approver: &str,
) -> Result<Value, &'static str> {
    let db = state.db();

    // 1. Separation of duties: an approver must not approve their own request.
    if approver == row.requester {
        return Err("self_approval");
    }

    // 2. All binding fields must be present (legacy rows are fail-closed).
    let (
        Some(token_id),
        Some(expected_hash),
        Some(tier_at_request),
        Some(fp_at_request),
        Some(target_fp),
    ) = (
        row.requester_token_id.as_deref(),
        row.command_hash.as_deref(),
        row.policy_tier_at_request.as_deref(),
        row.policy_fingerprint_at_request.as_deref(),
        row.target_fingerprint.as_deref(),
    )
    else {
        return Err("missing_binding");
    };

    // 3. Stored command integrity.
    if ApprovalRow::digest(&row.command) != expected_hash {
        return Err("hash_mismatch");
    }

    // 4. Policy state (rules, disabled rules, tiers) is unchanged since request.
    let current_fp = crate::policy::snapshot_fingerprint(db).map_err(|_| "policy_fingerprint")?;
    if current_fp != fp_at_request {
        return Err("policy_changed");
    }

    // 5. Requester token must still exist and be active; resolve its current
    // object-level grants so an approval cannot outlive a narrowed authorization.
    let requester_grants = if token_id != "startup-override" && token_id != "admin" {
        match db.get_mcp_token(token_id) {
            Ok(Some(token)) if token.enabled && !token.is_expired(Utc::now()) => {
                Some(crate::models::TokenGrants {
                    items: db.list_token_grants(token_id).unwrap_or_default(),
                })
            }
            _ => return Err("requester_token_invalid"),
        }
    } else {
        None
    };

    // 6. Re-evaluate target and effective policy (TOCTOU mitigation).
    if row.kind == "db" {
        let ds_id = row.datasource_id.as_deref().ok_or("missing_target")?;
        let ds = db
            .get_datasource(ds_id)
            .map_err(|_| "target_lookup_failed")?
            .ok_or("target_missing")?;
        if !ds.enabled
            || ds.mode != "readwrite"
            || ds.environment_id != row.environment_id.as_deref().unwrap_or("")
        {
            return Err("target_changed");
        }
        let actual_fp = ApprovalRow::target_fingerprint("db", Some(&ds.environment_id), &ds.id);
        if actual_fp != target_fp {
            return Err("target_changed");
        }
        if crate::policy::tier_for_environment(db, Some(&ds.environment_id)).as_str()
            != tier_at_request
        {
            return Err("policy_tier_changed");
        }
        if let Some(grants) = &requester_grants {
            if !grants.can_access(
                crate::models::GrantResourceType::Datasource,
                &ds.id,
                Some(&ds.environment_id),
                crate::models::GrantAccess::Write,
            ) {
                return Err("requester_not_authorized");
            }
        }
        let assessment =
            crate::sqlguard::assess_with_db(db, &row.command).map_err(|_| "sql_parse_failed")?;
        if !assessment.is_write || !assessment.requires_approval {
            return Err("sql_no_longer_requires_approval");
        }
    } else {
        let host = db
            .get_host_row(&row.host_id)
            .map_err(|_| "target_lookup_failed")?
            .ok_or("target_missing")?;
        if !host.enabled || host.environment_id != row.environment_id.as_deref().unwrap_or("") {
            return Err("target_changed");
        }
        let actual_fp =
            ApprovalRow::target_fingerprint("ssh", Some(&host.environment_id), &host.id);
        if actual_fp != target_fp {
            return Err("target_changed");
        }
        if crate::policy::tier_for_environment(db, Some(&host.environment_id)).as_str()
            != tier_at_request
        {
            return Err("policy_tier_changed");
        }
        if let Some(grants) = &requester_grants {
            if !grants.can_access(
                crate::models::GrantResourceType::Host,
                &host.id,
                Some(&host.environment_id),
                crate::models::GrantAccess::Exec,
            ) {
                return Err("requester_not_authorized");
            }
            if let Some((mode, allowlist)) = grants.command_policy_for(
                crate::models::GrantResourceType::Host,
                &host.id,
                Some(&host.environment_id),
            ) {
                if crate::policy::check_command_mode(&row.command, mode, &allowlist).is_err() {
                    return Err("command_mode_denied");
                }
            }
        }
        let matches = crate::policy::evaluate_for_env(db, Some(&host.environment_id), &row.command)
            .map_err(|_| "policy_evaluation_failed")?;
        if matches
            .iter()
            .any(|m| m.action == crate::models::RuleAction::Block)
        {
            return Err("policy_blocks_command");
        }
        if !matches
            .iter()
            .any(|m| m.action == crate::models::RuleAction::Approval)
        {
            return Err("policy_no_longer_requires_approval");
        }
    }

    Ok(json!({
        "revalidated": true,
        "command_hash": expected_hash,
        "policy_tier_at_request": tier_at_request,
        "policy_fingerprint_at_request": fp_at_request,
        "target_fingerprint": target_fp,
        "requester_token_id": token_id,
    }))
}

/// Approve a pending request AND execute its exact stored command. The pending
/// state is claimed atomically, so double clicks or concurrent requests can
/// never execute twice. Before execution the stored binding, target and policy
/// state are re-evaluated; any mismatch rejects the approval without running.
/// If execution fails, the approval ends in `failed`.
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

    // Re-validate the stored binding and current policy/target state after the
    // atomic claim. On any mismatch, reject without executing.
    let revalidated = match revalidate_approval(state, &row, approver) {
        Ok(detail) => detail,
        Err(reason) => {
            let message = format!("审批重评估未通过（{reason}），命令未执行");
            if let Err(e) = db.finalize_approval(id, ApprovalStatus::Rejected, None, Some(&message))
            {
                tracing::error!("failed to finalize invalidated approval {id}: {e}");
            }
            let mut detail = approval_audit_detail(id, &row.requester);
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("decided_by".into(), json!(approver));
                obj.insert("action".into(), json!("approval_invalidated"));
                obj.insert("reason".into(), json!(reason));
                obj.insert("revalidated".into(), json!(false));
            }
            let view = row.clone().into_view();
            let ev = approval_audit_base("revalidated", approver, &view, source_ip)
                .level("warn")
                .status("denied")
                .detail(detail);
            let _ = db.insert_audit(&ev);
            return db
                .get_approval(id)
                .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
                .map(ApprovalRow::into_view)
                .ok_or(ApprovalActionError::NotFound);
        }
    };

    let note = note
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 500));
    if let Some(n) = &note {
        let _ = db.set_approval_note(id, n);
    }

    if row.kind == "db" {
        return approve_db_approval(
            state,
            &row,
            approver,
            note.as_deref(),
            source_ip,
            &revalidated,
        )
        .await;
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
                if let Some(map) = revalidated.as_object() {
                    for (k, v) in map {
                        obj.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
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

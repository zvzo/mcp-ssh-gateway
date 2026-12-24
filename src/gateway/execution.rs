//! Audited command execution service.

use crate::audit::preview;
use crate::audit::AuditEvent;
use crate::db::HostRow;
use crate::models::ExecOutcome;
use crate::models::ExecRequest;
use crate::models::RuleMatch;
use crate::ssh::SshError;
use serde_json::json;
use serde_json::Value;

use super::AppState;

// ---------------------------------------------------------------------------
// Audited command execution
// ---------------------------------------------------------------------------

/// Write a `policy / alert` audit record for alert-only rule matches
/// (including rules downgraded to alert by the environment tier). The command
/// itself still proceeds to normal execution.
pub fn audit_policy_alert(
    state: &AppState,
    host: &HostRow,
    command: &str,
    matches: &[RuleMatch],
    actor: &str,
    source_ip: Option<&str>,
    via: &str,
) {
    let tier = crate::policy::tier_for_environment(state.db(), Some(&host.environment_id));
    let detail = json!({
        "outcome": "alerted",
        "via": via,
        "environment_id": host.environment_id,
        "environment_tier": tier.as_str(),
        "rule_ids": matches.iter().map(|m| m.rule_id.clone()).collect::<Vec<_>>(),
        "matches": matches,
        "message": "命中告警规则（或由环境档位降级为仅告警），命令继续执行",
    });
    let ev = AuditEvent::new("policy", "alert", actor)
        .level("warn")
        .status("alerted")
        .source_ip(source_ip.map(str::to_string))
        .host(
            &host.id,
            &host.name,
            &host.environment_id,
            &host.environment_name,
        )
        .command(command)
        .detail(detail);
    if let Err(e) = state.db().insert_audit(&ev) {
        tracing::error!("failed to write policy alert audit log: {e}");
    }
}

/// Execute a command on a host and write a complete `ssh.exec` audit record
/// (command, exit code, duration, truncated stdout/stderr previews, errors).
pub async fn execute_and_audit(
    state: &AppState,
    host: &HostRow,
    req: &ExecRequest,
    actor: &str,
    source_ip: Option<&str>,
    extra: Value,
) -> Result<ExecOutcome, SshError> {
    let started = std::time::Instant::now();
    let result = state.manager().execute(host, req, actor, source_ip).await;
    let mut detail = json!({
        "timeout_secs": req.timeout_secs,
        "max_output_bytes": req.max_output_bytes,
    });
    if let (Some(base), Value::Object(extra_map)) = (detail.as_object_mut(), extra) {
        for (k, v) in extra_map {
            base.insert(k, v);
        }
    }

    match &result {
        Ok(outcome) => {
            let status = if outcome.timed_out {
                "error"
            } else if outcome.exit_code == Some(0) {
                "success"
            } else {
                "error"
            };
            let level = if outcome.timed_out { "warn" } else { "info" };
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("stdout_preview".into(), json!(preview(&outcome.stdout)));
                obj.insert("stderr_preview".into(), json!(preview(&outcome.stderr)));
                obj.insert("stdout_bytes".into(), json!(outcome.stdout.len()));
                obj.insert("stderr_bytes".into(), json!(outcome.stderr.len()));
                obj.insert("stdout_truncated".into(), json!(outcome.stdout_truncated));
                obj.insert("stderr_truncated".into(), json!(outcome.stderr_truncated));
                obj.insert("timed_out".into(), json!(outcome.timed_out));
                obj.insert("signal".into(), json!(outcome.signal));
            }
            let ev = AuditEvent::new("ssh", "exec", actor)
                .level(level)
                .status(status)
                .source_ip(source_ip.map(str::to_string))
                .host(
                    &host.id,
                    &host.name,
                    &host.environment_id,
                    &host.environment_name,
                )
                .command(&req.command)
                .duration_ms(outcome.duration_ms)
                .exit_code(outcome.exit_code)
                .detail(detail);
            if let Err(e) = state.db().insert_audit(&ev) {
                tracing::error!("failed to write exec audit log: {e}");
            }
            Ok(outcome.clone())
        }
        Err(e) => {
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("error".into(), json!(e.message));
            }
            let ev = AuditEvent::new("ssh", "exec", actor)
                .level("warn")
                .status("error")
                .source_ip(source_ip.map(str::to_string))
                .host(
                    &host.id,
                    &host.name,
                    &host.environment_id,
                    &host.environment_name,
                )
                .command(&req.command)
                .duration_ms(started.elapsed().as_millis() as u64)
                .detail(detail);
            if let Err(audit_err) = state.db().insert_audit(&ev) {
                tracing::error!("failed to write failed exec audit log: {audit_err}");
            }
            Err(e.clone())
        }
    }
}

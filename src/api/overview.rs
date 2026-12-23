//! Dashboard overview aggregation.

use crate::db::format_iso;
use crate::gateway::expire_due_approvals_once;
use crate::gateway::list_datasource_views;
use crate::gateway::list_host_views;
use crate::gateway::AppState;
use crate::models::HostView;
use axum::extract::State;
use axum::Json;
use chrono::Local;
use chrono::Utc;
use serde_json::json;
use serde_json::Value;

use super::{AdminAuth, ApiError, ApiResult};

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

pub(super) async fn overview(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    let _ = expire_due_approvals_once(&state);
    let envs = state
        .db()
        .list_environments()
        .map_err(|e| ApiError::internal(format!("读取环境失败：{e}")))?;
    let hosts = list_host_views(&state).map_err(ApiError::internal)?;
    let datasources = list_datasource_views(&state).map_err(ApiError::internal)?;
    let envs_with_hosts: Vec<Value> = envs
        .iter()
        .map(|env| {
            let env_hosts: Vec<&HostView> = hosts
                .iter()
                .filter(|h| h.environment_id == env.id)
                .collect();
            json!({
                "id": env.id,
                "name": env.name,
                "description": env.description,
                "created_at": env.created_at,
                "updated_at": env.updated_at,
                "host_count": env.host_count,
                "datasource_count": env.datasource_count,
                "hosts": env_hosts,
            })
        })
        .collect();

    let count_state =
        |pred: &dyn Fn(&str) -> bool| hosts.iter().filter(|h| pred(&h.runtime.state)).count();
    let online = count_state(&|s| s == "online" || s == "degraded");
    let degraded = count_state(&|s| s == "degraded");
    let offline = count_state(&|s| s == "offline" || s == "reconnecting");
    let disabled = count_state(&|s| s == "disabled");
    let connecting = count_state(&|s| s == "connecting");
    let disconnected = count_state(&|s| s == "disconnected");

    let count_ds = |pred: &dyn Fn(&str) -> bool| {
        datasources
            .iter()
            .filter(|d| pred(&d.runtime.state))
            .count()
    };
    let ds_online = count_ds(&|s| s == "online" || s == "degraded");
    let ds_degraded = count_ds(&|s| s == "degraded");
    let ds_offline = count_ds(&|s| s == "offline" || s == "reconnecting" || s == "connecting");
    let ds_disabled = count_ds(&|s| s == "disabled");

    // "Today" follows the server's local timezone (matching the audit page's
    // local-midnight filter), then converts to UTC for comparison with stored timestamps.
    let midnight = Local::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .and_then(|naive| naive.and_local_timezone(Local).earliest())
        .map(|local| local.with_timezone(&Utc))
        .unwrap_or_else(|| {
            Utc::now()
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .unwrap()
                .and_utc()
        });
    let midnight_iso = format_iso(midnight);
    let exec_stats = state
        .db()
        .exec_stats_since(&midnight_iso)
        .unwrap_or_default();
    let execs_today = exec_stats.success + exec_stats.failed;
    let events_today = state.db().count_audit_since(&midnight_iso).unwrap_or(0);
    let pending_approvals = state.db().pending_approval_count();

    Ok(Json(json!({
        "stats": {
            "environments": envs.len(),
            "hosts": hosts.len(),
            "online": online,
            "degraded": degraded,
            "offline": offline,
            "disabled": disabled,
            "connecting": connecting,
            "disconnected": disconnected,
            "datasources": datasources.len(),
            "datasources_online": ds_online,
            "datasources_degraded": ds_degraded,
            "datasources_offline": ds_offline,
            "datasources_disabled": ds_disabled,
            "execs_today": execs_today,
            "execs_success_today": exec_stats.success,
            "execs_failed_today": exec_stats.failed,
            "execs_rejected_today": exec_stats.rejected,
            "events_today": events_today,
            "pending_approvals": pending_approvals,
        },
        "environments": envs_with_hosts,
        "datasources": datasources,
    })))
}

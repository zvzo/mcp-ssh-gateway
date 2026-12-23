//! Self-update status, check, install and restart endpoints.

use crate::gateway::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;

use super::{AdminAuth, ApiError, ApiResult};

use crate::gateway::updater::{self as update, UpdateError};

// ---------------------------------------------------------------------------
// Update check & self-upgrade (GitHub Releases)
// ---------------------------------------------------------------------------

fn update_error(err: UpdateError) -> ApiError {
    let user_msg = err.user_message();
    match err {
        UpdateError::BadRequest(_) => ApiError::bad_request(user_msg),
        UpdateError::Upstream(detail) => {
            tracing::warn!("update upstream failure: {detail}");
            ApiError::new(StatusCode::BAD_GATEWAY, "update_failed", user_msg)
        }
        UpdateError::Internal(detail) => {
            tracing::error!("update internal failure: {detail}");
            ApiError::internal(user_msg)
        }
        // UpdateError is non_exhaustive; surface future variants as 500.
        _ => ApiError::internal(user_msg),
    }
}

pub(super) async fn get_update(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    Ok(Json(update::status_json(&state)))
}

pub(super) async fn check_update(
    State(state): State<AppState>,
    auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    match update::check_for_update(&state, "admin", auth.source_ip.as_deref()).await {
        Ok(result) => Ok(Json(result)),
        Err(err) => {
            tracing::warn!("manual update check failed: {}", err.message());
            Err(update_error(err))
        }
    }
}

/// Start downloading & installing the update. The request returns immediately
/// and progress is polled via `GET /api/update/progress` (or `/api/update`).
pub(super) async fn install_update(
    State(state): State<AppState>,
    auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    update::start_install(&state, "admin", auth.source_ip.as_deref())
        .await
        .map(Json)
        .map_err(update_error)
}

pub(super) async fn update_progress(
    State(state): State<AppState>,
    _auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    Ok(Json(
        serde_json::to_value(update::current_job(&state)).unwrap_or_else(|_| json!({})),
    ))
}

/// Defer the installed update to the next natural service start.
pub(super) async fn defer_restart(
    State(state): State<AppState>,
    auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    update::defer_restart(&state, "admin", auth.source_ip.as_deref())
        .map(Json)
        .map_err(update_error)
}

/// Restart the gateway process now so the installed update takes effect.
pub(super) async fn restart_restart(
    State(state): State<AppState>,
    auth: AdminAuth,
) -> ApiResult<Json<Value>> {
    update::schedule_restart(&state, "admin", auth.source_ip.as_deref())
        .map(Json)
        .map_err(update_error)
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdatePrefsInput {
    #[serde(default)]
    pub auto_check: Option<bool>,
    #[serde(default)]
    pub preview_channel: Option<bool>,
}

pub(super) async fn update_update_settings(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<UpdatePrefsInput>,
) -> ApiResult<Json<Value>> {
    if input.auto_check.is_none() && input.preview_channel.is_none() {
        return Err(update_error(UpdateError::BadRequest(
            "没有需要更新的更新设置".into(),
        )));
    }
    if let Some(auto_check) = input.auto_check {
        update::set_auto_check(&state, auto_check, "admin", auth.source_ip.as_deref())
            .map_err(update_error)?;
        if auto_check {
            // If no check happened within the interval, run one right away.
            update::kick_background_check(&state);
        }
    }
    if let Some(preview_channel) = input.preview_channel {
        update::set_preview(&state, preview_channel, "admin", auth.source_ip.as_deref())
            .map_err(update_error)?;
    }
    Ok(Json(update::status_json(&state)))
}

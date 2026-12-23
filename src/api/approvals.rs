//! Approval list, detail and decision endpoints.

use crate::gateway::approve_approval;
use crate::gateway::list_approvals;
use crate::gateway::refresh_approval;
use crate::gateway::reject_approval;
use crate::gateway::AppState;
use crate::gateway::ApprovalActionError;
use crate::models::ApprovalView;
use axum::extract::Path;
use axum::extract::Query;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;

use super::{AdminAuth, ApiError, ApiResult};

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub(super) struct ApprovalQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

pub(super) async fn list_approvals_api(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Query(query): Query<ApprovalQuery>,
) -> ApiResult<Json<Value>> {
    let page = list_approvals(
        &state,
        query.status.as_deref(),
        query.limit.unwrap_or(30),
        query.offset.unwrap_or(0),
    )
    .map_err(ApiError::internal)?;
    Ok(Json(json!(page)))
}

pub(super) async fn get_approval_api(
    State(state): State<AppState>,
    _auth: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<Json<ApprovalView>> {
    let view = refresh_approval(&state, &id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("审批单不存在"))?;
    Ok(Json(view))
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct ApprovalDecisionInput {
    #[serde(default)]
    pub note: Option<String>,
}

fn approval_action_error(err: ApprovalActionError) -> ApiError {
    match err {
        ApprovalActionError::NotFound => ApiError::not_found("审批单不存在"),
        ApprovalActionError::Expired(_) => {
            ApiError::new(StatusCode::CONFLICT, "approval_expired", err.message())
        }
        ApprovalActionError::Conflict(_) => {
            ApiError::new(StatusCode::CONFLICT, "approval_conflict", err.message())
        }
        ApprovalActionError::Internal(m) => ApiError::internal(m),
    }
}

pub(super) async fn approve_approval_api(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<ApprovalDecisionInput>,
) -> ApiResult<Json<ApprovalView>> {
    let view = approve_approval(
        &state,
        &id,
        "admin",
        input.note.as_deref(),
        auth.source_ip.as_deref(),
    )
    .await
    .map_err(approval_action_error)?;
    Ok(Json(view))
}

pub(super) async fn reject_approval_api(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    Json(input): Json<ApprovalDecisionInput>,
) -> ApiResult<Json<ApprovalView>> {
    let view = reject_approval(
        &state,
        &id,
        "admin",
        input.note.as_deref(),
        auth.source_ip.as_deref(),
    )
    .map_err(approval_action_error)?;
    Ok(Json(view))
}

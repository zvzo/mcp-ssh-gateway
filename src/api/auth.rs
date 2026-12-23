//! Authentication, admin session endpoints and password management.

use crate::gateway::AppState;
use crate::gateway::SESSION_TTL_SECONDS;
use crate::http::ClientIp;
use axum::extract::State;
use axum::http::header::CACHE_CONTROL;
use axum::http::header::SET_COOKIE;
use axum::http::HeaderMap;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use serde_json::Value;

use super::{audit_event, clear_cookie, session_cookie, AdminAuth, ApiError, ApiResult};

// ---------------------------------------------------------------------------
// Auth endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub(super) struct LoginInput {
    pub password: String,
}

pub(super) async fn login(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Json(input): Json<LoginInput>,
) -> ApiResult<Response> {
    let source_ip = client_ip.0;
    let throttle_key = source_ip.clone().unwrap_or_else(|| "local".into());
    if state.login_locked(&throttle_key) {
        audit_event(
            &state,
            "auth",
            "login",
            "warn",
            "denied",
            "anonymous",
            source_ip.as_deref(),
            json!({"reason": "too many failed attempts; temporarily locked"}),
        );
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_attempts",
            "登录失败次数过多，请 10 分钟后再试",
        ));
    }
    let password = input.password.trim();
    if password.is_empty() || !state.verify_admin_password(password) {
        state.record_login_failure(&throttle_key);
        audit_event(
            &state,
            "auth",
            "login",
            "warn",
            "denied",
            "anonymous",
            source_ip.as_deref(),
            json!({"reason": "invalid password"}),
        );
        return Err(ApiError::unauthorized("密码错误"));
    }
    state.clear_login_failures(&throttle_key);
    let session_id = state.create_session();
    audit_event(
        &state,
        "auth",
        "login",
        "info",
        "success",
        "admin",
        source_ip.as_deref(),
        json!({"message": "管理员登录成功"}),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&session_cookie(&state, &session_id))
            .map_err(|_| ApiError::internal("构造会话 Cookie 失败"))?,
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((
        headers,
        Json(json!({"ok": true, "expires_in": SESSION_TTL_SECONDS})),
    )
        .into_response())
}

pub(super) async fn logout(State(state): State<AppState>, auth: AdminAuth) -> ApiResult<Response> {
    state.remove_session(&auth.session_id);
    audit_event(
        &state,
        "auth",
        "logout",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({}),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&clear_cookie(&state))
            .map_err(|_| ApiError::internal("构造 Cookie 失败"))?,
    );
    Ok((headers, Json(json!({"ok": true}))).into_response())
}

pub(super) async fn me(State(_state): State<AppState>, _auth: AdminAuth) -> ApiResult<Json<Value>> {
    Ok(Json(json!({"authenticated": true, "role": "admin"})))
}

#[derive(Debug, Deserialize)]
pub(super) struct ChangePasswordInput {
    pub current_password: String,
    pub new_password: String,
}

pub(super) async fn change_password(
    State(state): State<AppState>,
    auth: AdminAuth,
    Json(input): Json<ChangePasswordInput>,
) -> ApiResult<Response> {
    let current_password = input.current_password.trim();
    let new_password = input.new_password.trim();
    if !state.verify_admin_password(current_password) {
        audit_event(
            &state,
            "auth",
            "password.change",
            "warn",
            "denied",
            "admin",
            auth.source_ip.as_deref(),
            json!({"reason": "current password mismatch"}),
        );
        return Err(ApiError::bad_request("当前密码不正确"));
    }
    if let Err(e) = state.set_admin_password(new_password) {
        return Err(ApiError::bad_request(e));
    }
    state.clear_sessions();
    let session_id = state.create_session();
    // Token secrets are stored hashed only, so only the startup override (whose
    // plaintext is in memory) can be written back to the credentials helper.
    state.write_credentials(Some(new_password), state.override_token().as_deref());
    audit_event(
        &state,
        "config",
        "password.changed",
        "info",
        "success",
        "admin",
        auth.source_ip.as_deref(),
        json!({"message": "管理员密码已修改，其他会话已全部失效"}),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        SET_COOKIE,
        HeaderValue::from_str(&session_cookie(&state, &session_id))
            .map_err(|_| ApiError::internal("构造会话 Cookie 失败"))?,
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, Json(json!({"ok": true}))).into_response())
}

//! Secondary LAN listener exposing only MCP endpoints and `/healthz`.
//!
//! Kept outside `server` so the admin API can reconcile the listener without
//! depending on the primary HTTP server wiring (no `api -> server` cycle).

use std::net::SocketAddr;

use axum::middleware;
use axum::routing::get;
use axum::Router;
use tokio::net::TcpListener;

use crate::gateway::AppState;
use crate::http;
use crate::mcp;

/// Router dedicated to the LAN MCP listener: only MCP endpoints and `/healthz`
/// are exposed (no admin UI or `/api` routes). The primary loopback listener
/// keeps serving the full router.
pub fn build_lan_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(http::healthz))
        .merge(mcp::router())
        .layer(middleware::from_fn(http::security_headers))
        .with_state(state)
}


/// Start, stop or refresh the secondary LAN MCP listener according to the
/// persisted `lan_access_enabled` setting and the primary `--bind` address.
///
/// - Disabled: the secondary listener is stopped (or nothing to do if the main
///   listener is non-loopback; the per-request IP gate still rejects LAN MCP).
/// - Enabled + primary bind is loopback-only: bind `0.0.0.0:<primary port>`
///   and serve only MCP endpoints on it.
/// - Enabled + primary bind is already non-loopback: the main listener serves
///   MCP directly; no secondary listener is needed.
pub async fn reconcile_lan_listener(
    state: &AppState,
) -> Result<crate::gateway::LanListenerStatus, String> {
    use crate::gateway::LanListenerStatus;

    let enabled = state.db().lan_access_enabled();
    let primary_addr = state.runtime().bind.parse::<SocketAddr>().ok();
    let primary_loopback = primary_addr.map(|a| a.ip().is_loopback()).unwrap_or(false);

    let mut guard = state.inner.lan_task.lock().await;
    if let Some(task) = guard.as_ref() {
        if task.is_finished() {
            guard.take();
        }
    }

    if !enabled {
        if let Some(task) = guard.take() {
            task.abort();
        }
        let status = LanListenerStatus::default();
        *state.inner.lan_status.lock() = status.clone();
        return Ok(status);
    }

    if !primary_loopback {
        // Main listener already accepts LAN connections; MCP requests still go
        // through the per-request IP gate in `mcp.rs`.
        if let Some(task) = guard.take() {
            task.abort();
        }
        let status = LanListenerStatus {
            active: true,
            bind: primary_addr.map(|a| a.to_string()),
            error: None,
        };
        *state.inner.lan_status.lock() = status.clone();
        return Ok(status);
    }

    if guard.as_ref().is_some() {
        let status = state.lan_listener_status();
        if status.active {
            return Ok(status);
        }
    }

    let Some(primary) = primary_addr else {
        let msg = format!("无法解析主监听地址：{}", state.runtime().bind);
        *state.inner.lan_status.lock() = LanListenerStatus {
            active: false,
            bind: None,
            error: Some(msg.clone()),
        };
        return Err(msg);
    };
    if primary.port() == 0 {
        let msg = "主监听端口为 0，无法开启局域网 MCP 监听".to_string();
        *state.inner.lan_status.lock() = LanListenerStatus {
            active: false,
            bind: None,
            error: Some(msg.clone()),
        };
        return Err(msg);
    }

    let addr = SocketAddr::from(([0, 0, 0, 0], primary.port()));
    match TcpListener::bind(addr).await {
        Ok(listener) => {
            let actual = listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| addr.to_string());
            let status = LanListenerStatus {
                active: true,
                bind: Some(actual.clone()),
                error: None,
            };
            *state.inner.lan_status.lock() = status.clone();
            let st = state.clone();
            let actual_log = actual.clone();
            let task = tokio::spawn(async move {
                tracing::info!("LAN MCP listener listening on http://{actual_log} (MCP endpoints only)");
                let app = build_lan_router(st.clone());
                if let Err(e) = axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                {
                    tracing::error!("LAN MCP listener on {actual_log} stopped: {e}");
                    let mut s = st.inner.lan_status.lock();
                    s.active = false;
                    s.error = Some(format!("局域网监听异常：{e}"));
                }
            });
            *guard = Some(task);
            Ok(status)
        }
        Err(e) => {
            let msg = format!(
                "无法在 {addr} 上开启局域网 MCP 监听：{e}（端口可能已被其他程序占用）"
            );
            *state.inner.lan_status.lock() = LanListenerStatus {
                active: false,
                bind: None,
                error: Some(msg.clone()),
            };
            Err(msg)
        }
    }
}


//! HTTP server wiring: routes, security headers and graceful shutdown.

use std::net::SocketAddr;

use axum::extract::Request;
use axum::http::header::HeaderValue;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::json;
use tokio::net::TcpListener;

use crate::api;
use crate::gateway::AppState;
use crate::mcp;
use crate::ui;

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({
        "status": "ok",
        "service": mcp::SERVER_NAME,
        "version": mcp::SERVER_VERSION,
    }))
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
             img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; \
             base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    res
}

/// Build the complete application router. UI routes are only registered when
/// the UI is enabled; otherwise `/` and `/assets/*` return a clear 404 JSON error.
pub fn build_router(state: AppState) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/mcp",
            post(mcp::mcp_post).get(mcp::mcp_get).delete(mcp::mcp_delete),
        )
        .route(
            "/mcp/ssh",
            post(mcp::mcp_post_ssh)
                .get(mcp::mcp_get_ssh)
                .delete(mcp::mcp_delete_ssh),
        )
        .route(
            "/mcp/db",
            post(mcp::mcp_post_db)
                .get(mcp::mcp_get_db)
                .delete(mcp::mcp_delete_db),
        )
        // Auth
        .route("/api/auth/login", post(api::login))
        .route("/api/auth/logout", post(api::logout))
        .route("/api/auth/me", get(api::me))
        .route("/api/auth/password", put(api::change_password))
        // Overview
        .route("/api/overview", get(api::overview))
        // Environments
        .route(
            "/api/environments",
            get(api::list_environments).post(api::create_environment),
        )
        .route(
            "/api/environments/{id}",
            put(api::update_environment).delete(api::delete_environment),
        )
        // Hosts
        .route("/api/hosts", get(api::list_hosts).post(api::create_host))
        .route(
            "/api/hosts/{id}",
            get(api::get_host).put(api::update_host).delete(api::delete_host),
        )
        .route("/api/hosts/{id}/connect", post(api::connect_host))
        .route("/api/hosts/{id}/disconnect", post(api::disconnect_host))
        .route("/api/hosts/{id}/reconnect", post(api::reconnect_host))
        .route("/api/hosts/{id}/test", post(api::test_host))
        .route("/api/hosts/{id}/exec", post(api::quick_exec))
        // Database datasources
        .route(
            "/api/datasources",
            get(api::list_datasources).post(api::create_datasource),
        )
        .route(
            "/api/datasources/{id}",
            get(api::get_datasource)
                .put(api::update_datasource)
                .delete(api::delete_datasource),
        )
        .route("/api/datasources/test-connection", post(api::test_datasource_draft))
        .route("/api/datasources/{id}/test", post(api::test_datasource))
        .route("/api/datasources/{id}/connect", post(api::connect_datasource))
        .route("/api/datasources/{id}/disconnect", post(api::disconnect_datasource))
        .route("/api/datasources/{id}/reconnect", post(api::reconnect_datasource))
        // Rules
        .route("/api/rules", get(api::list_rules))
        .route("/api/rules/builtin/{id}", put(api::toggle_builtin_rule))
        .route("/api/rules/sql/{id}", put(api::toggle_sql_rule))
        .route("/api/rules/sql-test", post(api::test_sql_rule))
        .route("/api/rules/custom", post(api::create_custom_rule))
        .route(
            "/api/rules/custom/{id}",
            put(api::update_custom_rule).delete(api::delete_custom_rule),
        )
        .route("/api/rules/test", post(api::test_rule))
        // Approvals
        .route("/api/approvals", get(api::list_approvals_api))
        .route("/api/approvals/{id}", get(api::get_approval_api))
        .route("/api/approvals/{id}/approve", post(api::approve_approval_api))
        .route("/api/approvals/{id}/reject", post(api::reject_approval_api))
        // Audit
        .route("/api/audit", get(api::list_audit))
        .route("/api/audit/export", get(api::export_audit))
        .route("/api/audit/prune", post(api::prune_audit))
        .route("/api/audit/{id}", get(api::get_audit))
        // Settings
        .route(
            "/api/settings",
            get(api::get_settings).put(api::update_settings),
        )
        .route(
            "/api/lan-access",
            get(api::get_lan_access).put(api::update_lan_access),
        )
        // MCP access tokens (one named token per AI client)
        .route("/api/tokens", get(api::list_tokens).post(api::create_token))
        .route(
            "/api/tokens/{id}",
            put(api::update_token).delete(api::delete_token),
        )
        .route("/api/tokens/{id}/rotate", post(api::rotate_token))
        // Update check & self-upgrade (GitHub Releases)
        .route("/api/update", get(api::get_update))
        .route("/api/update/check", post(api::check_update))
        .route("/api/update/install", post(api::install_update))
        .route("/api/update/progress", get(api::update_progress))
        .route("/api/update/defer-restart", post(api::defer_restart))
        .route("/api/update/restart", post(api::restart_restart))
        .route("/api/update/settings", put(api::update_update_settings));

    if state.runtime().ui_enabled {
        router = router
            .route("/", get(ui::index))
            .route("/assets/app.js", get(ui::app_js))
            .route("/assets/styles.css", get(ui::styles_css))
            .route("/favicon.svg", get(ui::favicon));
    } else {
        router = router
            .route("/", get(ui::disabled_ui))
            .route("/assets/{*rest}", get(ui::disabled_ui))
            .route("/favicon.svg", get(ui::disabled_ui));
    }

    router
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Router dedicated to the LAN MCP listener: only MCP endpoints and `/healthz`
/// are exposed (no admin UI or `/api` routes). The primary loopback listener
/// keeps serving the full router.
pub fn build_lan_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/mcp",
            post(mcp::mcp_post).get(mcp::mcp_get).delete(mcp::mcp_delete),
        )
        .route(
            "/mcp/ssh",
            post(mcp::mcp_post_ssh)
                .get(mcp::mcp_get_ssh)
                .delete(mcp::mcp_delete_ssh),
        )
        .route(
            "/mcp/db",
            post(mcp::mcp_post_db)
                .get(mcp::mcp_get_db)
                .delete(mcp::mcp_delete_db),
        )
        .layer(middleware::from_fn(security_headers))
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

/// Serve the gateway on an already-bound listener until Ctrl-C/SIGTERM.
pub async fn serve(state: AppState, listener: TcpListener) -> anyhow::Result<()> {
    let local_addr = listener.local_addr()?;
    tracing::info!("ssh-mcp-gateway listening on http://{local_addr}");
    let app = build_router(state.clone());
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    state.shutdown().await;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("shutdown signal received; closing SSH connections");
}

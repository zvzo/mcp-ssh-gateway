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

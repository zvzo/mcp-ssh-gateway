//! Primary HTTP server composition: merges the API, MCP and (optional) UI
//! routes, applies shared guards and handles graceful shutdown.

use std::net::SocketAddr;

use axum::middleware;
use axum::routing::get;
use axum::Router;
use tokio::net::TcpListener;

use crate::api;
use crate::gateway::AppState;
use crate::http;
use crate::mcp;
use crate::ui;

/// Build the complete application router. UI routes are only registered when
/// the UI is enabled; otherwise `/` and `/assets/*` return a clear 404 JSON error.
pub fn build_router(state: AppState) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(http::healthz))
        .merge(mcp::router())
        .merge(api::router());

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
        .layer(middleware::from_fn(http::security_headers))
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

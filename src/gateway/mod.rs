//! Gateway application service: shared `AppState`, bootstrap, MCP token
//! management, admin sessions, audited command execution and the approval
//! workflow (request -> human decision -> execute or auto-reject).
//!
//! Submodules extend `AppState` with cohesive responsibilities; the items
//! needed outside this module are re-exported below. This layer has no HTTP
//! framework, UI or route dependencies.

use crate::crypto::Crypto;
use crate::db::Db;
use crate::dbconn::DbSourceManager;
use crate::ssh::SshManager;
use chrono::DateTime;
use chrono::Utc;
use parking_lot::Mutex;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::task::JoinHandle;

pub const CREDENTIALS_FILE: &str = "credentials.txt";
pub const SESSION_TTL_SECONDS: i64 = 12 * 3600;
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub data_dir: PathBuf,
    pub bind: String,
    pub ui_enabled: bool,
    pub public_url: Option<String>,
    pub cookie_secure: bool,
}

impl RuntimeConfig {
    pub fn base_url(&self) -> String {
        match &self.public_url {
            Some(u) if !u.trim().is_empty() => u.trim().trim_end_matches('/').to_string(),
            _ => format!("http://{}", self.bind),
        }
    }

    pub fn mcp_url(&self) -> String {
        format!("{}/mcp", self.base_url())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenMode {
    /// Token is stored encrypted in the database and can be rotated in the UI.
    Stored,
    /// Token was supplied via CLI flag/environment for this process and wins over the DB.
    Override,
}

pub struct InitOptions {
    pub runtime: RuntimeConfig,
    pub startup_admin_password: Option<String>,
    pub mcp_token_override: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BootstrapReport {
    pub first_run: bool,
    /// Present when the admin password was generated or set via startup flags.
    pub admin_password: Option<String>,
    /// Present when the MCP token was generated, recovered or overridden this run.
    pub mcp_token: Option<String>,
    pub credentials_path: PathBuf,
    pub token_mode: TokenMode,
    pub master_key_source: &'static str,
}

pub struct AppInner {
    pub db: Db,
    pub crypto: Crypto,
    pub manager: Arc<SshManager>,
    pub db_sources: Arc<DbSourceManager>,
    pub runtime: RuntimeConfig,
    pub mcp_token_mode: TokenMode,
    /// Token supplied via CLI flag / environment; only set in `Override` mode.
    mcp_token_override: Option<String>,
    pub sessions: RwLock<HashMap<String, DateTime<Utc>>>,
    pub started_at: DateTime<Utc>,
    login_failures: Mutex<HashMap<String, (u32, DateTime<Utc>)>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Optional secondary listener exposing only MCP endpoints to the LAN when
    /// the primary `--bind` address is loopback-only.
    pub lan_task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    pub lan_status: Mutex<LanListenerStatus>,
    /// Self-update engine (see [`updater`] for the gateway adapter).
    pub updater: app_updater::Updater,
}

/// Runtime state of the LAN MCP listener (secondary listener or main bind).
#[derive(Debug, Clone, Default)]
pub struct LanListenerStatus {
    pub active: bool,
    pub bind: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<AppInner>,
}

impl AppState {
    pub fn db(&self) -> &Db {
        &self.inner.db
    }

    pub fn manager(&self) -> &Arc<SshManager> {
        &self.inner.manager
    }

    pub fn db_sources(&self) -> &Arc<DbSourceManager> {
        &self.inner.db_sources
    }

    pub fn runtime(&self) -> &RuntimeConfig {
        &self.inner.runtime
    }

    /// Self-update engine shared by the API handlers, UI and background worker.
    pub fn updater(&self) -> &app_updater::Updater {
        &self.inner.updater
    }

    pub fn lan_listener_status(&self) -> LanListenerStatus {
        self.inner.lan_status.lock().clone()
    }

    pub fn crypto(&self) -> &Crypto {
        &self.inner.crypto
    }

    /// The token supplied via `--mcp-token` / `SSH_MCP_TOKEN`, if any.
    pub fn override_token(&self) -> Option<String> {
        self.inner.mcp_token_override.clone()
    }

    pub fn spawn_task(&self, handle: JoinHandle<()>) {
        self.inner.tasks.lock().push(handle);
    }

    /// Stop background workers and close all SSH connections.
    pub async fn shutdown(&self) {
        let tasks = std::mem::take(&mut *self.inner.tasks.lock());
        for task in tasks {
            task.abort();
        }
        if let Some(task) = self.inner.lan_task.lock().await.take() {
            task.abort();
        }
        self.manager().shutdown().await;
        self.db_sources().shutdown().await;
    }
}

mod approval;
mod bootstrap;
mod execution;
mod session;
mod tokens;
mod views;
// Public so the binary (CLI restart-delay handling) can read its constants.
pub mod updater;

pub use approval::{
    approve_approval, create_approval, create_db_approval, expire_due_approvals_once,
    list_approvals, refresh_approval, reject_approval, status_label, ApprovalActionError,
};
pub use bootstrap::{prune_audit_once, Gateway};
pub use execution::{audit_policy_alert, execute_and_audit};
pub use tokens::{McpAuth, TokenError, TokenUpdate};
pub use views::{datasource_view, host_view, list_datasource_views, list_host_views};

#[cfg(test)]
mod tests;

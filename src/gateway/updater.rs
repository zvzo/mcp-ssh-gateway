//! Gateway adapter for the reusable `app-updater` crate.
//!
//! All update mechanics (GitHub Releases lookup, preview channel, download,
//! checksum verification, archive extraction, binary replacement, worker and
//! restart orchestration) live in `crates/app-updater` and are application
//! agnostic. This module only wires the gateway's identity, SQLite settings
//! storage, audit log and graceful shutdown into that engine.
//!
//! It lives under `gateway` (rather than a top-level `update` module) so the
//! dependency direction stays one-way: `gateway` owns its adapter and the
//! `app_updater` engine, and the engine never refers back to gateway types.

use std::sync::{Arc, Weak};

use serde_json::Value;

use app_updater::{
    normalize_repo, PreviewChannel, StateStore, StorageKeys, UpdateEvent, UpdaterConfig,
};
pub use app_updater::{InstallJob, UpdateError};

use crate::audit::AuditEvent;
use crate::db::Db;

use super::{AppInner, AppState, RuntimeConfig};

/// Preview channel display label shown in the gateway UI.
const PREVIEW_CHANNEL_NAME: &str = "预览版（main 最新构建）";
/// SQLite setting keys used by existing gateway installations.
const SETTING_AUTO_CHECK: &str = "update_auto_check";
const SETTING_PREVIEW: &str = "update_preview";
const SETTING_STATE: &str = "update_state";

/// Background check interval (startup check + every 8 hours).
pub const CHECK_INTERVAL_SECS: i64 = 8 * 3600;
/// Environment variable used by the restarted process on Windows.
pub const RESTART_DELAY_ENV: &str = app_updater::RESTART_DELAY_ENV;
/// Legacy restart delay variable from before the updater was extracted.
pub const LEGACY_RESTART_DELAY_ENV: &str = "SSH_MCP_RESTART_DELAY_MS";

const APP_NAME: &str = "ssh-mcp-gateway";
const GITHUB_TOKEN_ENV: &str = "SSH_MCP_GITHUB_TOKEN";
const UPDATE_REPO_ENV: &str = "SSH_MCP_UPDATE_REPO";
const UPDATE_FORCE_WEB_ENV: &str = "SSH_MCP_UPDATE_FORCE_WEB";

/// Git commit the running binary was built from (embedded by `build.rs`).
pub fn current_commit() -> Option<&'static str> {
    let commit = env!("SSH_MCP_BUILD_COMMIT").trim();
    if commit.is_empty() {
        None
    } else {
        Some(commit)
    }
}

/// Version of the running binary: Cargo package version or the preview build
/// override embedded via `SSH_MCP_VERSION` (see `build.rs`).
pub fn current_version() -> &'static str {
    crate::APP_VERSION
}

/// `owner/repo` used for GitHub Releases lookups.
pub fn repo_slug() -> String {
    if let Ok(raw) = std::env::var(UPDATE_REPO_ENV) {
        if let Some(slug) = normalize_repo(&raw) {
            return slug;
        }
    }
    normalize_repo(env!("CARGO_PKG_REPOSITORY")).unwrap_or_else(|| "zvzo/mcp-ssh-gateway".into())
}

struct DbStore {
    db: Db,
}

impl StateStore for DbStore {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        self.db.get_setting(key).map_err(|e| e.to_string())
    }

    fn set(&self, key: &str, value: &str) -> Result<(), String> {
        self.db.set_setting(key, value).map_err(|e| e.to_string())
    }
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn github_token() -> Option<String> {
    std::env::var(GITHUB_TOKEN_ENV)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Build the updater engine configured for this gateway instance.
///
/// Called from `Gateway::init` while the `AppInner` is being constructed via
/// `Arc::new_cyclic`; the shutdown hook upgrades the `Weak` back to a full
/// `AppState` only when a restart actually happens, so there is no reference
/// cycle between the updater and `AppInner`.
pub(super) fn build_updater(
    db: &Db,
    runtime: &RuntimeConfig,
    weak_state: Weak<AppInner>,
) -> app_updater::Updater {
    let db = db.clone();
    let audit_db = db.clone();
    let on_event = Arc::new(move |event: &UpdateEvent| {
        let level = if event.status == "success" {
            "info"
        } else {
            "warn"
        };
        let record = AuditEvent::new("system", &event.action, &event.actor)
            .level(level)
            .status(&event.status)
            .source_ip(event.source_ip.clone())
            .detail(event.detail.clone());
        if let Err(e) = audit_db.insert_audit(&record) {
            tracing::error!("failed to write update audit log: {e}");
        }
    });

    let on_before_restart = Arc::new(move || {
        let weak = Weak::clone(&weak_state);
        let fut: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
            Box::pin(async move {
                if let Some(inner) = weak.upgrade() {
                    AppState { inner }.shutdown().await;
                }
            });
        fut
    });

    let config = UpdaterConfig::new(APP_NAME, current_version(), repo_slug())
        .binary_name(APP_NAME)
        .current_commit(current_commit().map(str::to_string))
        .target(app_updater::platform_target())
        .preview_channel(PreviewChannel::new(
            app_updater::PREVIEW_TAG,
            app_updater::PREVIEW_MANIFEST_ASSET,
            PREVIEW_CHANNEL_NAME,
        ))
        // Existing installations store their preferences under these keys;
        // pass them explicitly instead of relying on the crate defaults.
        .keys(StorageKeys::new(
            SETTING_AUTO_CHECK,
            SETTING_PREVIEW,
            SETTING_STATE,
        ))
        .check_interval(std::time::Duration::from_secs(CHECK_INTERVAL_SECS as u64))
        .fallback_dir(runtime.data_dir.join("updates"))
        .github_token(github_token())
        .force_web_only(env_flag(UPDATE_FORCE_WEB_ENV))
        .on_event(on_event)
        .on_before_restart(on_before_restart);

    app_updater::Updater::new(config, Arc::new(DbStore { db }))
}

// ---------------------------------------------------------------------------
// Thin helpers used by API handlers and startup code
// ---------------------------------------------------------------------------

pub fn status_json(state: &AppState) -> Value {
    state.updater().status_json()
}

pub async fn check_for_update(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<Value, UpdateError> {
    let status = state.updater().check(actor, source_ip).await?;
    Ok(serde_json::to_value(status).unwrap_or_else(|_| Value::Object(Default::default())))
}

pub fn current_job(state: &AppState) -> InstallJob {
    state.updater().job()
}

pub async fn start_install(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<Value, UpdateError> {
    let status = state.updater().start_install(actor, source_ip).await?;
    Ok(serde_json::to_value(status).unwrap_or_else(|_| Value::Object(Default::default())))
}

pub fn defer_restart(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<Value, UpdateError> {
    let status = state.updater().defer_restart(actor, source_ip)?;
    Ok(serde_json::to_value(status).unwrap_or_else(|_| Value::Object(Default::default())))
}

pub fn schedule_restart(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<Value, UpdateError> {
    state.updater().schedule_restart(actor, source_ip)
}

pub fn set_auto_check(
    state: &AppState,
    enabled: bool,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<(), UpdateError> {
    state.updater().set_auto_check(enabled, actor, source_ip)
}

pub fn set_preview(
    state: &AppState,
    enabled: bool,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<(), UpdateError> {
    state
        .updater()
        .set_preview_channel(enabled, actor, source_ip)
}

/// Clear the "restart required" flag once the newly installed binary runs.
pub fn reconcile_startup(state: &AppState) {
    state.updater().reconcile_startup();
}

/// Spawn the background update checker and register its task with the app.
pub fn spawn_update_worker(state: &AppState) {
    let handle = state.updater().spawn_worker();
    state.spawn_task(handle);
}

/// Trigger a background check as soon as possible if auto-check is enabled
/// and a check is due (used e.g. right after the user enables auto-check).
pub fn kick_background_check(state: &AppState) {
    state.updater().kick_background_check();
}

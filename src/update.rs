//! Self-update support backed by GitHub Releases.
//!
//! - Manual check: `POST /api/update/check`
//! - Automatic background check: once at startup and then at most once per 24h
//!   (configurable via the `update_auto_check` setting / `PUT /api/update/settings`)
//! - One-click install: `POST /api/update/install` downloads the release asset
//!   matching the running platform, verifies its published SHA-256 checksum,
//!   extracts the binary and atomically replaces the running executable. The
//!   new version takes effect after the service is restarted.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::audit::AuditEvent;
use crate::gateway::AppState;

/// Setting key: whether the background checker is enabled (`"true"` / `"false"`).
pub const SETTING_AUTO_CHECK: &str = "update_auto_check";
/// Setting key: whether `main` preview builds (rolling `preview` prerelease)
/// are considered when checking for updates.
pub const SETTING_PREVIEW: &str = "update_preview";
/// Setting key: JSON snapshot of the last known release and install state.
pub const SETTING_STATE: &str = "update_state";

/// Tag of the rolling prerelease updated by every push to `main`.
pub const PREVIEW_TAG: &str = "preview";
/// File name of the preview build manifest uploaded alongside the archives.
pub const PREVIEW_MANIFEST_ASSET: &str = "preview.json";

/// Background check interval (startup check + every 8 hours).
pub const CHECK_INTERVAL_SECS: i64 = 8 * 3600;
const WORKER_TICK_SECS: u64 = 30 * 60;
const STARTUP_DELAY_SECS: u64 = 5;
const API_TIMEOUT_SECS: u64 = 20;
const DOWNLOAD_TIMEOUT_SECS: u64 = 600;
/// Hard cap for downloaded release archives (300 MiB).
const MAX_ARCHIVE_BYTES: u64 = 300 * 1024 * 1024;
const MAX_RELEASE_NOTES_CHARS: usize = 20_000;
/// Windows-only: env var read at startup to delay binding until the old process exits.
pub const RESTART_DELAY_ENV: &str = "SSH_MCP_RESTART_DELAY_MS";

/// Serialises check/install operations so background and manual triggers never
/// race each other.
static UPDATE_LOCK: Mutex<()> = Mutex::const_new(());

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum UpdateError {
    /// Invalid state for the requested action (HTTP 400).
    BadRequest(String),
    /// GitHub / network / checksum / archive failure (HTTP 502).
    Upstream(String),
    /// Local filesystem / database failure (HTTP 500).
    Internal(String),
}

impl UpdateError {
    pub fn message(&self) -> &str {
        match self {
            UpdateError::BadRequest(m) | UpdateError::Upstream(m) | UpdateError::Internal(m) => m,
        }
    }

    /// Coarse, user-facing message that avoids leaking upstream details such
    /// as HTTP status codes, rate-limit hints or filesystem paths.
    pub fn user_message(&self) -> String {
        match self {
            UpdateError::BadRequest(m) => m.clone(),
            UpdateError::Upstream(_) => "更新服务暂时不可用，请稍后重试".into(),
            UpdateError::Internal(_) => "更新操作失败，请稍后重试".into(),
        }
    }
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateState {
    /// Time of the last check attempt (success or failure).
    pub last_check_at: Option<String>,
    /// Time of the last successful check.
    pub last_success_at: Option<String>,
    pub last_checked_by: Option<String>,
    /// How the latest successful check obtained its data: `api` or `web`.
    pub last_source: Option<String>,
    pub last_error: Option<String>,
    /// Latest release metadata discovered from GitHub.
    pub latest_version: Option<String>,
    pub latest_tag: Option<String>,
    pub release_name: Option<String>,
    pub release_notes: Option<String>,
    pub release_url: Option<String>,
    pub published_at: Option<String>,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: Option<u64>,
    pub checksum_available: bool,
    /// Whether `latest_*` describes a `main` preview build instead of a
    /// tagged stable release.
    pub latest_is_preview: bool,
    /// Commit SHA of the preview build (best effort).
    pub latest_commit: Option<String>,
    /// Latest version already announced via audit log (avoids repeat entries).
    pub notified_version: Option<String>,
    /// Set after a successful install; cleared once the new binary is running.
    pub restart_required: bool,
    /// Operator chose to apply the update on the next natural start instead of restarting now.
    pub restart_deferred: bool,
    pub installed_version: Option<String>,
    pub installed_at: Option<String>,
    pub install_message: Option<String>,
}

/// Git commit the running binary was built from, embedded by `build.rs`
/// (`SSH_MCP_BUILD_COMMIT`). `None` for local builds or older binaries.
pub fn current_commit() -> Option<&'static str> {
    let commit = env!("SSH_MCP_BUILD_COMMIT").trim();
    if commit.is_empty() {
        None
    } else {
        Some(commit)
    }
}

/// Whether both commits are known and identical (case-insensitive).
fn same_commit(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => {
            let a = a.trim();
            let b = b.trim();
            !a.is_empty() && a.eq_ignore_ascii_case(b)
        }
        _ => false,
    }
}

/// Version of the running binary: the Cargo package version for tagged
/// releases, or the `SSH_MCP_BUILD_VERSION` override embedded by preview
/// builds (see `build.rs`).
pub fn current_version() -> &'static str {
    env!("SSH_MCP_VERSION")
}

/// `owner/repo` slug used for GitHub Releases lookups.
pub fn repo_slug() -> String {
    if let Ok(raw) = std::env::var("SSH_MCP_UPDATE_REPO") {
        if let Some(slug) = normalize_repo(&raw) {
            return slug;
        }
    }
    normalize_repo(env!("CARGO_PKG_REPOSITORY")).unwrap_or_else(|| "zvzo/mcp-ssh-gateway".into())
}

fn normalize_repo(raw: &str) -> Option<String> {
    let raw = raw.trim().trim_end_matches('/');
    let raw = raw.strip_suffix(".git").unwrap_or(raw);
    let tail = raw
        .strip_prefix("https://github.com/")
        .or_else(|| raw.strip_prefix("http://github.com/"))
        .or_else(|| raw.strip_prefix("git@github.com:"))
        .unwrap_or(raw);
    let mut parts = tail.split('/').filter(|p| !p.is_empty());
    let owner = parts.next()?;
    let repo = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

/// Target triple of the running binary, matching the release asset names
/// produced by `.github/workflows/build.yml`.
pub fn platform_target() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "aarch64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(not(any(
        all(target_os = "macos", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "windows", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    )))]
    {
        "unsupported"
    }
}

pub fn auto_check_enabled(state: &AppState) -> bool {
    match state.db().get_setting(SETTING_AUTO_CHECK) {
        Ok(Some(v)) => !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "off" | "no"),
        _ => true,
    }
}

pub fn set_auto_check(state: &AppState, enabled: bool) -> Result<(), UpdateError> {
    state
        .db()
        .set_setting(SETTING_AUTO_CHECK, if enabled { "true" } else { "false" })
        .map_err(|e| UpdateError::Internal(format!("保存自动检查设置失败：{e}")))
}

/// Whether update checks should include the rolling `preview` prerelease
/// (latest `main` build). Off by default: only tagged releases are offered.
pub fn preview_enabled(state: &AppState) -> bool {
    matches!(
        state.db().get_setting(SETTING_PREVIEW),
        Ok(Some(v)) if matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "on" | "yes")
    )
}

pub fn set_preview(state: &AppState, enabled: bool) -> Result<(), UpdateError> {
    state
        .db()
        .set_setting(SETTING_PREVIEW, if enabled { "true" } else { "false" })
        .map_err(|e| UpdateError::Internal(format!("保存预览版更新设置失败：{e}")))?;
    if !enabled {
        // Drop a cached preview candidate so the UI does not keep offering a
        // preview build after the channel has been switched off. The next
        // check (manual or background) will only consider stable releases.
        let mut st = load_state(state);
        if st.latest_is_preview && !st.restart_required {
            st.latest_version = None;
            st.latest_tag = None;
            st.release_name = None;
            st.release_notes = None;
            st.release_url = None;
            st.published_at = None;
            st.asset_name = None;
            st.asset_url = None;
            st.asset_size = None;
            st.checksum_available = false;
            st.latest_is_preview = false;
            st.latest_commit = None;
            st.notified_version = None;
            save_state(state, &st)?;
        }
    }
    Ok(())
}

pub fn load_state(state: &AppState) -> UpdateState {
    match state.db().get_setting(SETTING_STATE) {
        Ok(Some(raw)) => serde_json::from_str(&raw).unwrap_or_default(),
        _ => UpdateState::default(),
    }
}

fn save_state(state: &AppState, st: &UpdateState) -> Result<(), UpdateError> {
    let raw = serde_json::to_string(st)
        .map_err(|e| UpdateError::Internal(format!("序列化更新状态失败：{e}")))?;
    state
        .db()
        .set_setting(SETTING_STATE, &raw)
        .map_err(|e| UpdateError::Internal(format!("保存更新状态失败：{e}")))
}

/// Clear the "restart required" flag once the newly installed binary is the
/// one that is actually running.
pub fn reconcile_startup(state: &AppState) {
    let mut st = load_state(state);
    if st.restart_required && st.installed_version.as_deref() == Some(current_version()) {
        st.restart_required = false;
        st.restart_deferred = false;
        st.install_message = None;
        st.installed_version = None;
        st.installed_at = None;
        if let Err(e) = save_state(state, &st) {
            tracing::warn!("failed to reconcile update state: {e}");
        }
    }
}

// ---------------------------------------------------------------------------
// Version helpers & status
// ---------------------------------------------------------------------------

/// True when `latest` is a strictly newer semver than `current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    let latest = latest.trim().trim_start_matches(['v', 'V']);
    let current = current.trim().trim_start_matches(['v', 'V']);
    match (
        semver::Version::parse(latest),
        semver::Version::parse(current),
    ) {
        (Ok(l), Ok(c)) => l > c,
        _ => false,
    }
}

pub fn status_json(state: &AppState) -> Value {
    let st = load_state(state);
    let current = current_version();
    // Once a freshly installed binary is waiting for a restart there is no
    // further update to offer: only "restart now" / "apply on next start".
    // A preview candidate cached while the channel was enabled must not be
    // offered after the channel has been switched off.
    let preview_blocked = st.latest_is_preview && !preview_enabled(state);
    let has_update = !st.restart_required
        && !preview_blocked
        && st
            .latest_version
            .as_deref()
            .map(|v| is_newer(v, current))
            .unwrap_or(false);
    let can_self_install = has_update && st.asset_url.is_some() && st.checksum_available;
    json!({
        "current_version": current,
        "current_commit": current_commit(),
        "repo": repo_slug(),
        "platform": platform_target(),
        "auto_check": auto_check_enabled(state),
        "preview_channel": preview_enabled(state),
        "check_interval_hours": CHECK_INTERVAL_SECS / 3600,
        "last_check_at": st.last_check_at,
        "last_success_at": st.last_success_at,
        "last_checked_by": st.last_checked_by,
        "last_check_source": st.last_source,
        "last_error": st.last_error,
        "has_update": has_update,
        "can_self_install": can_self_install,
        "latest": {
            "version": st.latest_version,
            "tag": st.latest_tag,
            "name": st.release_name,
            "notes": st.release_notes,
            "url": st.release_url,
            "published_at": st.published_at,
            "asset_name": st.asset_name,
            "asset_url": st.asset_url,
            "asset_size": st.asset_size,
            "checksum_available": st.checksum_available,
            "is_preview": st.latest_is_preview,
            "commit": st.latest_commit,
        },
        "restart_required": st.restart_required,
        "restart_deferred": st.restart_deferred,
        "pending_restart": st.restart_required,
        "installed_version": st.installed_version,
        "installed_at": st.installed_at,
        "install_message": st.install_message,
        "install": current_job(),
    })
}

// ---------------------------------------------------------------------------
// GitHub release lookup
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GhAsset>,
    /// Not part of the JSON payload: `api` or `web`.
    #[serde(skip)]
    source: Option<String>,
    /// Explicit version when it is not `tag_name` (used by the rolling
    /// `preview` release, whose tag never changes).
    #[serde(skip)]
    version: Option<String>,
    /// Commit SHA for preview builds.
    #[serde(skip)]
    commit: Option<String>,
    /// True when this describes the rolling `main` preview build.
    #[serde(skip)]
    is_preview: bool,
}

/// `preview.json` uploaded with every `main` preview build.
#[derive(Debug, Deserialize)]
struct PreviewManifest {
    version: String,
    #[serde(default)]
    commit: Option<String>,
    #[serde(default)]
    built_at: Option<String>,
    #[serde(default)]
    notes: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

fn http_client(timeout_secs: u64) -> Result<reqwest::Client, UpdateError> {
    reqwest::Client::builder()
        .user_agent(format!("ssh-mcp-gateway/{}", current_version()))
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| UpdateError::Upstream(format!("初始化 HTTP 客户端失败：{e}")))
}

fn github_token() -> Option<String> {
    std::env::var("SSH_MCP_GITHUB_TOKEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Pick the release archive for `target` from the release assets.
/// Returns `(asset, checksum_available)`.
fn select_asset(assets: &[GhAsset], target: &str) -> (Option<GhAsset>, bool) {
    let prefix = format!("ssh-mcp-gateway-{target}");
    let mut chosen: Option<GhAsset> = None;
    for ext in [".tar.gz", ".zip"] {
        let exact = format!("{prefix}{ext}");
        if let Some(a) = assets.iter().find(|a| a.name == exact) {
            chosen = Some(a.clone());
            break;
        }
    }
    if chosen.is_none() {
        chosen = assets
            .iter()
            .find(|a| {
                a.name.starts_with(&prefix)
                    && (a.name.ends_with(".tar.gz") || a.name.ends_with(".zip"))
                    && !a.name.ends_with(".sha256")
            })
            .cloned();
    }
    let checksum_available = chosen
        .as_ref()
        .map(|a| {
            let sum_name = format!("{}.sha256", a.name);
            assets.iter().any(|x| x.name == sum_name)
        })
        .unwrap_or(false);
    (chosen, checksum_available)
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("\n…（内容过长已截断）");
        out
    }
}

fn force_web_only() -> bool {
    std::env::var("SSH_MCP_UPDATE_FORCE_WEB")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Look up the latest stable release: web first (`/releases/latest` redirect +
/// asset probe + atom feed), which is not subject to the 60-requests/hour
/// anonymous API rate limit. The GitHub REST API is only used as a fallback
/// (e.g. when the web endpoints change or for private repositories).
///
/// Set `SSH_MCP_UPDATE_FORCE_WEB=1` to skip the API fallback entirely.
async fn fetch_latest_release() -> Result<GhRelease, UpdateError> {
    fetch_release_with_fallback(false).await
}

/// Look up the rolling `preview` prerelease (latest `main` build).
async fn fetch_preview_release() -> Result<GhRelease, UpdateError> {
    fetch_release_with_fallback(true).await
}

async fn fetch_release_with_fallback(preview: bool) -> Result<GhRelease, UpdateError> {
    let label = if preview { "preview" } else { "release" };
    let web = if preview {
        fetch_preview_release_web().await
    } else {
        fetch_latest_release_web().await
    };
    match web {
        Ok(release) => Ok(release),
        Err(web_err) => {
            tracing::warn!(
                "GitHub {label} web lookup failed ({}); trying API fallback",
                web_err.message()
            );
            if force_web_only() {
                return Err(web_err);
            }
            let api = if preview {
                fetch_preview_release_api().await
            } else {
                fetch_latest_release_api().await
            };
            match api {
                Ok(release) => Ok(release),
                Err(api_err) => {
                    tracing::warn!("GitHub {label} API fallback failed: {}", api_err.message());
                    Err(UpdateError::Upstream(format!(
                        "{}；API 兜底查询也失败：{}",
                        web_err.message(),
                        api_err.message()
                    )))
                }
            }
        }
    }
}

/// Release selected for an update check: the newest stable release, or — when
/// the preview channel is enabled — the newer of the stable release and the
/// rolling `preview` build from `main`.
async fn fetch_candidate_release(preview_channel: bool) -> Result<GhRelease, UpdateError> {
    if !preview_channel {
        return fetch_latest_release().await;
    }
    let stable = fetch_latest_release().await;
    let current = current_commit();
    let preview = match fetch_preview_release().await {
        Ok(release) => {
            // A preview build of the exact commit that is already running is
            // not an update, even though its `-preview.<n>` version compares
            // higher (e.g. the release commit was also built by the `main`
            // preview workflow).
            if same_commit(release.commit.as_deref(), current) {
                tracing::debug!(
                    "preview build {} is from the running commit; ignoring it",
                    release.commit.as_deref().unwrap_or("")
                );
                None
            } else {
                Some(release)
            }
        }
        Err(e) => {
            tracing::debug!("preview release lookup failed: {}", e.message());
            None
        }
    };
    match (stable, preview) {
        (Ok(stable), Some(preview)) => {
            if is_newer(&release_version(&preview), &release_version(&stable)) {
                Ok(preview)
            } else {
                Ok(stable)
            }
        }
        (Ok(stable), None) => Ok(stable),
        (Err(e), Some(preview)) => {
            tracing::warn!(
                "stable release lookup failed ({}); falling back to preview build",
                e.message()
            );
            Ok(preview)
        }
        (Err(e), None) => Err(e),
    }
}

/// Version of a release: the explicit override (rolling preview release) or
/// the tag with any leading `v` stripped.
fn release_version(release: &GhRelease) -> String {
    release
        .version
        .clone()
        .unwrap_or_else(|| release.tag_name.trim().trim_start_matches(['v', 'V']).to_string())
}

async fn fetch_latest_release_api() -> Result<GhRelease, UpdateError> {
    let url = format!("https://api.github.com/repos/{}/releases/latest", repo_slug());
    fetch_api_release(
        &url,
        "尚未发布任何 GitHub Release（或仓库不存在 / 为私有仓库且未配置 SSH_MCP_GITHUB_TOKEN）",
    )
    .await
}

async fn fetch_api_release(url: &str, not_found: &str) -> Result<GhRelease, UpdateError> {
    let client = http_client(API_TIMEOUT_SECS)?;
    let mut req = client
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(token) = github_token() {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| UpdateError::Upstream(format!("无法连接 GitHub：{e}")))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(UpdateError::Upstream(not_found.to_string()));
    }
    if !status.is_success() {
        let remaining = resp
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let reset = resp
            .headers()
            .get("x-ratelimit-reset")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<i64>().ok())
            .and_then(|ts| DateTime::from_timestamp(ts, 0))
            .map(|dt| dt.with_timezone(&Utc).format("%H:%M").to_string());
        let hint = if status.as_u16() == 403 || status.as_u16() == 429 {
            match (remaining == "0", reset) {
                (true, Some(t)) => format!("（GitHub API 匿名配额已用尽，约 {t} UTC 重置；可配置 SSH_MCP_GITHUB_TOKEN）"),
                _ => "（可能触发了 GitHub API 限流或 IP 限制，可配置 SSH_MCP_GITHUB_TOKEN）".into(),
            }
        } else {
            String::new()
        };
        return Err(UpdateError::Upstream(format!(
            "GitHub Releases API 返回 HTTP {}{}",
            status.as_u16(),
            hint
        )));
    }
    let mut release = resp
        .json::<GhRelease>()
        .await
        .map_err(|e| UpdateError::Upstream(format!("解析 GitHub Release 响应失败：{e}")))?;
    release.source = Some("api".into());
    Ok(release)
}

fn http_client_no_redirect(timeout_secs: u64) -> Result<reqwest::Client, UpdateError> {
    reqwest::Client::builder()
        .user_agent(format!("ssh-mcp-gateway/{}", current_version()))
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| UpdateError::Upstream(format!("初始化 HTTP 客户端失败：{e}")))
}

/// Web-based stable release lookup that does not consume GitHub API quota:
/// 1. `GET /releases/latest` → 302 `Location: .../releases/tag/<tag>`
/// 2. probe `<asset>.sha256` and the asset itself (`Range: bytes=0-0`) on
///    `github.com/<repo>/releases/download/<tag>/<name>` (matched by target)
/// 3. read release notes from `/releases.atom` (best effort)
async fn fetch_latest_release_web() -> Result<GhRelease, UpdateError> {
    let repo = repo_slug();
    let client = http_client_no_redirect(API_TIMEOUT_SECS)?;
    let resp = client
        .get(format!("https://github.com/{repo}/releases/latest"))
        .send()
        .await
        .map_err(|e| UpdateError::Upstream(format!("无法连接 GitHub：{e}")))?;
    let status = resp.status();
    let tag = if status.is_redirection() {
        resp.headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .and_then(|loc| loc.rsplit("/releases/tag/").next())
            .map(|t| t.split(['?', '#']).next().unwrap_or(t).trim_end_matches('/'))
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .ok_or_else(|| UpdateError::Upstream("GitHub 发布页重定向缺少版本标签".into()))?
    } else if status == reqwest::StatusCode::NOT_FOUND {
        return Err(UpdateError::Upstream(
            "尚未发布任何 GitHub Release（或仓库不存在 / 为私有仓库）".into(),
        ));
    } else {
        return Err(UpdateError::Upstream(format!(
            "GitHub 发布页返回 HTTP {}",
            status.as_u16()
        )));
    };

    let client_follow = http_client(API_TIMEOUT_SECS)?;
    let assets = probe_web_assets(&repo, &tag, &client_follow).await;
    let (published_at, notes) = fetch_atom_release(&client_follow, &repo, &tag).await;
    Ok(GhRelease {
        tag_name: tag.clone(),
        name: Some(tag.clone()),
        body: notes,
        html_url: format!("https://github.com/{repo}/releases/tag/{tag}"),
        published_at,
        assets,
        source: Some("web".into()),
        version: None,
        commit: None,
        is_preview: false,
    })
}

/// Web-based preview lookup: read the `preview.json` manifest of the rolling
/// `preview` prerelease, then probe the platform archive next to it.
async fn fetch_preview_release_web() -> Result<GhRelease, UpdateError> {
    let repo = repo_slug();
    let client = http_client(API_TIMEOUT_SECS)?;
    let manifest_url = format!(
        "https://github.com/{repo}/releases/download/{PREVIEW_TAG}/{PREVIEW_MANIFEST_ASSET}"
    );
    let resp = client
        .get(&manifest_url)
        .send()
        .await
        .map_err(|e| UpdateError::Upstream(format!("无法连接 GitHub：{e}")))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(UpdateError::Upstream(
            "尚未发布预览版构建（main 分支尚未生成 preview 预发布版本）".into(),
        ));
    }
    if !status.is_success() {
        return Err(UpdateError::Upstream(format!(
            "GitHub 预览版清单返回 HTTP {}",
            status.as_u16()
        )));
    }
    let manifest: PreviewManifest = resp
        .json()
        .await
        .map_err(|e| UpdateError::Upstream(format!("解析预览版清单失败：{e}")))?;
    let version = manifest
        .version
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    if version.is_empty() {
        return Err(UpdateError::Upstream("预览版清单缺少版本号".into()));
    }
    let assets = probe_web_assets(&repo, PREVIEW_TAG, &client).await;
    Ok(GhRelease {
        tag_name: PREVIEW_TAG.into(),
        version: Some(version),
        name: Some("预览版（main 最新构建）".into()),
        body: manifest.notes.filter(|n| !n.trim().is_empty()),
        html_url: format!("https://github.com/{repo}/releases/tag/{PREVIEW_TAG}"),
        published_at: manifest.built_at,
        assets,
        source: Some("web".into()),
        commit: manifest.commit,
        is_preview: true,
    })
}

/// API fallback for the rolling `preview` prerelease: the release payload plus
/// its `preview.json` asset for the embedded version and commit metadata.
async fn fetch_preview_release_api() -> Result<GhRelease, UpdateError> {
    let url = format!(
        "https://api.github.com/repos/{}/releases/tags/{PREVIEW_TAG}",
        repo_slug()
    );
    let mut release = fetch_api_release(
        &url,
        "尚未发布预览版构建（main 分支尚未生成 preview 预发布版本）",
    )
    .await?;
    let manifest_asset = release
        .assets
        .iter()
        .find(|a| a.name == PREVIEW_MANIFEST_ASSET)
        .cloned()
        .ok_or_else(|| UpdateError::Upstream("预览版发布缺少 preview.json 清单".into()))?;
    let client = http_client(API_TIMEOUT_SECS)?;
    let mut req = client.get(&manifest_asset.browser_download_url);
    if let Some(token) = github_token() {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| UpdateError::Upstream(format!("下载预览版清单失败：{e}")))?;
    if !resp.status().is_success() {
        return Err(UpdateError::Upstream(format!(
            "下载预览版清单失败：HTTP {}",
            resp.status().as_u16()
        )));
    }
    let manifest: PreviewManifest = resp
        .json()
        .await
        .map_err(|e| UpdateError::Upstream(format!("解析预览版清单失败：{e}")))?;
    let version = manifest
        .version
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    if version.is_empty() {
        return Err(UpdateError::Upstream("预览版清单缺少版本号".into()));
    }
    release.version = Some(version);
    if let Some(notes) = manifest.notes.filter(|n| !n.trim().is_empty()) {
        release.body = Some(notes);
    }
    release.published_at = manifest.built_at.or(release.published_at);
    release.commit = manifest.commit;
    release.is_preview = true;
    Ok(release)
}

/// Probe `github.com/<repo>/releases/download/<tag>/<asset>` for the running
/// platform and mirror the result in the API asset shape: the archive plus
/// its `.sha256` companion when the checksum file is published.
async fn probe_web_assets(repo: &str, tag: &str, client: &reqwest::Client) -> Vec<GhAsset> {
    let target = platform_target();
    let exts: [&str; 2] = if cfg!(target_os = "windows") {
        [".zip", ".tar.gz"]
    } else {
        [".tar.gz", ".zip"]
    };
    for ext in exts {
        let name = format!("ssh-mcp-gateway-{target}{ext}");
        let url = format!("https://github.com/{repo}/releases/download/{tag}/{name}");
        if let Some((size, has_sum)) = probe_release_asset(client, &url).await {
            let mut assets = vec![GhAsset {
                browser_download_url: url.clone(),
                name: name.clone(),
                size: size.unwrap_or(0),
            }];
            if has_sum {
                assets.push(GhAsset {
                    name: format!("{name}.sha256"),
                    browser_download_url: format!("{url}.sha256"),
                    size: 0,
                });
            }
            return assets;
        }
    }
    Vec::new()
}

/// Returns `(size, checksum_available)` when the asset URL exists.
async fn probe_release_asset(client: &reqwest::Client, url: &str) -> Option<(Option<u64>, bool)> {
    let sum_url = format!("{url}.sha256");
    let has_sum = match client.get(&sum_url).send().await {
        Ok(r) => {
            tracing::debug!("update: checksum probe {sum_url} -> HTTP {}", r.status().as_u16());
            r.status().is_success()
        }
        Err(e) => {
            tracing::debug!("update: checksum probe {sum_url} failed: {e}");
            return None;
        }
    };
    let probe = client
        .get(url)
        .header("Range", "bytes=0-0")
        .send()
        .await
        .ok()?;
    let ok = probe.status().is_success()
        || probe.status() == reqwest::StatusCode::PARTIAL_CONTENT;
    if !ok {
        return None;
    }
    let size = probe
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit('/').next())
        .and_then(|v| v.trim().parse::<u64>().ok());
    Some((size, has_sum))
}

/// Best-effort release notes from the repository atom feed.
async fn fetch_atom_release(
    client: &reqwest::Client,
    repo: &str,
    tag: &str,
) -> (Option<String>, Option<String>) {
    let Ok(resp) = client
        .get(format!("https://github.com/{repo}/releases.atom"))
        .send()
        .await
    else {
        return (None, None);
    };
    if !resp.status().is_success() {
        return (None, None);
    }
    let Ok(text) = resp.text().await else {
        return (None, None);
    };
    match extract_atom_release(&text, tag) {
        Some((notes, updated)) => (
            updated,
            notes
                .map(|n| truncate_chars(n.trim(), MAX_RELEASE_NOTES_CHARS))
                .filter(|n| !n.trim().is_empty()),
        ),
        None => (None, None),
    }
}

/// Find the `<entry>` for `.../releases/tag/<tag>` in a GitHub releases atom
/// feed. Returns `(notes_text, updated)`.
fn extract_atom_release(atom: &str, tag: &str) -> Option<(Option<String>, Option<String>)> {
    let needle = format!("/releases/tag/{tag}");
    for entry in atom.split("<entry>").skip(1) {
        let entry = entry.split("</entry>").next().unwrap_or(entry);
        if !entry.contains(&needle) {
            continue;
        }
        let updated = xml_tag_text(entry, "updated").map(|s| s.trim().to_string());
        let notes = xml_tag_text(entry, "content").map(|raw| html_to_text(&xml_unescape(raw)));
        return Some((notes, updated));
    }
    None
}

fn xml_tag_text<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}");
    let start = xml.find(&open)?;
    let gt = xml[start..].find('>')? + start;
    let body_start = gt + 1;
    let close = format!("</{name}>");
    let end = xml[body_start..].find(&close)? + body_start;
    Some(&xml[body_start..end])
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

/// Strip HTML tags from a release body so it can be shown in the notes box.
fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push('\n');
            }
            '>' => {
                if in_tag {
                    in_tag = false;
                }
            }
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    let mut lines: Vec<&str> = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            if lines.last().map(|l| !l.trim().is_empty()).unwrap_or(false) {
                lines.push("");
            }
        } else {
            lines.push(trimmed);
        }
    }
    while lines.first().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.remove(0);
    }
    while lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.pop();
    }
    let text = lines
        .iter()
        .map(|l| l.trim_start())
        .collect::<Vec<_>>()
        .join("\n");
    // Notes often contain a second layer of HTML entities (e.g. `&amp;quot;`).
    xml_unescape(&text)
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Perform a release check and persist the result. `trigger` is recorded as
/// the checking source (`manual`, `startup`, `daily`).
pub async fn check_for_update(state: &AppState, trigger: &str) -> Result<Value, UpdateError> {
    let _guard = UPDATE_LOCK.lock().await;
    check_locked(state, trigger).await?;
    Ok(status_json(state))
}

async fn check_locked(state: &AppState, trigger: &str) -> Result<UpdateState, UpdateError> {
    let mut st = load_state(state);
    let now = now_rfc3339();
    st.last_check_at = Some(now);

    let preview_channel = preview_enabled(state);
    match fetch_candidate_release(preview_channel).await {
        Ok(release) => {
            let tag = release.tag_name.trim().to_string();
            let version = release_version(&release);
            let target = platform_target();
            let (asset, checksum_available) = select_asset(&release.assets, target);
            st.last_source = release.source.clone();
            st.latest_is_preview = release.is_preview;
            st.latest_commit = release.commit.clone();
            st.latest_version = Some(version.clone());
            st.latest_tag = Some(tag);
            st.release_name = release.name.filter(|n| !n.trim().is_empty());
            st.release_notes = release
                .body
                .map(|b| truncate_chars(b.trim(), MAX_RELEASE_NOTES_CHARS))
                .filter(|b| !b.is_empty());
            st.release_url = Some(release.html_url);
            st.published_at = release.published_at;
            st.asset_name = asset.as_ref().map(|a| a.name.clone());
            st.asset_url = asset.as_ref().map(|a| a.browser_download_url.clone());
            st.asset_size = asset.as_ref().map(|a| a.size);
            st.checksum_available = checksum_available;
            st.last_error = None;
            st.last_success_at = st.last_check_at.clone();
            st.last_checked_by = Some(trigger.to_string());
            // A freshly published release has not been announced yet.
            if st.notified_version.as_deref() != Some(version.as_str()) {
                st.notified_version = None;
            }
        }
        Err(e) => {
            // Keep the last known release metadata, only record the failure.
            // Persist a coarse message; keep the detailed cause in logs.
            tracing::warn!("update check failed: {}", e.message());
            st.last_error = Some(e.user_message());
            st.last_checked_by = Some(trigger.to_string());
            st.last_check_at = Some(now_rfc3339());
            save_state(state, &st)?;
            return Err(e);
        }
    }
    save_state(state, &st)?;
    Ok(st)
}

fn is_due(st: &UpdateState) -> bool {
    let Some(last) = st.last_check_at.as_deref() else {
        return true;
    };
    match DateTime::parse_from_rfc3339(last) {
        Ok(dt) => {
            let elapsed = Utc::now().signed_duration_since(dt.with_timezone(&Utc));
            elapsed.num_seconds() >= CHECK_INTERVAL_SECS
        }
        Err(_) => true,
    }
}

/// Spawn the background updater: runs shortly after startup (so first launch
/// checks automatically) and then re-checks at most once every 8 hours.
pub fn spawn_update_worker(state: &AppState) {
    let st = state.clone();
    let handle = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(STARTUP_DELAY_SECS)).await;
        loop {
            if auto_check_enabled(&st) {
                background_check(&st).await;
            }
            tokio::time::sleep(Duration::from_secs(WORKER_TICK_SECS)).await;
        }
    });
    state.spawn_task(handle);
}

/// Trigger a background check as soon as possible if auto-check is enabled
/// and a check is due (used e.g. right after the user enables auto-check).
pub fn kick_background_check(state: &AppState) {
    if !auto_check_enabled(state) || !is_due(&load_state(state)) {
        return;
    }
    let st = state.clone();
    tokio::spawn(async move {
        background_check(&st).await;
    });
}

async fn background_check(state: &AppState) {
    if !is_due(&load_state(state)) {
        return;
    }
    let _guard = UPDATE_LOCK.lock().await;
    // Re-read under the lock: another check may have just finished.
    let snapshot = load_state(state);
    if !is_due(&snapshot) {
        return;
    }
    let trigger = if snapshot.last_check_at.is_none() {
        "startup"
    } else {
        "daily"
    };
    match check_locked(state, trigger).await {
        Ok(new_state) => {
            let has_update = new_state
                .latest_version
                .as_deref()
                .map(|v| is_newer(v, current_version()))
                .unwrap_or(false);
            if has_update {
                let latest = new_state.latest_version.clone().unwrap_or_default();
                if new_state.notified_version.as_deref() != Some(latest.as_str()) {
                    let mut updated = new_state;
                    updated.notified_version = Some(latest.clone());
                    if let Err(e) = save_state(state, &updated) {
                        tracing::warn!("failed to persist update notification: {e}");
                    }
                    let kind = if updated.latest_is_preview { "预览版" } else { "版本" };
                    tracing::info!(
                        "new {kind} v{latest} available (running v{})",
                        current_version()
                    );
                    record_audit(
                        state,
                        "update.available",
                        "success",
                        "system",
                        None,
                        json!({
                            "current_version": current_version(),
                            "latest_version": latest,
                            "is_preview": updated.latest_is_preview,
                            "release_url": updated.release_url,
                            "message": format!("发现新{kind} v{latest}（当前 v{}）", current_version()),
                        }),
                    );
                }
            }
        }
        Err(e) => {
            tracing::warn!("background update check failed: {}", e.message());
            let msg = e.user_message();
            record_audit(
                state,
                "update.check_failed",
                "error",
                "system",
                None,
                json!({
                    "trigger": trigger,
                    "error": msg,
                    "message": format!("后台检查更新失败：{msg}"),
                }),
            );
        }
    }
}

/// Mark the installed update as deferred: it will take effect on the next
/// natural start of the service instead of an immediate restart.
pub fn defer_restart(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<Value, UpdateError> {
    let mut st = load_state(state);
    if !st.restart_required {
        return Err(UpdateError::BadRequest(
            "当前没有待重启生效的更新".into(),
        ));
    }
    let version = st.installed_version.clone().unwrap_or_default();
    st.restart_deferred = true;
    st.install_message = Some(format!(
        "新版本 v{version} 已安装，将在下次启动 ssh-mcp-gateway 时生效"
    ));
    save_state(state, &st)?;
    record_audit(
        state,
        "update.restart_deferred",
        "success",
        actor,
        source_ip,
        json!({
            "installed_version": version,
            "message": format!("已选择下次启动时应用新版本 v{version}"),
        }),
    );
    Ok(status_json(state))
}

/// Restart the process to load the freshly installed binary. The HTTP
/// response is flushed first, then active SSH sessions are closed and the
/// process either `exec`s itself (Unix) or launches the new binary after the
/// old process exits (Windows).
pub fn schedule_restart(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<Value, UpdateError> {
    if current_job().running {
        return Err(UpdateError::BadRequest(
            "升级任务正在进行中，请等待完成后再重启".into(),
        ));
    }
    let st = load_state(state);
    if !st.restart_required {
        return Err(UpdateError::BadRequest(
            "当前没有待重启生效的更新".into(),
        ));
    }
    let version = st.installed_version.clone().unwrap_or_default();
    record_audit(
        state,
        "update.restart_scheduled",
        "success",
        actor,
        source_ip,
        json!({
            "installed_version": version,
            "message": format!("正在重启服务以应用新版本 v{version}"),
        }),
    );
    let state2 = state.clone();
    let version_for_task = version.clone();
    tokio::spawn(async move {
        // Give the HTTP response time to flush before tearing the server down.
        tokio::time::sleep(Duration::from_millis(600)).await;
        tracing::info!("restarting to apply update v{version_for_task}");
        state2.shutdown().await;
        if let Err(e) = restart_process() {
            tracing::error!("failed to restart process: {e}");
        }
    });
    Ok(json!({
        "restarting": true,
        "version": version,
        "message": format!("服务正在重启以应用新版本 v{version}"),
    }))
}

fn restart_process() -> std::io::Result<()> {
    let exe = std::env::current_exe()?;
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(&exe).args(&args).exec();
        Err(err)
    }
    #[cfg(windows)]
    {
        // The new process must not bind the listening port before the old one
        // exits; it waits for this delay (handled at the start of `main`).
        std::process::Command::new(&exe)
            .args(&args)
            .env(RESTART_DELAY_ENV, "1800")
            .spawn()?;
        std::process::exit(0);
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "self-restart is not supported on this platform",
        ))
    }
}

fn record_audit(
    state: &AppState,
    action: &str,
    status: &str,
    actor: &str,
    source_ip: Option<&str>,
    detail: Value,
) {
    let level = if status == "success" { "info" } else { "warn" };
    let ev = AuditEvent::new("system", action, actor)
        .level(level)
        .status(status)
        .source_ip(source_ip.map(str::to_string))
        .detail(detail);
    if let Err(e) = state.db().insert_audit(&ev) {
        tracing::error!("failed to write update audit log: {e}");
    }
}

// ---------------------------------------------------------------------------
// Download & install
// ---------------------------------------------------------------------------

/// Parse the first 64-hex-char token of a `sha256sum`-style file.
fn parse_checksum(text: &str) -> Option<String> {
    let token = text.split_whitespace().next()?;
    if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn binary_file_name() -> &'static str {
    if cfg!(windows) {
        "ssh-mcp-gateway.exe"
    } else {
        "ssh-mcp-gateway"
    }
}

fn extract_binary(asset_name: &str, archive: &[u8]) -> Result<Vec<u8>, UpdateError> {
    let want = binary_file_name();
    let max = MAX_ARCHIVE_BYTES as usize;
    if asset_name.ends_with(".zip") {
        let reader = Cursor::new(archive);
        let mut zip = zip::ZipArchive::new(reader)
            .map_err(|e| UpdateError::Upstream(format!("解析 zip 发布包失败：{e}")))?;
        for i in 0..zip.len() {
            let mut entry = zip
                .by_index(i)
                .map_err(|e| UpdateError::Upstream(format!("读取 zip 条目失败：{e}")))?;
            if !entry.is_file() {
                continue;
            }
            let name = entry.name().rsplit('/').next().unwrap_or("");
            if name == want {
                let mut buf = Vec::with_capacity(entry.size() as usize);
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| UpdateError::Upstream(format!("解压发布包失败：{e}")))?;
                if buf.is_empty() || buf.len() > max {
                    return Err(UpdateError::Upstream("发布包中的可执行文件大小异常".into()));
                }
                return Ok(buf);
            }
        }
        Err(UpdateError::Upstream(format!(
            "发布包 {asset_name} 中未找到 {want}"
        )))
    } else if asset_name.ends_with(".tar.gz") || asset_name.ends_with(".tgz") {
        let decoder = flate2::read::GzDecoder::new(Cursor::new(archive));
        let mut tar = tar::Archive::new(decoder);
        let entries = tar
            .entries()
            .map_err(|e| UpdateError::Upstream(format!("解析 tar.gz 发布包失败：{e}")))?;
        for entry in entries {
            let mut entry = entry
                .map_err(|e| UpdateError::Upstream(format!("读取 tar 条目失败：{e}")))?;
            let is_file = entry.header().entry_type().is_file();
            let path = entry
                .path()
                .map_err(|e| UpdateError::Upstream(format!("读取 tar 条目路径失败：{e}")))?
                .into_owned();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if is_file && name == want {
                let mut buf = Vec::new();
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| UpdateError::Upstream(format!("解压发布包失败：{e}")))?;
                if buf.is_empty() || buf.len() > max {
                    return Err(UpdateError::Upstream("发布包中的可执行文件大小异常".into()));
                }
                return Ok(buf);
            }
        }
        Err(UpdateError::Upstream(format!(
            "发布包 {asset_name} 中未找到 {want}"
        )))
    } else {
        Err(UpdateError::Upstream(format!(
            "不支持的发布包格式：{asset_name}"
        )))
    }
}

struct InstallOutcome {
    restart_required: bool,
    message: String,
}

fn stage_and_replace(bytes: &[u8], data_dir: &Path) -> Result<InstallOutcome, UpdateError> {
    let exe = std::env::current_exe()
        .map_err(|e| UpdateError::Internal(format!("无法定位当前可执行文件：{e}")))?;

    // First try to place the new binary next to the current one and swap it.
    let parent = exe.parent().unwrap_or_else(|| Path::new("."));
    let file_name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(binary_file_name());
    let staged: PathBuf = parent.join(format!(".{file_name}.new"));

    let write_staged = || -> std::io::Result<()> {
        std::fs::write(&staged, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    };

    if write_staged().is_ok() {
        let swap = swap_binary(&exe, &staged);
        match swap {
            Ok(()) => {
                return Ok(InstallOutcome {
                    restart_required: true,
                    message: "新版本已安装，请重启 ssh-mcp-gateway 服务后生效".into(),
                });
            }
            Err(e) => {
                let _ = std::fs::remove_file(&staged);
                tracing::warn!("failed to swap binary at {}: {e}", exe.display());
            }
        }
    }

    // Fallback: keep the extracted binary in the data directory and tell the
    // operator where it is so they can replace the executable manually.
    let fallback_dir = data_dir.join("updates");
    std::fs::create_dir_all(&fallback_dir)
        .map_err(|e| UpdateError::Internal(format!("创建更新目录失败：{e}")))?;
    let fallback_path = fallback_dir.join(binary_file_name());
    std::fs::write(&fallback_path, bytes)
        .map_err(|e| UpdateError::Internal(format!("保存新版本文件失败：{e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&fallback_path, std::fs::Permissions::from_mode(0o755));
    }
    Ok(InstallOutcome {
        restart_required: false,
        message: format!(
            "新版本已下载到 {}，但无权限覆盖正在运行的程序 {}；请手动替换该文件后重启服务",
            fallback_path.display(),
            exe.display()
        ),
    })
}

#[cfg(unix)]
fn swap_binary(exe: &Path, staged: &Path) -> std::io::Result<()> {
    // rename(2) atomically replaces the target; a running executable keeps
    // its old inode until the process exits.
    std::fs::rename(staged, exe)
}

#[cfg(windows)]
fn swap_binary(exe: &Path, staged: &Path) -> std::io::Result<()> {
    let old = exe.with_extension(format!(
        "{}.old",
        exe.extension().and_then(|e| e.to_str()).unwrap_or("exe")
    ));
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old)?;
    match std::fs::rename(staged, exe) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Roll back so the installation keeps working.
            let _ = std::fs::rename(&old, exe);
            Err(e)
        }
    }
}

/// Record a manual update check in the audit log.
pub fn audit_manual_check(state: &AppState, actor: &str, source_ip: Option<&str>, result: &Value) {
    let has_update = result.get("has_update").and_then(Value::as_bool).unwrap_or(false);
    let latest = result
        .pointer("/latest/version")
        .and_then(Value::as_str)
        .unwrap_or("");
    let is_preview = result
        .pointer("/latest/is_preview")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let kind = if is_preview { "预览版" } else { "版本" };
    let msg = if has_update {
        format!("手动检查更新：发现新{kind} v{latest}（当前 v{}）", current_version())
    } else {
        format!("手动检查更新：当前已是最新版本 v{}", current_version())
    };
    record_audit(
        state,
        "update.checked",
        "success",
        actor,
        source_ip,
        json!({
            "current_version": current_version(),
            "latest_version": if latest.is_empty() { Value::Null } else { json!(latest) },
            "is_preview": is_preview,
            "has_update": has_update,
            "message": msg,
        }),
    );
}

pub fn audit_check_failed(state: &AppState, actor: &str, source_ip: Option<&str>, error: &str) {
    record_audit(
        state,
        "update.check_failed",
        "error",
        actor,
        source_ip,
        json!({
            "trigger": "manual",
            "error": error,
            "message": format!("检查更新失败：{error}"),
        }),
    );
}

pub fn audit_auto_check_toggled(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    enabled: bool,
) {
    record_audit(
        state,
        "update.settings_updated",
        "success",
        actor,
        source_ip,
        json!({
            "auto_check": enabled,
            "message": if enabled { "已开启自动检查更新（每 8 小时）" } else { "已关闭自动检查更新" },
        }),
    );
}

pub fn audit_preview_toggled(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
    enabled: bool,
) {
    record_audit(
        state,
        "update.settings_updated",
        "success",
        actor,
        source_ip,
        json!({
            "preview_channel": enabled,
            "message": if enabled { "已开启预览版（main 最新构建）更新检查" } else { "已关闭预览版更新检查" },
        }),
    );
}

/// Progress snapshot of an in-flight (or recently finished) upgrade task.
#[derive(Debug, Clone, Serialize)]
pub struct InstallJob {
    pub running: bool,
    /// `idle` | `starting` | `downloading` | `verifying` | `extracting` | `installing` | `done` | `failed`
    pub phase: String,
    pub version: Option<String>,
    pub asset_name: Option<String>,
    pub downloaded: u64,
    pub total: u64,
    /// 0-100 when the total size is known; `null` otherwise.
    pub percent: Option<f64>,
    pub message: String,
    pub error: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub restart_required: bool,
}

impl Default for InstallJob {
    fn default() -> Self {
        Self {
            running: false,
            phase: "idle".into(),
            version: None,
            asset_name: None,
            downloaded: 0,
            total: 0,
            percent: None,
            message: String::new(),
            error: None,
            started_at: None,
            finished_at: None,
            restart_required: false,
        }
    }
}

static INSTALL_JOB: parking_lot::Mutex<Option<InstallJob>> = parking_lot::Mutex::new(None);

pub fn current_job() -> InstallJob {
    INSTALL_JOB.lock().clone().unwrap_or_default()
}

fn mutate_job(f: impl FnOnce(&mut InstallJob)) {
    let mut slot = INSTALL_JOB.lock();
    let job = slot.get_or_insert_with(InstallJob::default);
    f(job);
}

fn calc_percent(downloaded: u64, total: u64) -> Option<f64> {
    if total > 0 {
        Some(((downloaded as f64 / total as f64) * 100.0).clamp(0.0, 100.0))
    } else {
        None
    }
}

/// Validate that an update can be installed and start the download/upgrade
/// in the background. Progress is exposed through `GET /api/update/progress`
/// (and the `install` field of `GET /api/update`).
///
/// Downloading only ever starts after this explicit call — update checks
/// themselves never download or install anything.
pub async fn start_install(
    state: &AppState,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<Value, UpdateError> {
    if current_job().running {
        return Err(UpdateError::BadRequest(
            "已有升级任务正在进行中，请等待完成".into(),
        ));
    }
    // Hold the lock across the spawned task so checks cannot interleave.
    let guard = UPDATE_LOCK.lock().await;
    let st = load_state(state);
    let current = current_version();
    if st.restart_required {
        return Err(UpdateError::BadRequest(
            "新版本已下载并安装，请先「立即重启并更新」或「下次启动时更新」，无需重复下载".into(),
        ));
    }
    if st.latest_is_preview && !preview_enabled(state) {
        return Err(UpdateError::BadRequest(
            "当前已关闭预览版更新，请开启后重新检查更新".into(),
        ));
    }
    let has_update = st
        .latest_version
        .as_deref()
        .map(|v| is_newer(v, current))
        .unwrap_or(false);
    if !has_update {
        return Err(UpdateError::BadRequest(
            "当前已是最新版本，或尚未检查到可用更新，请先检查更新".into(),
        ));
    }
    let latest_version = st.latest_version.clone().unwrap_or_default();
    let asset_name = st.asset_name.clone().ok_or_else(|| {
        UpdateError::BadRequest(format!(
            "最新版本 v{latest_version} 没有适配当前平台（{}）的发布包，请前往发布页手动下载",
            platform_target()
        ))
    })?;
    let asset_url = st
        .asset_url
        .clone()
        .ok_or_else(|| UpdateError::BadRequest("缺少发布包下载地址，请重新检查更新".into()))?;
    if !st.checksum_available {
        return Err(UpdateError::BadRequest(
            "该发布包缺少 SHA-256 校验文件，出于安全考虑已取消自动升级，请前往发布页手动下载"
                .into(),
        ));
    }

    {
        let mut slot = INSTALL_JOB.lock();
        if slot.as_ref().map(|j| j.running).unwrap_or(false) {
            return Err(UpdateError::BadRequest(
                "已有升级任务正在进行中，请等待完成".into(),
            ));
        }
        let mut job = InstallJob::default();
        job.running = true;
        job.phase = "starting".into();
        job.version = Some(latest_version.clone());
        job.asset_name = Some(asset_name.clone());
        job.total = st.asset_size.unwrap_or(0);
        job.message = "准备下载新版本…".into();
        job.started_at = Some(now_rfc3339());
        *slot = Some(job);
    }

    let state2 = state.clone();
    let actor = actor.to_string();
    let source_ip = source_ip.map(str::to_string);
    tokio::spawn(async move {
        let _guard = guard;
        if let Err(err) = run_install(
            &state2,
            &latest_version,
            &asset_name,
            &asset_url,
            &actor,
            source_ip.as_deref(),
        )
        .await
        {
            tracing::warn!("update install failed: {}", err.message());
            let msg = match &err {
                UpdateError::BadRequest(m) => m.clone(),
                _ => "升级失败，请稍后重试或前往发布页手动下载".to_string(),
            };
            mutate_job(|job| {
                job.running = false;
                job.phase = "failed".into();
                job.error = Some(msg.clone());
                job.message = msg.clone();
                job.finished_at = Some(now_rfc3339());
            });
            record_audit(
                &state2,
                "update.install_failed",
                "error",
                &actor,
                source_ip.as_deref(),
                json!({
                    "from_version": current,
                    "to_version": latest_version,
                    "error": msg,
                    "message": format!("升级到 v{latest_version} 失败：{msg}"),
                }),
            );
        }
    });
    Ok(status_json(state))
}

async fn run_install(
    state: &AppState,
    latest_version: &str,
    asset_name: &str,
    asset_url: &str,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<(), UpdateError> {
    let client = http_client(DOWNLOAD_TIMEOUT_SECS)?;
    let auth_header = github_token();

    // 1. Fetch checksum file.
    let sum_url = format!("{asset_url}.sha256");
    let mut sum_req = client.get(&sum_url);
    if let Some(t) = &auth_header {
        sum_req = sum_req.bearer_auth(t);
    }
    let sum_resp = sum_req
        .send()
        .await
        .map_err(|e| UpdateError::Upstream(format!("下载校验文件失败：{e}")))?;
    if !sum_resp.status().is_success() {
        return Err(UpdateError::Upstream(format!(
            "下载校验文件失败：HTTP {}",
            sum_resp.status().as_u16()
        )));
    }
    let sum_text = sum_resp
        .text()
        .await
        .map_err(|e| UpdateError::Upstream(format!("读取校验文件失败：{e}")))?;
    let expected = parse_checksum(&sum_text)
        .ok_or_else(|| UpdateError::Upstream("校验文件格式无效，已取消升级".into()))?;

    // 2. Download archive with streaming progress.
    mutate_job(|job| {
        job.phase = "downloading".into();
        job.message = "正在下载新版本…".into();
        job.downloaded = 0;
        job.percent = Some(0.0);
    });
    let mut dl_req = client.get(asset_url);
    if let Some(t) = &auth_header {
        dl_req = dl_req.bearer_auth(t);
    }
    let dl_resp = dl_req
        .send()
        .await
        .map_err(|e| UpdateError::Upstream(format!("下载发布包失败：{e}")))?;
    if !dl_resp.status().is_success() {
        return Err(UpdateError::Upstream(format!(
            "下载发布包失败：HTTP {}",
            dl_resp.status().as_u16()
        )));
    }
    let total = dl_resp.content_length().unwrap_or(0);
    if total > MAX_ARCHIVE_BYTES {
        return Err(UpdateError::Upstream("发布包体积超过限制，已取消下载".into()));
    }
    mutate_job(|job| {
        if total > 0 {
            job.total = total;
        }
        job.percent = calc_percent(job.downloaded, job.total);
    });

    let mut archive: Vec<u8> = Vec::with_capacity(total.min(MAX_ARCHIVE_BYTES) as usize);
    let mut stream = dl_resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| UpdateError::Upstream(format!("下载发布包中断：{e}")))?;
        archive.extend_from_slice(&chunk);
        let downloaded = archive.len() as u64;
        if downloaded > MAX_ARCHIVE_BYTES {
            return Err(UpdateError::Upstream("发布包体积超过限制，已取消下载".into()));
        }
        mutate_job(|job| {
            job.downloaded = downloaded;
            job.percent = calc_percent(downloaded, job.total);
        });
    }
    if archive.is_empty() {
        return Err(UpdateError::Upstream("下载到的发布包为空，已取消升级".into()));
    }
    mutate_job(|job| {
        job.phase = "verifying".into();
        job.message = "正在校验 SHA-256…".into();
        if job.total == 0 {
            job.total = archive.len() as u64;
        }
        job.percent = Some(100.0);
    });

    // 3. Verify SHA-256 before touching the executable.
    let actual = sha256_hex(&archive);
    if actual != expected {
        return Err(UpdateError::Upstream(format!(
            "发布包 SHA-256 校验失败（期望 {expected}，实际 {actual}），已取消升级"
        )));
    }

    // 4. Extract the binary.
    mutate_job(|job| {
        job.phase = "extracting".into();
        job.message = "正在解压发布包…".into();
    });
    let binary = extract_binary(asset_name, &archive)?;

    // 5. Swap the executable.
    mutate_job(|job| {
        job.phase = "installing".into();
        job.message = "正在安装新版本…".into();
    });
    let data_dir = state.runtime().data_dir.clone();
    let mut outcome = stage_and_replace(&binary, &data_dir)?;
    if outcome.restart_required {
        outcome.message =
            format!("新版本 v{latest_version} 已安装，请重启 ssh-mcp-gateway 服务后生效");
    }

    let now = now_rfc3339();
    let mut st = load_state(state);
    st.latest_version = Some(latest_version.to_string());
    st.installed_version = Some(latest_version.to_string());
    st.installed_at = Some(now.clone());
    st.restart_required = outcome.restart_required;
    st.restart_deferred = false;
    st.install_message = Some(outcome.message.clone());
    st.last_error = None;
    save_state(state, &st)?;

    mutate_job(|job| {
        job.running = false;
        job.phase = "done".into();
        job.percent = Some(100.0);
        job.message = outcome.message.clone();
        job.error = None;
        job.finished_at = Some(now.clone());
        job.restart_required = outcome.restart_required;
    });

    record_audit(
        state,
        "update.installed",
        "success",
        actor,
        source_ip,
        json!({
            "from_version": current_version(),
            "to_version": latest_version,
            "asset": asset_name,
            "sha256": actual,
            "restart_required": outcome.restart_required,
            "message": outcome.message,
        }),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn atom_release_extraction() {
        let atom = r#"<?xml version="1.0"?><feed>
<entry><id>tag:github.com,2008:Repository/1/v0.0.3</id><updated>2026-12-21T10:00:00Z</updated><content type="html">&lt;p&gt;old notes&lt;/p&gt;</content></entry>
<entry><id>tag:github.com,2008:Repository/1/v0.0.4</id><link rel="alternate" type="text/html" href="https://github.com/zvzo/mcp-ssh-gateway/releases/tag/v0.0.4"/><updated>2026-12-21T15:30:00Z</updated><content type="html">&lt;h2&gt;Highlights&lt;/h2&gt;&lt;ul&gt;&lt;li&gt;Theme toggle &amp;amp; more&lt;/li&gt;&lt;li&gt;Fix &amp;quot;x&amp;quot;&lt;/li&gt;&lt;/ul&gt;</content></entry>
</feed>"#;
        let (notes, updated) = extract_atom_release(atom, "v0.0.4").expect("entry");
        assert_eq!(updated.as_deref(), Some("2026-12-21T15:30:00Z"));
        let notes = notes.unwrap();
        assert!(notes.contains("Highlights"), "{notes}");
        assert!(notes.contains("Theme toggle & more"), "{notes}");
        assert!(notes.contains("Fix \"x\""), "{notes}");
        assert!(!notes.contains("<"), "tags should be stripped: {notes}");
        assert!(extract_atom_release(atom, "v9.9.9").is_none());
    }

    #[test]
    fn upstream_errors_are_sanitized_for_users() {
        let e = UpdateError::Upstream(
            "GitHub Releases API 返回 HTTP 403（GitHub API 匿名配额已用尽）".into(),
        );
        assert!(e.message().contains("403"));
        let user = e.user_message();
        assert!(!user.contains("403"), "{user}");
        assert!(!user.contains("HTTP"), "{user}");
        assert!(!user.contains("配额"), "{user}");
        assert_eq!(
            UpdateError::BadRequest("已有升级任务正在进行中".into()).user_message(),
            "已有升级任务正在进行中"
        );
    }

    #[test]
    fn version_comparison() {
        assert!(is_newer("0.2.0", "0.1.0"));
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));
        assert!(!is_newer("not-a-version", "0.1.0"));
        assert!(is_newer("0.1.1", "0.1.0-beta.1"));
    }

    #[test]
    fn repo_normalisation() {
        assert_eq!(
            normalize_repo("https://github.com/zvzo/mcp-ssh-gateway"),
            Some("zvzo/mcp-ssh-gateway".into())
        );
        assert_eq!(
            normalize_repo("https://github.com/zvzo/mcp-ssh-gateway.git"),
            Some("zvzo/mcp-ssh-gateway".into())
        );
        assert_eq!(
            normalize_repo("git@github.com:zvzo/mcp-ssh-gateway.git"),
            Some("zvzo/mcp-ssh-gateway".into())
        );
        assert_eq!(normalize_repo("zvzo/mcp-ssh-gateway"), Some("zvzo/mcp-ssh-gateway".into()));
        assert_eq!(normalize_repo("zvzo"), None);
    }

    #[test]
    fn asset_selection() {
        let assets = vec![
            GhAsset {
                name: "ssh-mcp-gateway-aarch64-apple-darwin.tar.gz".into(),
                browser_download_url: "https://example.com/a.tar.gz".into(),
                size: 10,
            },
            GhAsset {
                name: "ssh-mcp-gateway-aarch64-apple-darwin.tar.gz.sha256".into(),
                browser_download_url: "https://example.com/a.tar.gz.sha256".into(),
                size: 64,
            },
            GhAsset {
                name: "ssh-mcp-gateway-x86_64-pc-windows-msvc.zip".into(),
                browser_download_url: "https://example.com/w.zip".into(),
                size: 12,
            },
        ];
        let (a, sum) = select_asset(&assets, "aarch64-apple-darwin");
        assert_eq!(a.unwrap().name, "ssh-mcp-gateway-aarch64-apple-darwin.tar.gz");
        assert!(sum);
        let (a, sum) = select_asset(&assets, "x86_64-pc-windows-msvc");
        assert_eq!(a.unwrap().name, "ssh-mcp-gateway-x86_64-pc-windows-msvc.zip");
        assert!(!sum);
        let (a, sum) = select_asset(&assets, "x86_64-apple-darwin");
        assert!(a.is_none());
        assert!(!sum);
    }

    #[test]
    fn checksum_parsing() {
        let h = "a".repeat(64);
        assert_eq!(parse_checksum(&format!("{h}  file.tar.gz\n")), Some(h.clone()));
        assert_eq!(parse_checksum(&format!("{}\n", h.to_uppercase())), Some(h));
        assert_eq!(parse_checksum("deadbeef"), None);
        assert_eq!(parse_checksum(""), None);
    }

    #[test]
    fn extract_tar_gz_binary() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let payload = b"fake-binary-contents";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "ssh-mcp-gateway-x86_64-unknown-linux-gnu/ssh-mcp-gateway", &payload[..])
                .unwrap();
        }
        let archive = gz.finish().unwrap();
        let name = if cfg!(windows) {
            "ssh-mcp-gateway-x86_64-pc-windows-msvc.tar.gz"
        } else {
            "ssh-mcp-gateway-x86_64-unknown-linux-gnu.tar.gz"
        };
        let out = extract_binary(name, &archive).unwrap();
        assert_eq!(out, b"fake-binary-contents");
    }

    #[test]
    fn extract_zip_binary() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let want = if cfg!(windows) {
                "dist/ssh-mcp-gateway-x86_64-pc-windows-msvc/ssh-mcp-gateway.exe"
            } else {
                "dist/ssh-mcp-gateway-x86_64-unknown-linux-gnu/ssh-mcp-gateway"
            };
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file(want, opts).unwrap();
            zw.write_all(b"zip-binary").unwrap();
            zw.finish().unwrap();
        }
        let archive = buf.into_inner();
        let out = extract_binary("ssh-mcp-gateway.zip", &archive).unwrap();
        assert_eq!(out, b"zip-binary");
    }

    #[test]
    fn preview_version_ordering() {
        assert!(is_newer("0.0.12-preview.42", "0.0.11"));
        assert!(is_newer("0.0.12-preview.43", "0.0.12-preview.42"));
        assert!(!is_newer("0.0.12-preview.42", "0.0.12-preview.42"));
        assert!(is_newer("0.0.12", "0.0.12-preview.42"));
        assert!(!is_newer("0.0.12-preview.42", "0.0.12"));
    }

    #[test]
    fn preview_manifest_parsing() {
        let m: PreviewManifest = serde_json::from_str(
            r#"{"version":"0.0.12-preview.7","commit":"abc","built_at":"2026-12-23T00:00:00Z","notes":"- feat: x"}"#,
        )
        .unwrap();
        assert_eq!(m.version, "0.0.12-preview.7");
        assert_eq!(m.commit.as_deref(), Some("abc"));
        assert_eq!(m.built_at.as_deref(), Some("2026-12-23T00:00:00Z"));
        assert_eq!(m.notes.as_deref(), Some("- feat: x"));
        let minimal: PreviewManifest =
            serde_json::from_str(r#"{"version":"0.0.12-preview.8"}"#).unwrap();
        assert!(minimal.commit.is_none());
        assert!(minimal.notes.is_none());
    }

    #[test]
    fn release_version_prefers_manifest_override() {
        let preview = GhRelease {
            tag_name: "preview".into(),
            name: None,
            body: None,
            html_url: String::new(),
            published_at: None,
            assets: vec![],
            source: None,
            version: Some("0.0.12-preview.9".into()),
            commit: None,
            is_preview: true,
        };
        assert_eq!(release_version(&preview), "0.0.12-preview.9");
        let stable = GhRelease {
            tag_name: "v0.0.11".into(),
            name: None,
            body: None,
            html_url: String::new(),
            published_at: None,
            assets: vec![],
            source: None,
            version: None,
            commit: None,
            is_preview: false,
        };
        assert_eq!(release_version(&stable), "0.0.11");
    }

    #[test]
    fn same_commit_comparison() {
        assert!(same_commit(Some("ABC123"), Some("abc123")));
        assert!(same_commit(Some(" abc123 "), Some("abc123")));
        assert!(!same_commit(Some("abc123"), Some("abc124")));
        assert!(!same_commit(Some(""), Some("")));
        assert!(!same_commit(None, Some("abc123")));
    }
}

//! Persistent update state, progress and public status/event types.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default key: whether the background checker is enabled (`"true"` / `"false"`).
///
/// The default is namespaced under `app_updater_`; hosts that keep state in a
/// shared settings table should override it via [`StorageKeys`](crate::StorageKeys).
pub const DEFAULT_KEY_AUTO_CHECK: &str = "app_updater_auto_check";
/// Default key: whether the rolling preview channel is considered.
pub const DEFAULT_KEY_PREVIEW: &str = "app_updater_preview";
/// Default key: JSON snapshot of the last known release and install state.
pub const DEFAULT_KEY_STATE: &str = "app_updater_state";

/// Default tag of the rolling prerelease updated by every push to the main
/// branch; hosts may pick another tag via [`PreviewChannel`](crate::PreviewChannel).
pub const PREVIEW_TAG: &str = "preview";
/// Default file name of the preview build manifest uploaded alongside the archives.
pub const PREVIEW_MANIFEST_ASSET: &str = "preview.json";

/// Errors returned by update operations.
///
/// The enum is non-exhaustive: hosts should map [`BadRequest`](UpdateError::BadRequest)
/// to HTTP 400, [`Upstream`](UpdateError::Upstream) to 502,
/// [`Internal`](UpdateError::Internal) to 500 and keep a fallback for future variants.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum UpdateError {
    /// Invalid state for the requested action.
    #[error("{0}")]
    BadRequest(String),
    /// GitHub / network / checksum / archive failure.
    #[error("{0}")]
    Upstream(String),
    /// Local filesystem / storage failure.
    #[error("{0}")]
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

/// Event emitted for every notable update action. Hosts can forward it to an
/// audit log, UI notification or metrics pipeline.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct UpdateEvent {
    /// Stable action name, e.g. `update.checked`, `update.available`,
    /// `update.install_failed`, `update.installed`, `update.restart_scheduled`.
    pub action: String,
    /// `success` or `error`.
    pub status: String,
    /// Who triggered the action (`admin`, `system`, `user`, …).
    pub actor: String,
    pub source_ip: Option<String>,
    pub detail: Value,
}

/// Persisted update state (serialized as JSON in the [`StateStore`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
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
    /// Whether `latest_*` describes a preview build instead of a tagged stable release.
    pub latest_is_preview: bool,
    /// Commit SHA of the preview build (best effort).
    pub latest_commit: Option<String>,
    /// Latest version already announced via event (avoids repeat entries).
    pub notified_version: Option<String>,
    /// Set after a successful install; cleared once the new binary is running.
    pub restart_required: bool,
    /// Host/user chose to apply the update on the next natural start instead of restarting now.
    pub restart_deferred: bool,
    pub installed_version: Option<String>,
    pub installed_at: Option<String>,
    pub install_message: Option<String>,
}

/// Latest release metadata exposed in [`UpdateStatus`].
#[derive(Debug, Clone, Default, Serialize)]
#[non_exhaustive]
pub struct LatestInfo {
    pub version: Option<String>,
    pub tag: Option<String>,
    pub name: Option<String>,
    pub notes: Option<String>,
    pub url: Option<String>,
    pub published_at: Option<String>,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: Option<u64>,
    pub checksum_available: bool,
    pub is_preview: bool,
    pub commit: Option<String>,
}

/// Progress snapshot of an in-flight (or recently finished) upgrade task.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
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

/// Full status returned by [`Updater::status`] and [`Updater::status_json`].
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct UpdateStatus {
    pub current_version: String,
    pub current_commit: Option<String>,
    pub repo: String,
    pub platform: String,
    pub auto_check: bool,
    pub preview_channel: bool,
    pub check_interval_hours: i64,
    pub last_check_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_checked_by: Option<String>,
    pub last_check_source: Option<String>,
    pub last_error: Option<String>,
    pub has_update: bool,
    pub can_self_install: bool,
    pub latest: LatestInfo,
    pub restart_required: bool,
    pub restart_deferred: bool,
    /// Legacy alias of `restart_required`, kept for hosts that already
    /// serialize this field. Prefer `restart_required` in new code.
    pub pending_restart: bool,
    pub installed_version: Option<String>,
    pub installed_at: Option<String>,
    pub install_message: Option<String>,
    pub install: InstallJob,
}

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

/// Whether both commits are known and identical (case-insensitive).
pub fn same_commit(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => {
            let a = a.trim();
            let b = b.trim();
            !a.is_empty() && a.eq_ignore_ascii_case(b)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn preview_version_ordering() {
        assert!(is_newer("0.0.12-preview.42", "0.0.11"));
        assert!(is_newer("0.0.12-preview.43", "0.0.12-preview.42"));
        assert!(!is_newer("0.0.12-preview.42", "0.0.12-preview.42"));
        assert!(is_newer("0.0.12", "0.0.12-preview.42"));
        assert!(!is_newer("0.0.12-preview.42", "0.0.12"));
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

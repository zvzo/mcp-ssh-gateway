//! Reusable self-update engine backed by GitHub Releases.
//!
//! The crate is application-agnostic: the host passes its identity (name,
//! version, commit, repository), a [`StateStore`] for persisting preferences
//! and check results, and optional hooks for events, installation and process
//! restart. A ready-made [`FileStore`] is included for desktop / CLI apps that
//! keep their state in a JSON file, while services can back [`StateStore`] with
//! their existing database.
//!
//! # Quick start
//!
//! ```no_run
//! use std::sync::Arc;
//! use std::time::Duration;
//! use app_updater::{FileStore, PreviewChannel, Updater, UpdaterConfig, PREVIEW_MANIFEST_ASSET, PREVIEW_TAG};
//!
//! # async fn demo() -> Result<(), app_updater::UpdateError> {
//! let config = UpdaterConfig::new("my-desktop-app", "1.2.3", "owner/repo")
//!     .binary_name("my-desktop-app")
//!     .preview_channel(PreviewChannel::new(PREVIEW_TAG, PREVIEW_MANIFEST_ASSET, "Preview builds"))
//!     .check_interval(Duration::from_secs(8 * 3600))
//!     .fallback_dir(std::env::temp_dir().join("my-app/updates"))
//!     .on_event(Arc::new(|event| {
//!         println!("[update] {} {}: {}", event.action, event.status, event.detail);
//!     }));
//!
//! let store = Arc::new(FileStore::new("/path/to/update-state.json"));
//! let updater = Updater::new(config, store);
//!
//! // Check, download & install, then apply the new binary on restart.
//! let status = updater.check("user", None).await?;
//! if status.has_update {
//!     updater.start_install("user", None).await?;
//! }
//! # Ok(())
//! # }
//! ```

mod config;
mod github;
mod install;
mod state;
mod store;
mod updater;

pub use config::{
    EventHook, PreviewChannel, RestartHook, ShutdownHook, StorageKeys, UpdaterConfig,
};
pub use github::{normalize_repo, platform_target};
pub use install::{
    ExecutableInstaller, InstallContext, InstallRequest, InstallResult, Installer,
    RESTART_DELAY_ENV, default_restart_process, extract_binary,
};
pub use state::{InstallJob, LatestInfo, UpdateError, UpdateEvent, UpdateState, UpdateStatus};
pub use store::{FileStore, MemoryStore, StateStore};
pub use updater::Updater;

/// Default keys used inside [`StateStore`] when the host does not supply [`StorageKeys`].
pub use state::{DEFAULT_KEY_AUTO_CHECK, DEFAULT_KEY_PREVIEW, DEFAULT_KEY_STATE};
pub use state::{PREVIEW_MANIFEST_ASSET, PREVIEW_TAG, is_newer, same_commit};

#[cfg(test)]
mod tests {
    use super::*;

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
}

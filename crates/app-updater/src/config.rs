//! Host-configurable behavior: identity, release location, hooks and limits.

use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use crate::install::Installer;
use crate::state::{DEFAULT_KEY_AUTO_CHECK, DEFAULT_KEY_PREVIEW, DEFAULT_KEY_STATE, UpdateEvent};

/// Callback invoked for every update event (audit log, UI toasts, metrics…).
pub type EventHook = Arc<dyn Fn(&UpdateEvent) + Send + Sync>;

/// Async hook run right before the process restarts (close connections, flush
/// state). The returned future must be `'static`.
pub type ShutdownHook = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Hook replacing the process with the newly installed binary. When `None`
/// the built-in [`default_restart_process`](crate::default_restart_process) is
/// used (Unix `exec`, Windows spawn + exit). Desktop apps can override this to
/// relaunch their bundle / app instance.
pub type RestartHook = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// Keys used in the host [`StateStore`](crate::StateStore).
///
/// Defaults are namespaced under `app_updater_`. Hosts that already persist
/// update preferences under other names (or share a settings table with the
/// rest of the application) should pass their own keys via
/// [`UpdaterConfig::keys`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StorageKeys {
    pub auto_check: String,
    pub preview: String,
    pub state: String,
}

impl StorageKeys {
    pub fn new(
        auto_check: impl Into<String>,
        preview: impl Into<String>,
        state: impl Into<String>,
    ) -> Self {
        Self {
            auto_check: auto_check.into(),
            preview: preview.into(),
            state: state.into(),
        }
    }
}

impl Default for StorageKeys {
    fn default() -> Self {
        Self {
            auto_check: DEFAULT_KEY_AUTO_CHECK.into(),
            preview: DEFAULT_KEY_PREVIEW.into(),
            state: DEFAULT_KEY_STATE.into(),
        }
    }
}

/// Configuration of an optional rolling preview channel (e.g. latest `main`
/// build published as a prerelease with a stable tag and manifest file).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PreviewChannel {
    /// Git tag of the rolling prerelease (never changes).
    pub tag: String,
    /// JSON manifest uploaded with the build, containing `version`, `commit`,
    /// `built_at` and `notes`.
    pub manifest_asset: String,
    /// Display name used for the preview release; hosts provide their own label.
    pub name: String,
}

impl PreviewChannel {
    pub fn new(
        tag: impl Into<String>,
        manifest_asset: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            manifest_asset: manifest_asset.into(),
            name: name.into(),
        }
    }
}

/// Configuration for [`Updater`](crate::Updater).
///
/// Use [`UpdaterConfig::new`] and the chained builder methods; defaults cover
/// the common case (GitHub Releases with `{asset_prefix}-{target}.tar.gz` /
/// `.zip` archives and a matching `.sha256` file).
pub struct UpdaterConfig {
    /// Application name (user-facing messages, HTTP user agent).
    pub app_name: String,
    /// Executable name inside release archives, without extension.
    pub binary_name: String,
    /// Version of the running binary.
    pub current_version: String,
    /// Git commit of the running binary (optional, used to ignore preview
    /// builds of the same commit).
    pub current_commit: Option<String>,
    /// GitHub repository in `owner/repo` form.
    pub repo: String,
    /// Asset name prefix, assets are expected as `{asset_prefix}-{target}{.tar.gz|.zip}`.
    pub asset_prefix: String,
    /// Target triple used in asset names, see [`platform_target`](crate::platform_target).
    pub target: String,
    /// Optional rolling preview channel.
    pub preview: Option<PreviewChannel>,
    /// Minimum interval between automatic background checks.
    pub check_interval: Duration,
    /// Delay before the first background check after the worker starts.
    pub startup_delay: Duration,
    /// How often the background worker wakes up to test whether a check is due.
    pub worker_tick: Duration,
    /// Timeout for release metadata requests.
    pub api_timeout: Duration,
    /// Timeout for asset downloads.
    pub download_timeout: Duration,
    /// Hard cap for downloaded release archives.
    pub max_archive_bytes: u64,
    /// Maximum characters kept from release notes.
    pub max_release_notes_chars: usize,
    /// Directory where the extracted binary is stored when the running
    /// executable cannot be replaced in place.
    pub fallback_dir: PathBuf,
    /// Optional GitHub token for private repositories / higher rate limits.
    pub github_token: Option<String>,
    /// Skip the REST API fallback and only use GitHub web endpoints.
    pub force_web_only: bool,
    /// Delay between the HTTP response and the actual process restart.
    pub restart_flush_delay: Duration,
    /// Upper bound for the `on_before_restart` hook. If graceful shutdown takes
    /// longer, the timeout is logged and the restart proceeds anyway.
    /// Default: 10 seconds (empirical starting point, tune per host).
    pub restart_shutdown_timeout: Duration,
    /// Custom installer. `None` uses the built-in executable replacer.
    pub installer: Option<Arc<dyn Installer>>,
    pub on_event: Option<EventHook>,
    pub on_before_restart: Option<ShutdownHook>,
    pub on_restart: Option<RestartHook>,
    pub keys: StorageKeys,
}

impl fmt::Debug for UpdaterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdaterConfig")
            .field("app_name", &self.app_name)
            .field("binary_name", &self.binary_name)
            .field("current_version", &self.current_version)
            .field("repo", &self.repo)
            .field("asset_prefix", &self.asset_prefix)
            .field("target", &self.target)
            .field("preview", &self.preview)
            .field("check_interval", &self.check_interval)
            .field("fallback_dir", &self.fallback_dir)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

impl UpdaterConfig {
    pub fn new(
        app_name: impl Into<String>,
        current_version: impl Into<String>,
        repo: impl Into<String>,
    ) -> Self {
        let app_name = app_name.into();
        Self {
            binary_name: app_name.clone(),
            app_name,
            current_version: current_version.into(),
            current_commit: None,
            repo: repo.into(),
            asset_prefix: String::new(),
            target: crate::github::platform_target().to_string(),
            preview: None,
            check_interval: Duration::from_secs(8 * 3600),
            startup_delay: Duration::from_secs(5),
            worker_tick: Duration::from_secs(30 * 60),
            api_timeout: Duration::from_secs(20),
            download_timeout: Duration::from_secs(600),
            max_archive_bytes: 300 * 1024 * 1024,
            max_release_notes_chars: 20_000,
            fallback_dir: std::env::temp_dir().join("app-updater"),
            github_token: None,
            force_web_only: false,
            restart_flush_delay: Duration::from_millis(600),
            restart_shutdown_timeout: Duration::from_secs(10),
            installer: None,
            on_event: None,
            on_before_restart: None,
            on_restart: None,
            keys: StorageKeys::default(),
        }
        .asset_prefix_from_app_name()
    }

    fn asset_prefix_from_app_name(mut self) -> Self {
        if self.asset_prefix.is_empty() {
            self.asset_prefix = self.app_name.clone();
        }
        self
    }

    pub fn binary_name(mut self, name: impl Into<String>) -> Self {
        self.binary_name = name.into();
        self
    }

    pub fn current_commit(mut self, commit: Option<String>) -> Self {
        self.current_commit = commit.filter(|c| !c.trim().is_empty());
        self
    }

    pub fn asset_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.asset_prefix = prefix.into();
        self
    }

    pub fn target(mut self, target: impl Into<String>) -> Self {
        self.target = target.into();
        self
    }

    pub fn preview_channel(mut self, preview: PreviewChannel) -> Self {
        self.preview = Some(preview);
        self
    }

    pub fn check_interval(mut self, interval: Duration) -> Self {
        self.check_interval = interval;
        self
    }

    pub fn startup_delay(mut self, delay: Duration) -> Self {
        self.startup_delay = delay;
        self
    }

    pub fn worker_tick(mut self, tick: Duration) -> Self {
        self.worker_tick = tick;
        self
    }

    pub fn fallback_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.fallback_dir = dir.into();
        self
    }

    pub fn github_token(mut self, token: Option<String>) -> Self {
        self.github_token = token.filter(|t| !t.trim().is_empty());
        self
    }

    pub fn force_web_only(mut self, force: bool) -> Self {
        self.force_web_only = force;
        self
    }

    pub fn restart_shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.restart_shutdown_timeout = timeout;
        self
    }

    pub fn installer(mut self, installer: Arc<dyn Installer>) -> Self {
        self.installer = Some(installer);
        self
    }

    pub fn on_event(mut self, hook: EventHook) -> Self {
        self.on_event = Some(hook);
        self
    }

    pub fn on_before_restart(mut self, hook: ShutdownHook) -> Self {
        self.on_before_restart = Some(hook);
        self
    }

    pub fn on_restart(mut self, hook: RestartHook) -> Self {
        self.on_restart = Some(hook);
        self
    }

    pub fn keys(mut self, keys: StorageKeys) -> Self {
        self.keys = keys;
        self
    }
}

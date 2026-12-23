//! The [`Updater`] state machine: checks, persistence, install and restart.

use std::sync::Arc;

use chrono::Utc;
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::config::UpdaterConfig;
use crate::github::{
    fetch_candidate_release, http_client, release_version, select_asset, truncate_chars,
};
use crate::install::{
    ExecutableInstaller, InstallContext, InstallRequest, Installer, extract_binary, parse_checksum,
    sha256_hex,
};
use crate::state::{
    InstallJob, LatestInfo, UpdateError, UpdateEvent, UpdateState, UpdateStatus, is_newer,
};
use crate::store::StateStore;

fn busy_error() -> UpdateError {
    UpdateError::BadRequest("已有更新操作正在进行中，请稍后重试".into())
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn calc_percent(downloaded: u64, total: u64) -> Option<f64> {
    if total > 0 {
        Some(((downloaded as f64 / total as f64) * 100.0).clamp(0.0, 100.0))
    } else {
        None
    }
}

pub(crate) struct Inner {
    pub(crate) config: UpdaterConfig,
    pub(crate) store: Arc<dyn StateStore>,
    pub(crate) lock: Arc<Mutex<()>>,
    pub(crate) job: parking_lot::Mutex<Option<InstallJob>>,
}

/// Self-update engine for a single application.
///
/// Cloning is cheap (shared `Arc`): background worker, HTTP handlers and UI
/// code can all hold their own handle and observe the same state, lock and
/// install job.
#[derive(Clone)]
pub struct Updater {
    pub(crate) inner: Arc<Inner>,
}

impl Updater {
    pub fn new(config: UpdaterConfig, store: Arc<dyn StateStore>) -> Self {
        Self {
            inner: Arc::new(Inner {
                config,
                store,
                lock: Arc::new(Mutex::new(())),
                job: parking_lot::Mutex::new(None),
            }),
        }
    }

    pub fn config(&self) -> &UpdaterConfig {
        &self.inner.config
    }

    // ------------------------------------------------------------------
    // Store helpers
    // ------------------------------------------------------------------

    fn store_get(&self, key: &str) -> Result<Option<String>, UpdateError> {
        self.inner
            .store
            .get(key)
            .map_err(|e| UpdateError::Internal(format!("读取更新设置失败：{e}")))
    }

    fn store_set(&self, key: &str, value: &str) -> Result<(), UpdateError> {
        self.inner
            .store
            .set(key, value)
            .map_err(|e| UpdateError::Internal(format!("保存更新设置失败：{e}")))
    }

    pub fn load_state(&self) -> UpdateState {
        match self.store_get(&self.config().keys.state) {
            Ok(Some(raw)) => serde_json::from_str(&raw).unwrap_or_default(),
            _ => UpdateState::default(),
        }
    }

    fn save_state(&self, st: &UpdateState) -> Result<(), UpdateError> {
        let raw = serde_json::to_string(st)
            .map_err(|e| UpdateError::Internal(format!("序列化更新状态失败：{e}")))?;
        self.store_set(&self.config().keys.state, &raw)
            .map_err(|e| UpdateError::Internal(format!("保存更新状态失败：{}", e.message())))
    }

    fn emit(
        &self,
        action: &str,
        status: &str,
        actor: &str,
        source_ip: Option<&str>,
        detail: Value,
    ) {
        if let Some(hook) = &self.config().on_event {
            hook(&UpdateEvent {
                action: action.to_string(),
                status: status.to_string(),
                actor: actor.to_string(),
                source_ip: source_ip.map(str::to_string),
                detail,
            });
        }
    }

    // ------------------------------------------------------------------
    // Preferences
    // ------------------------------------------------------------------

    /// Whether automatic background checks are enabled (default: true).
    pub fn auto_check_enabled(&self) -> bool {
        match self.store_get(&self.config().keys.auto_check) {
            Ok(Some(v)) => !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "false" | "0" | "off" | "no"
            ),
            _ => true,
        }
    }

    /// Persist the automatic check preference and emit a settings event.
    pub fn set_auto_check(
        &self,
        enabled: bool,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<(), UpdateError> {
        self.store_set(
            &self.config().keys.auto_check,
            if enabled { "true" } else { "false" },
        )?;
        let hours = (self.config().check_interval.as_secs() / 3600).max(1);
        let message = if enabled {
            format!("已开启自动检查更新（每 {hours} 小时）")
        } else {
            "已关闭自动检查更新".into()
        };
        self.emit(
            "update.settings_updated",
            "success",
            actor,
            source_ip,
            json!({ "auto_check": enabled, "message": message }),
        );
        Ok(())
    }

    /// Whether checks should also consider the rolling preview channel.
    pub fn preview_enabled(&self) -> bool {
        if self.config().preview.is_none() {
            return false;
        }
        matches!(
            self.store_get(&self.config().keys.preview),
            Ok(Some(v))
                if matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "on" | "yes")
        )
    }

    /// Persist the preview channel preference and emit a settings event.
    pub fn set_preview_channel(
        &self,
        enabled: bool,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<(), UpdateError> {
        if enabled && self.config().preview.is_none() {
            return Err(UpdateError::BadRequest("当前应用未配置预览版通道".into()));
        }
        self.store_set(
            &self.config().keys.preview,
            if enabled { "true" } else { "false" },
        )?;
        if !enabled {
            // Drop a cached preview candidate so the UI does not keep offering
            // a preview build after the channel has been switched off. The
            // next check (manual or background) only considers stable releases.
            let mut st = self.load_state();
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
                self.save_state(&st)?;
            }
        }
        let message = if enabled {
            "已开启预览版（main 最新构建）更新检查"
        } else {
            "已关闭预览版更新检查"
        };
        self.emit(
            "update.settings_updated",
            "success",
            actor,
            source_ip,
            json!({ "preview_channel": enabled, "message": message }),
        );
        Ok(())
    }

    /// Clear the "restart required" flag once the newly installed binary is the
    /// one that is actually running. Call once during host startup.
    pub fn reconcile_startup(&self) {
        let mut st = self.load_state();
        if st.restart_required
            && st.installed_version.as_deref() == Some(self.config().current_version.as_str())
        {
            st.restart_required = false;
            st.restart_deferred = false;
            st.install_message = None;
            st.installed_version = None;
            st.installed_at = None;
            if let Err(e) = self.save_state(&st) {
                tracing::warn!("failed to reconcile update state: {e}");
            }
        }
    }

    // ------------------------------------------------------------------
    // Status / progress
    // ------------------------------------------------------------------

    fn has_update_in(&self, st: &UpdateState, preview_enabled: bool) -> bool {
        if st.restart_required {
            return false;
        }
        // A preview candidate cached while the channel was enabled must not be
        // offered after the channel has been switched off.
        if st.latest_is_preview && !preview_enabled {
            return false;
        }
        st.latest_version
            .as_deref()
            .map(|v| is_newer(v, &self.config().current_version))
            .unwrap_or(false)
    }

    /// Current status snapshot (also exposed as JSON by [`status_json`](Self::status_json)).
    pub fn status(&self) -> UpdateStatus {
        let st = self.load_state();
        let cfg = self.config();
        let auto_check = self.auto_check_enabled();
        let preview_enabled = self.preview_enabled();
        let has_update = self.has_update_in(&st, preview_enabled);
        let can_self_install = has_update && st.asset_url.is_some() && st.checksum_available;
        UpdateStatus {
            current_version: cfg.current_version.clone(),
            current_commit: cfg.current_commit.clone(),
            repo: cfg.repo.clone(),
            platform: cfg.target.clone(),
            auto_check,
            preview_channel: preview_enabled,
            check_interval_hours: (cfg.check_interval.as_secs() / 3600) as i64,
            last_check_at: st.last_check_at,
            last_success_at: st.last_success_at,
            last_checked_by: st.last_checked_by,
            last_check_source: st.last_source,
            last_error: st.last_error,
            has_update,
            can_self_install,
            latest: LatestInfo {
                version: st.latest_version,
                tag: st.latest_tag,
                name: st.release_name,
                notes: st.release_notes,
                url: st.release_url,
                published_at: st.published_at,
                asset_name: st.asset_name,
                asset_url: st.asset_url,
                asset_size: st.asset_size,
                checksum_available: st.checksum_available,
                is_preview: st.latest_is_preview,
                commit: st.latest_commit,
            },
            restart_required: st.restart_required,
            restart_deferred: st.restart_deferred,
            pending_restart: st.restart_required,
            installed_version: st.installed_version,
            installed_at: st.installed_at,
            install_message: st.install_message,
            install: self.job(),
        }
    }

    /// [`status`](Self::status) serialized as JSON (hosts can return it directly).
    pub fn status_json(&self) -> Value {
        serde_json::to_value(self.status()).unwrap_or_else(|_| json!({}))
    }

    /// Snapshot of the current (or most recent) install job.
    pub fn job(&self) -> InstallJob {
        self.inner.job.lock().clone().unwrap_or_default()
    }

    fn mutate_job(&self, f: impl FnOnce(&mut InstallJob)) {
        let mut slot = self.inner.job.lock();
        let job = slot.get_or_insert_with(InstallJob::default);
        f(job);
    }

    // ------------------------------------------------------------------
    // Checks
    // ------------------------------------------------------------------

    fn is_due(&self, st: &UpdateState) -> bool {
        let Some(last) = st.last_check_at.as_deref() else {
            return true;
        };
        match chrono::DateTime::parse_from_rfc3339(last) {
            Ok(dt) => {
                let elapsed = Utc::now().signed_duration_since(dt.with_timezone(&Utc));
                elapsed.num_seconds() >= self.config().check_interval.as_secs() as i64
            }
            Err(_) => true,
        }
    }

    /// Perform a check and persist the result. `trigger` is recorded as the
    /// checking source (`manual`, `startup`, `daily`).
    async fn check_locked(&self, trigger: &str) -> Result<UpdateState, UpdateError> {
        let mut st = self.load_state();
        let now = now_rfc3339();
        st.last_check_at = Some(now);

        let cfg = self.config();
        let preview_channel = self.preview_enabled();
        match fetch_candidate_release(cfg, preview_channel).await {
            Ok(release) => {
                let tag = release.tag_name.trim().to_string();
                let version = release_version(&release);
                let (asset, checksum_available) =
                    select_asset(&release.assets, &cfg.asset_prefix, &cfg.target);
                st.last_source = release.source.clone();
                st.latest_is_preview = release.is_preview;
                st.latest_commit = release.commit.clone();
                st.latest_version = Some(version.clone());
                st.latest_tag = Some(tag);
                st.release_name = release.name.filter(|n| !n.trim().is_empty());
                st.release_notes = release
                    .body
                    .map(|b| truncate_chars(b.trim(), cfg.max_release_notes_chars))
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
                self.save_state(&st)?;
                return Err(e);
            }
        }
        self.save_state(&st)?;
        Ok(st)
    }

    /// Manual / user-triggered check. Emits `update.checked` on success and
    /// `update.check_failed` on failure.
    pub async fn check(
        &self,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<UpdateStatus, UpdateError> {
        // Never queue behind an install/check in flight: the caller gets an
        // immediate "busy" answer instead of waiting for a 10-minute download.
        let _guard = self.inner.lock.try_lock().map_err(|_| busy_error())?;
        match self.check_locked("manual").await {
            Ok(st) => {
                let current = self.config().current_version.clone();
                let has_update = self.has_update_in(&st, self.preview_enabled());
                let latest = st.latest_version.clone().unwrap_or_default();
                let is_preview = st.latest_is_preview;
                let kind = if is_preview { "预览版" } else { "版本" };
                let message = if has_update {
                    format!("手动检查更新：发现新{kind} v{latest}（当前 v{current}）")
                } else {
                    format!("手动检查更新：当前已是最新版本 v{current}")
                };
                self.emit(
                    "update.checked",
                    "success",
                    actor,
                    source_ip,
                    json!({
                        "current_version": current,
                        "latest_version": if latest.is_empty() { Value::Null } else { json!(latest) },
                        "is_preview": is_preview,
                        "has_update": has_update,
                        "message": message,
                    }),
                );
                Ok(self.status())
            }
            Err(e) => {
                let msg = e.user_message();
                self.emit(
                    "update.check_failed",
                    "error",
                    actor,
                    source_ip,
                    json!({
                        "trigger": "manual",
                        "error": msg,
                        "message": format!("检查更新失败：{msg}"),
                    }),
                );
                Err(e)
            }
        }
    }

    /// Spawn the background check loop: first check shortly after startup,
    /// then at most once per `check_interval` (duty cycle governed by
    /// `worker_tick`). Returns the task handle so the host can abort it on
    /// shutdown.
    pub fn spawn_worker(&self) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        let startup = self.config().startup_delay;
        let tick = self.config().worker_tick;
        tokio::spawn(async move {
            tokio::time::sleep(startup).await;
            loop {
                if this.auto_check_enabled() {
                    this.background_check().await;
                }
                tokio::time::sleep(tick).await;
            }
        })
    }

    /// Trigger a background check as soon as possible if auto-check is enabled
    /// and a check is due (used e.g. right after the user enables auto-check).
    pub fn kick_background_check(&self) {
        if !self.auto_check_enabled() || !self.is_due(&self.load_state()) {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            this.background_check().await;
        });
    }

    async fn background_check(&self) {
        if !self.is_due(&self.load_state()) {
            return;
        }
        // Skip this tick when an install or another check is running; the
        // worker wakes up again on the next tick anyway.
        let Ok(_guard) = self.inner.lock.try_lock() else {
            return;
        };
        // Re-read under the lock: another check may have just finished.
        let snapshot = self.load_state();
        if !self.is_due(&snapshot) {
            return;
        }
        let trigger = if snapshot.last_check_at.is_none() {
            "startup"
        } else {
            "daily"
        };
        match self.check_locked(trigger).await {
            Ok(new_state) => {
                if self.has_update_in(&new_state, self.preview_enabled()) {
                    let latest = new_state.latest_version.clone().unwrap_or_default();
                    if new_state.notified_version.as_deref() != Some(latest.as_str()) {
                        let mut updated = new_state;
                        updated.notified_version = Some(latest.clone());
                        if let Err(e) = self.save_state(&updated) {
                            tracing::warn!("failed to persist update notification: {e}");
                        }
                        let current = self.config().current_version.clone();
                        let kind = if updated.latest_is_preview {
                            "预览版"
                        } else {
                            "版本"
                        };
                        tracing::info!("new {kind} v{latest} available (running v{current})");
                        self.emit(
                            "update.available",
                            "success",
                            "system",
                            None,
                            json!({
                                "current_version": current,
                                "latest_version": latest,
                                "is_preview": updated.latest_is_preview,
                                "release_url": updated.release_url,
                                "message": format!("发现新{kind} v{latest}（当前 v{current}）"),
                            }),
                        );
                    }
                }
            }
            Err(e) => {
                tracing::warn!("background update check failed: {}", e.message());
                let msg = e.user_message();
                self.emit(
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

    // ------------------------------------------------------------------
    // Install
    // ------------------------------------------------------------------

    /// Validate that an update can be installed and start downloading /
    /// installing in the background. Progress is available via
    /// [`job`](Self::job) and in [`status`](Self::status)`().install`.
    ///
    /// Downloading only ever starts after this explicit call — update checks
    /// themselves never download or install anything.
    pub async fn start_install(
        &self,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<UpdateStatus, UpdateError> {
        if self.job().running {
            return Err(UpdateError::BadRequest(
                "已有升级任务正在进行中，请等待完成".into(),
            ));
        }
        // Hold the lock across the spawned task so checks cannot interleave.
        // try_lock: a concurrent check/install returns "busy" immediately
        // instead of waiting for the other operation to finish.
        let guard = self
            .inner
            .lock
            .clone()
            .try_lock_owned()
            .map_err(|_| busy_error())?;
        let st = self.load_state();
        let current = self.config().current_version.clone();
        if st.restart_required {
            return Err(UpdateError::BadRequest(
                "新版本已下载并安装，请先「立即重启并更新」或「下次启动时更新」，无需重复下载"
                    .into(),
            ));
        }
        if st.latest_is_preview && !self.preview_enabled() {
            return Err(UpdateError::BadRequest(
                "当前已关闭预览版更新，请开启后重新检查更新".into(),
            ));
        }
        let has_update = st
            .latest_version
            .as_deref()
            .map(|v| is_newer(v, &current))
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
                self.config().target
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
            let mut slot = self.inner.job.lock();
            if slot.as_ref().map(|j| j.running).unwrap_or(false) {
                return Err(UpdateError::BadRequest(
                    "已有升级任务正在进行中，请等待完成".into(),
                ));
            }
            let job = InstallJob {
                running: true,
                phase: "starting".into(),
                version: Some(latest_version.clone()),
                asset_name: Some(asset_name.clone()),
                total: st.asset_size.unwrap_or(0),
                message: "准备下载新版本…".into(),
                started_at: Some(now_rfc3339()),
                ..InstallJob::default()
            };
            *slot = Some(job);
        }

        let this = self.clone();
        let actor = actor.to_string();
        let source_ip = source_ip.map(str::to_string);
        tokio::spawn(async move {
            let _guard = guard;
            if let Err(err) = this
                .run_install(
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
                this.mutate_job(|job| {
                    job.running = false;
                    job.phase = "failed".into();
                    job.error = Some(msg.clone());
                    job.message = msg.clone();
                    job.finished_at = Some(now_rfc3339());
                });
                let current = this.config().current_version.clone();
                this.emit(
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
        Ok(self.status())
    }

    async fn run_install(
        &self,
        latest_version: &str,
        asset_name: &str,
        asset_url: &str,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<(), UpdateError> {
        let cfg = self.config();
        let client = http_client(cfg, cfg.download_timeout)?;
        let auth_header = cfg.github_token.clone();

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
        self.mutate_job(|job| {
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
        let max_bytes = cfg.max_archive_bytes;
        let total = dl_resp.content_length().unwrap_or(0);
        if total > max_bytes {
            return Err(UpdateError::Upstream(
                "发布包体积超过限制，已取消下载".into(),
            ));
        }
        self.mutate_job(|job| {
            if total > 0 {
                job.total = total;
            }
            job.percent = calc_percent(job.downloaded, job.total);
        });

        let mut archive: Vec<u8> = Vec::with_capacity(total.min(max_bytes) as usize);
        let mut stream = dl_resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| UpdateError::Upstream(format!("下载发布包中断：{e}")))?;
            archive.extend_from_slice(&chunk);
            let downloaded = archive.len() as u64;
            if downloaded > max_bytes {
                return Err(UpdateError::Upstream(
                    "发布包体积超过限制，已取消下载".into(),
                ));
            }
            self.mutate_job(|job| {
                job.downloaded = downloaded;
                job.percent = calc_percent(downloaded, job.total);
            });
        }
        if archive.is_empty() {
            return Err(UpdateError::Upstream(
                "下载到的发布包为空，已取消升级".into(),
            ));
        }
        self.mutate_job(|job| {
            job.phase = "verifying".into();
            job.message = "正在校验 SHA-256…".into();
            if job.total == 0 {
                job.total = archive.len() as u64;
            }
            job.percent = Some(100.0);
        });

        // Hashing, decompression and filesystem replacement are CPU/IO bound;
        // keep them off the async worker threads. The archive is shared via
        // `Arc` so the 300 MB buffer is never cloned.
        let archive = Arc::new(archive);

        // 3. Verify SHA-256 before touching the executable.
        let actual = {
            let archive = Arc::clone(&archive);
            tokio::task::spawn_blocking(move || sha256_hex(archive.as_slice()))
                .await
                .map_err(|e| UpdateError::Internal(format!("校验任务失败：{e}")))?
        };
        if actual != expected {
            return Err(UpdateError::Upstream(format!(
                "发布包 SHA-256 校验失败（期望 {expected}，实际 {actual}），已取消升级"
            )));
        }

        // 4. Extract the binary.
        self.mutate_job(|job| {
            job.phase = "extracting".into();
            job.message = "正在解压发布包…".into();
        });
        let binary = {
            let archive = Arc::clone(&archive);
            let asset_name = asset_name.to_string();
            let binary_name = cfg.binary_name.clone();
            tokio::task::spawn_blocking(move || {
                extract_binary(&asset_name, archive.as_slice(), &binary_name, max_bytes)
            })
            .await
            .map_err(|e| UpdateError::Internal(format!("解压任务失败：{e}")))?
        }?;

        // 5. Apply the binary through the configured installer.
        self.mutate_job(|job| {
            job.phase = "installing".into();
            job.message = "正在安装新版本…".into();
        });
        let ctx = InstallContext {
            app_name: cfg.app_name.clone(),
            binary_name: cfg.binary_name.clone(),
            fallback_dir: cfg.fallback_dir.clone(),
        };
        let installer: Arc<dyn Installer> = cfg
            .installer
            .clone()
            .unwrap_or_else(|| Arc::new(ExecutableInstaller));
        let mut outcome = {
            let archive = Arc::clone(&archive);
            let version = latest_version.to_string();
            let asset_name = asset_name.to_string();
            let sha256 = actual.clone();
            tokio::task::spawn_blocking(move || {
                installer.install(
                    &ctx,
                    &InstallRequest {
                        version: &version,
                        asset_name: &asset_name,
                        archive: archive.as_slice(),
                        binary: &binary,
                        sha256: &sha256,
                    },
                )
            })
            .await
            .map_err(|e| UpdateError::Internal(format!("安装任务失败：{e}")))?
        }?;
        if outcome.restart_required {
            outcome.message = format!(
                "新版本 v{latest_version} 已安装，请重启 {} 后生效",
                cfg.app_name
            );
        }

        let now = now_rfc3339();
        let mut st = self.load_state();
        st.latest_version = Some(latest_version.to_string());
        st.installed_version = Some(latest_version.to_string());
        st.installed_at = Some(now.clone());
        st.restart_required = outcome.restart_required;
        st.restart_deferred = false;
        st.install_message = Some(outcome.message.clone());
        st.last_error = None;
        self.save_state(&st)?;

        self.mutate_job(|job| {
            job.running = false;
            job.phase = "done".into();
            job.percent = Some(100.0);
            job.message = outcome.message.clone();
            job.error = None;
            job.finished_at = Some(now.clone());
            job.restart_required = outcome.restart_required;
        });

        self.emit(
            "update.installed",
            "success",
            actor,
            source_ip,
            json!({
                "from_version": cfg.current_version,
                "to_version": latest_version,
                "asset": asset_name,
                "sha256": actual,
                "restart_required": outcome.restart_required,
                "message": outcome.message,
            }),
        );
        Ok(())
    }

    // ------------------------------------------------------------------
    // Restart
    // ------------------------------------------------------------------

    /// Mark the installed update as deferred: it will take effect on the next
    /// natural start of the application instead of an immediate restart.
    pub fn defer_restart(
        &self,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<UpdateStatus, UpdateError> {
        let mut st = self.load_state();
        if !st.restart_required {
            return Err(UpdateError::BadRequest("当前没有待重启生效的更新".into()));
        }
        let version = st.installed_version.clone().unwrap_or_default();
        let app = &self.config().app_name;
        st.restart_deferred = true;
        st.install_message = Some(format!(
            "新版本 v{version} 已安装，将在下次启动 {app} 时生效"
        ));
        self.save_state(&st)?;
        self.emit(
            "update.restart_deferred",
            "success",
            actor,
            source_ip,
            json!({
                "installed_version": version,
                "message": format!("已选择下次启动时应用新版本 v{version}"),
            }),
        );
        Ok(self.status())
    }

    /// Restart the process to load the freshly installed binary. The HTTP
    /// response is flushed first (`restart_flush_delay`), then the optional
    /// `on_before_restart` hook runs and `on_restart` (or the built-in
    /// executable restart) replaces the process.
    pub fn schedule_restart(
        &self,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<Value, UpdateError> {
        if self.job().running {
            return Err(UpdateError::BadRequest(
                "升级任务正在进行中，请等待完成后再重启".into(),
            ));
        }
        let st = self.load_state();
        if !st.restart_required {
            return Err(UpdateError::BadRequest("当前没有待重启生效的更新".into()));
        }
        let version = st.installed_version.clone().unwrap_or_default();
        self.emit(
            "update.restart_scheduled",
            "success",
            actor,
            source_ip,
            json!({
                "installed_version": version,
                "message": format!("正在重启服务以应用新版本 v{version}"),
            }),
        );
        let this = self.clone();
        let app_name = self.config().app_name.clone();
        let version_for_task = version.clone();
        let delay = self.config().restart_flush_delay;
        tokio::spawn(async move {
            // Give the HTTP response time to flush before tearing the process down.
            tokio::time::sleep(delay).await;
            tracing::info!(
                "restarting {} to apply update v{version_for_task}",
                app_name
            );
            if let Some(hook) = this.config().on_before_restart.as_ref() {
                let timeout = this.config().restart_shutdown_timeout;
                if tokio::time::timeout(timeout, hook()).await.is_err() {
                    tracing::warn!("shutdown hook timed out after {timeout:?}; restarting anyway");
                }
            }
            match &this.config().on_restart {
                Some(hook) => {
                    if let Err(e) = hook() {
                        tracing::error!("restart hook failed: {e}");
                    }
                }
                None => {
                    if let Err(e) = crate::install::default_restart_process() {
                        tracing::error!("failed to restart process: {e}");
                    }
                }
            }
        });
        Ok(json!({
            "restarting": true,
            "version": version,
            "message": format!("服务正在重启以应用新版本 v{version}"),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PreviewChannel;
    use crate::state::DEFAULT_KEY_STATE;
    use crate::store::MemoryStore;

    fn setup_store(preview: bool) -> (Updater, Arc<MemoryStore>) {
        let store = Arc::new(MemoryStore::new());
        let mut config = UpdaterConfig::new("demo", "1.0.0", "owner/demo")
            .fallback_dir(std::env::temp_dir())
            .preview_channel(PreviewChannel::new(
                crate::state::PREVIEW_TAG,
                crate::state::PREVIEW_MANIFEST_ASSET,
                "preview",
            ));
        if !preview {
            config.preview = None;
        }
        (Updater::new(config, store.clone()), store)
    }

    fn cache_preview_candidate(store: &MemoryStore) {
        let mut st = UpdateState {
            latest_version: Some("1.1.0-preview.1".into()),
            latest_tag: Some("preview".into()),
            latest_is_preview: true,
            latest_commit: Some("abc123".into()),
            asset_url: Some("https://example.com/demo.tar.gz".into()),
            asset_name: Some("demo.tar.gz".into()),
            checksum_available: true,
            ..UpdateState::default()
        };
        st.notified_version = Some("1.1.0-preview.1".into());
        store
            .set(DEFAULT_KEY_STATE, &serde_json::to_string(&st).unwrap())
            .unwrap();
    }

    #[test]
    fn preview_candidate_requires_enabled_channel() {
        let (updater, store) = setup_store(true);
        cache_preview_candidate(&store);

        // Channel disabled by default: cached preview build must not be offered.
        assert!(!updater.status().has_update);
        assert!(!updater.preview_enabled());

        updater.set_preview_channel(true, "admin", None).unwrap();
        let status = updater.status();
        assert!(status.preview_channel);
        assert!(status.has_update);
        assert!(status.latest.is_preview);

        // Turning the channel off clears the cached preview candidate.
        updater.set_preview_channel(false, "admin", None).unwrap();
        let status = updater.status();
        assert!(!status.has_update);
        assert!(status.latest.version.is_none());
        assert!(!status.latest.is_preview);
    }

    #[test]
    fn preview_channel_disabled_without_configuration() {
        let (updater, store) = setup_store(false);
        cache_preview_candidate(&store);
        assert!(updater.set_preview_channel(true, "admin", None).is_err());
        assert!(!updater.status().has_update);
    }
}

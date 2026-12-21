//! Gateway bootstrap, shared application state, execution service and the
//! approval workflow (request -> human decision -> execute or auto-reject).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::{Mutex, RwLock};
use serde_json::{json, Value};
use tokio::task::JoinHandle;

use crate::audit::{preview, truncate_chars, AuditEvent};
use crate::crypto::{
    constant_time_eq, generate_token, hash_password, restrict_dir_permissions,
    restrict_file_permissions, verify_password, Crypto,
};
use crate::db::{
    format_iso, new_id, now_iso, Db, HostRow, DEFAULT_APPROVAL_TIMEOUT_SECS,
    DEFAULT_AUDIT_RETENTION_DAYS, SETTING_ADMIN_PASSWORD_HASH, SETTING_APPROVAL_TIMEOUT_SECS,
    SETTING_AUDIT_RETENTION_DAYS, SETTING_MCP_TOKEN_ENC,
};
use crate::models::{
    ApprovalPage, ApprovalRow, ApprovalStatus, ApprovalView, ExecOutcome, ExecRequest, RuleMatch,
};
use crate::ssh::{SshError, SshErrorKind, SshManager};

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
    pub runtime: RuntimeConfig,
    pub mcp_token_mode: TokenMode,
    mcp_token: RwLock<String>,
    pub sessions: RwLock<HashMap<String, DateTime<Utc>>>,
    pub started_at: DateTime<Utc>,
    login_failures: Mutex<HashMap<String, (u32, DateTime<Utc>)>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<AppInner>,
}

/// Extractor for the peer address of the current connection.
///
/// `ConnectInfo<SocketAddr>` is only available when the router is served with
/// `into_make_service_with_connect_info`; this wrapper degrades to `None` in
/// other setups (e.g. unit tests or embedded routers) instead of failing.
pub struct ClientIp(pub Option<String>);

impl axum::extract::FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|axum::extract::ConnectInfo(addr)| addr.ip().to_string());
        Ok(ClientIp(ip))
    }
}

impl AppState {
    pub fn db(&self) -> &Db {
        &self.inner.db
    }

    pub fn manager(&self) -> &Arc<SshManager> {
        &self.inner.manager
    }

    pub fn runtime(&self) -> &RuntimeConfig {
        &self.inner.runtime
    }

    pub fn crypto(&self) -> &Crypto {
        &self.inner.crypto
    }

    pub fn current_mcp_token(&self) -> String {
        self.inner.mcp_token.read().clone()
    }

    pub fn verify_mcp_token(&self, candidate: &str) -> bool {
        constant_time_eq(&self.current_mcp_token(), candidate)
    }

    // ---- sessions ----

    pub fn create_session(&self) -> String {
        let id = generate_token("", 32);
        let expires = Utc::now() + chrono::Duration::seconds(SESSION_TTL_SECONDS);
        let mut sessions = self.inner.sessions.write();
        // Opportunistically drop expired sessions.
        sessions.retain(|_, exp| *exp > Utc::now());
        sessions.insert(id.clone(), expires);
        id
    }

    pub fn session_valid(&self, id: &str) -> bool {
        let now = Utc::now();
        let mut sessions = self.inner.sessions.write();
        match sessions.get(id) {
            Some(exp) if *exp > now => true,
            Some(_) => {
                sessions.remove(id);
                false
            }
            None => false,
        }
    }

    pub fn remove_session(&self, id: &str) {
        self.inner.sessions.write().remove(id);
    }

    pub fn clear_sessions(&self) {
        self.inner.sessions.write().clear();
    }

    // ---- login throttling ----

    pub fn login_locked(&self, key: &str) -> bool {
        let now = Utc::now();
        let map = self.inner.login_failures.lock();
        match map.get(key) {
            Some((count, first)) => {
                (now - *first).num_seconds() < 600 && *count >= 8
            }
            None => false,
        }
    }

    pub fn record_login_failure(&self, key: &str) {
        let now = Utc::now();
        let mut map = self.inner.login_failures.lock();
        let entry = map.entry(key.to_string()).or_insert((0, now));
        if (now - entry.1).num_seconds() >= 600 {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(1);
        if map.len() > 1000 {
            map.retain(|_, (_, first)| (now - *first).num_seconds() < 600);
        }
    }

    pub fn clear_login_failures(&self, key: &str) {
        self.inner.login_failures.lock().remove(key);
    }

    // ---- passwords / tokens ----

    pub fn set_admin_password(&self, new_password: &str) -> Result<(), String> {
        validate_admin_password(new_password)?;
        let hash = hash_password(new_password).map_err(|e| format!("密码哈希失败：{e}"))?;
        self.db()
            .set_setting(SETTING_ADMIN_PASSWORD_HASH, &hash)
            .map_err(|e| format!("保存管理员密码失败：{e}"))?;
        Ok(())
    }

    pub fn verify_admin_password(&self, candidate: &str) -> bool {
        match self.db().get_setting(SETTING_ADMIN_PASSWORD_HASH) {
            Ok(Some(hash)) => verify_password(&hash, candidate),
            _ => false,
        }
    }

    /// Rotate the stored MCP token. Not allowed while a startup override is active.
    pub fn rotate_mcp_token(&self) -> Result<String, String> {
        if self.inner.mcp_token_mode == TokenMode::Override {
            return Err(
                "MCP 令牌当前由启动参数或环境变量（--mcp-token / SSH_MCP_TOKEN）覆盖，无法在界面轮换；请移除覆盖后重启再试"
                    .into(),
            );
        }
        let token = generate_token("smg_", 32);
        let enc = self
            .crypto()
            .encrypt(&token)
            .map_err(|e| format!("加密令牌失败：{e}"))?;
        self.db()
            .set_setting(SETTING_MCP_TOKEN_ENC, &enc)
            .map_err(|e| format!("保存令牌失败：{e}"))?;
        *self.inner.mcp_token.write() = token.clone();
        Ok(token)
    }

    /// Rewrite the local credentials helper file (0600) with freshly known secrets.
    pub fn write_credentials(&self, admin_password: Option<&str>, mcp_token: Option<&str>) {
        let _ = write_credentials_file(
            &self.runtime().data_dir,
            &self.runtime().base_url(),
            &self.runtime().mcp_url(),
            admin_password,
            mcp_token,
        );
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
        self.manager().shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------

pub struct Gateway {
    pub state: AppState,
    pub report: BootstrapReport,
}

impl Gateway {
    pub async fn init(opts: InitOptions) -> anyhow::Result<Self> {
        let data_dir = opts.runtime.data_dir.clone();
        std::fs::create_dir_all(&data_dir)?;
        restrict_dir_permissions(&data_dir);

        let (crypto, master_key_source) = Crypto::load_or_create(&data_dir)?;
        let db = Db::open(&data_dir.join("gateway.db"))?;
        restrict_file_permissions(&data_dir.join("gateway.db"));
        // SQLite creates WAL/SHM sidecar files lazily; keep them private as well.
        for sidecar in ["gateway.db-wal", "gateway.db-shm"] {
            restrict_file_permissions(&data_dir.join(sidecar));
        }

        // Ensure defaults exist for numeric settings.
        if db.get_setting(SETTING_AUDIT_RETENTION_DAYS)?.is_none() {
            db.set_setting(
                SETTING_AUDIT_RETENTION_DAYS,
                &DEFAULT_AUDIT_RETENTION_DAYS.to_string(),
            )?;
        }
        if db.get_setting(SETTING_APPROVAL_TIMEOUT_SECS)?.is_none() {
            db.set_setting(
                SETTING_APPROVAL_TIMEOUT_SECS,
                &DEFAULT_APPROVAL_TIMEOUT_SECS.to_string(),
            )?;
        }

        let existing_admin = db.get_setting(SETTING_ADMIN_PASSWORD_HASH)?;
        let first_run = existing_admin.is_none();
        let mut admin_password_for_file: Option<String> = None;
        let mut admin_password_for_console: Option<String> = None;
        if let Some(pw) = opts.startup_admin_password.as_deref() {
            validate_admin_password(pw).map_err(|e| anyhow::anyhow!(e))?;
            let hash = hash_password(pw).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            db.set_setting(SETTING_ADMIN_PASSWORD_HASH, &hash)?;
            admin_password_for_file = Some(pw.to_string());
            admin_password_for_console = Some(pw.to_string());
        } else if existing_admin.is_none() {
            let pw = generate_token("", 18);
            let hash = hash_password(&pw).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            db.set_setting(SETTING_ADMIN_PASSWORD_HASH, &hash)?;
            admin_password_for_file = Some(pw.clone());
            admin_password_for_console = Some(pw);
        }

        // Effective MCP token.
        let mut token_for_file: Option<String> = None;
        let mut token_for_console: Option<String> = None;
        let token_mode;
        let effective_token = if let Some(token) = opts.mcp_token_override.as_deref() {
            let token = token.trim();
            if token.len() < 8 {
                anyhow::bail!("MCP 令牌过短，至少需要 8 个字符");
            }
            token_mode = TokenMode::Override;
            token_for_file = Some(token.to_string());
            token_for_console = Some(token.to_string());
            token.to_string()
        } else {
            token_mode = TokenMode::Stored;
            match db.get_setting(SETTING_MCP_TOKEN_ENC)? {
                Some(enc) => match crypto.decrypt(&enc) {
                    Ok(token) => token,
                    Err(_) => {
                        tracing::warn!(
                            "stored MCP token could not be decrypted (master key changed?); generating a new token"
                        );
                        let token = generate_token("smg_", 32);
                        let new_enc = crypto
                            .encrypt(&token)
                            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                        db.set_setting(SETTING_MCP_TOKEN_ENC, &new_enc)?;
                        token_for_file = Some(token.clone());
                        token_for_console = Some(token.clone());
                        token
                    }
                },
                None => {
                    let token = generate_token("smg_", 32);
                    let enc = crypto
                        .encrypt(&token)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    db.set_setting(SETTING_MCP_TOKEN_ENC, &enc)?;
                    token_for_file = Some(token.clone());
                    token_for_console = Some(token.clone());
                    token
                }
            }
        };

        let credentials_path = data_dir.join(CREDENTIALS_FILE);
        if admin_password_for_file.is_some() || token_for_file.is_some() {
            write_credentials_file(
                &data_dir,
                &opts.runtime.base_url(),
                &opts.runtime.mcp_url(),
                admin_password_for_file.as_deref(),
                token_for_file.as_deref(),
            )?;
        }

        let manager = SshManager::new(db.clone(), crypto.clone());
        let inner = AppInner {
            db,
            crypto,
            manager: Arc::clone(&manager),
            runtime: opts.runtime,
            mcp_token_mode: token_mode,
            mcp_token: RwLock::new(effective_token),
            sessions: RwLock::new(HashMap::new()),
            started_at: Utc::now(),
            login_failures: Mutex::new(HashMap::new()),
            tasks: Mutex::new(Vec::new()),
        };
        let state = AppState {
            inner: Arc::new(inner),
        };

        manager.init().await;
        spawn_background_workers(&state);

        let report = BootstrapReport {
            first_run,
            admin_password: admin_password_for_console,
            mcp_token: token_for_console,
            credentials_path,
            token_mode,
            master_key_source,
        };
        Ok(Self { state, report })
    }
}

fn validate_admin_password(pw: &str) -> Result<(), String> {
    if pw.chars().count() < 8 {
        return Err("管理员密码至少需要 8 个字符".into());
    }
    if pw.chars().count() > 200 {
        return Err("管理员密码过长".into());
    }
    Ok(())
}

fn write_credentials_file(
    data_dir: &Path,
    base_url: &str,
    mcp_url: &str,
    admin_password: Option<&str>,
    mcp_token: Option<&str>,
) -> std::io::Result<PathBuf> {
    let path = data_dir.join(CREDENTIALS_FILE);
    let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut content = String::new();
    content.push_str("SSH MCP Gateway 访问凭据（请妥善保管，文件权限 0600）\n");
    content.push_str(&format!("更新时间: {now}\n"));
    content.push_str(&format!("管理界面: {base_url}/\n"));
    content.push_str(&format!("MCP 端点: {mcp_url}\n"));
    content.push_str("------------------------------------------------------------\n");
    match admin_password {
        Some(pw) => content.push_str(&format!("管理员密码（本次设置）: {pw}\n")),
        None => content.push_str("管理员密码: （本次未变更，请使用你设置/上次生成的密码）\n"),
    }
    match mcp_token {
        Some(token) => content.push_str(&format!("MCP 令牌（本次生效）: {token}\n")),
        None => content.push_str("MCP 令牌: （本次未变更；如已丢失请在管理界面轮换）\n"),
    }
    content.push_str("------------------------------------------------------------\n");
    content.push_str("提示: 在管理界面的「设置」中可修改密码、轮换 MCP 令牌与查看接入命令。\n");
    std::fs::write(&path, content)?;
    restrict_file_permissions(&path);
    Ok(path)
}

fn spawn_background_workers(state: &AppState) {
    // Approval expiry reaper: runs every 2 seconds and auto-rejects overdue requests.
    let st = state.clone();
    let reaper = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            if let Err(e) = expire_due_approvals_once(&st) {
                tracing::error!("approval reaper failed: {e}");
            }
        }
    });
    state.spawn_task(reaper);

    // Audit retention worker: once at startup, then every 6 hours.
    let st = state.clone();
    let retention = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(6 * 3600));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let days = st.db().audit_retention_days();
            if days > 0 {
                if let Err(e) = prune_audit_once(&st, days, "system", None) {
                    tracing::warn!("audit retention task failed: {e}");
                }
            }
        }
    });
    state.spawn_task(retention);
}

/// Remove audit records older than `days` (0 disables pruning) and log the prune itself.
pub fn prune_audit_once(
    state: &AppState,
    days: i64,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<usize, String> {
    if days <= 0 {
        return Ok(0);
    }
    let cutoff = Utc::now() - chrono::Duration::days(days);
    let cutoff_iso = format_iso(cutoff);
    let deleted = state
        .db()
        .prune_audit_before(&cutoff_iso)
        .map_err(|e| format!("清理审计日志失败：{e}"))?;
    if deleted > 0 {
        let ev = AuditEvent::new("system", "audit.pruned", actor)
            .source_ip(source_ip.map(str::to_string))
            .detail(json!({
                "deleted": deleted,
                "retention_days": days,
                "cutoff": cutoff_iso,
                "message": format!("已清理 {deleted} 条超过 {days} 天的审计日志"),
            }));
        let _ = state.db().insert_audit(&ev);
    }
    Ok(deleted)
}

// ---------------------------------------------------------------------------
// Host views
// ---------------------------------------------------------------------------

/// Convert a host row into its public view enriched with live runtime status.
pub fn host_view(state: &AppState, row: &HostRow) -> crate::models::HostView {
    let mut view = row.to_view();
    view.runtime = state.manager().runtime(row);
    view
}

pub fn list_host_views(state: &AppState) -> Result<Vec<crate::models::HostView>, String> {
    let rows = state
        .db()
        .list_hosts()
        .map_err(|e| format!("读取主机列表失败：{e}"))?;
    Ok(rows.iter().map(|r| host_view(state, r)).collect())
}

// ---------------------------------------------------------------------------
// Audited command execution
// ---------------------------------------------------------------------------

/// Execute a command on a host and write a complete `ssh.exec` audit record
/// (command, exit code, duration, truncated stdout/stderr previews, errors).
pub async fn execute_and_audit(
    state: &AppState,
    host: &HostRow,
    req: &ExecRequest,
    actor: &str,
    source_ip: Option<&str>,
    extra: Value,
) -> Result<ExecOutcome, SshError> {
    let started = std::time::Instant::now();
    let result = state
        .manager()
        .execute(host, req, actor, source_ip)
        .await;
    let mut detail = json!({
        "timeout_secs": req.timeout_secs,
        "max_output_bytes": req.max_output_bytes,
    });
    if let (Some(base), Value::Object(extra_map)) = (detail.as_object_mut(), extra) {
        for (k, v) in extra_map {
            base.insert(k, v);
        }
    }

    match &result {
        Ok(outcome) => {
            let status = if outcome.timed_out {
                "error"
            } else if outcome.exit_code == Some(0) {
                "success"
            } else {
                "error"
            };
            let level = if outcome.timed_out { "warn" } else { "info" };
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("stdout_preview".into(), json!(preview(&outcome.stdout)));
                obj.insert("stderr_preview".into(), json!(preview(&outcome.stderr)));
                obj.insert("stdout_bytes".into(), json!(outcome.stdout.len()));
                obj.insert("stderr_bytes".into(), json!(outcome.stderr.len()));
                obj.insert("stdout_truncated".into(), json!(outcome.stdout_truncated));
                obj.insert("stderr_truncated".into(), json!(outcome.stderr_truncated));
                obj.insert("timed_out".into(), json!(outcome.timed_out));
                obj.insert("signal".into(), json!(outcome.signal));
            }
            let ev = AuditEvent::new("ssh", "exec", actor)
                .level(level)
                .status(status)
                .source_ip(source_ip.map(str::to_string))
                .host(&host.id, &host.name, &host.environment_id, &host.environment_name)
                .command(&req.command)
                .duration_ms(outcome.duration_ms)
                .exit_code(outcome.exit_code)
                .detail(detail);
            if let Err(e) = state.db().insert_audit(&ev) {
                tracing::error!("failed to write exec audit log: {e}");
            }
            Ok(outcome.clone())
        }
        Err(e) => {
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("error".into(), json!(e.message));
            }
            let ev = AuditEvent::new("ssh", "exec", actor)
                .level("warn")
                .status("error")
                .source_ip(source_ip.map(str::to_string))
                .host(&host.id, &host.name, &host.environment_id, &host.environment_name)
                .command(&req.command)
                .duration_ms(started.elapsed().as_millis() as u64)
                .detail(detail);
            if let Err(audit_err) = state.db().insert_audit(&ev) {
                tracing::error!("failed to write failed exec audit log: {audit_err}");
            }
            Err(e.clone())
        }
    }
}

// ---------------------------------------------------------------------------
// Approval workflow
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum ApprovalActionError {
    NotFound,
    Expired(ApprovalView),
    Conflict(ApprovalView),
    Internal(String),
}

impl ApprovalActionError {
    pub fn message(&self) -> String {
        match self {
            ApprovalActionError::NotFound => "审批单不存在".into(),
            ApprovalActionError::Expired(v) => format!(
                "审批单已超时（{}），系统已自动拒绝，无法再执行",
                v.id
            ),
            ApprovalActionError::Conflict(v) => format!(
                "审批单当前状态为 {}，无法执行该操作",
                status_label(v.status)
            ),
            ApprovalActionError::Internal(m) => m.clone(),
        }
    }
}

pub fn status_label(status: ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "待审批",
        ApprovalStatus::Approving => "执行中",
        ApprovalStatus::Approved => "已批准并执行",
        ApprovalStatus::Failed => "执行失败",
        ApprovalStatus::Rejected => "已拒绝",
        ApprovalStatus::Expired => "超时自动拒绝",
    }
}

fn approval_audit_base<'a>(
    action: &str,
    actor: &str,
    view: &ApprovalView,
    source_ip: Option<&'a str>,
) -> AuditEvent {
    let mut ev = AuditEvent::new("approval", action, actor)
        .source_ip(source_ip.map(str::to_string))
        .command(&view.command);
    if let (Some(eid), hid) = (&view.environment_id, &view.host_id) {
        ev = ev.host(
            hid,
            &view.host_name,
            eid,
            view.environment_name.as_deref().unwrap_or(""),
        );
    } else {
        ev.environment_id = view.environment_id.clone();
        ev.environment_name = view.environment_name.clone();
        ev.host_id = Some(view.host_id.clone());
        ev.host_name = Some(view.host_name.clone());
    }
    ev
}

fn approval_audit_detail(approval_id: &str, requested_by: &str) -> Value {
    json!({
        "approval_id": approval_id,
        "requested_by": requested_by,
    })
}

/// Create an approval request for a command that matched at least one
/// approval-action rule. The command is NOT executed here.
#[allow(clippy::too_many_arguments)]
pub fn create_approval(
    state: &AppState,
    host: &HostRow,
    req: &ExecRequest,
    matches: &[RuleMatch],
    requester: &str,
    source_ip: Option<&str>,
    justification: Option<&str>,
) -> Result<ApprovalView, String> {
    let timeout_secs = state.db().approval_timeout_secs();
    let now = Utc::now();
    let expires_at = now + chrono::Duration::seconds(timeout_secs as i64);
    let id = new_id();
    let justification = justification
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 1000));
    let row = ApprovalRow {
        id: id.clone(),
        created_at: format_iso(now),
        expires_at: format_iso(expires_at),
        status: ApprovalStatus::Pending.as_str().to_string(),
        host_id: host.id.clone(),
        host_name: host.name.clone(),
        environment_id: Some(host.environment_id.clone()),
        environment_name: Some(host.environment_name.clone()),
        requester: requester.to_string(),
        source_ip: source_ip.map(str::to_string),
        justification: justification.clone(),
        command: req.command.clone(),
        timeout_secs,
        max_output_bytes: req.max_output_bytes,
        matches: serde_json::to_value(matches).unwrap_or_else(|_| json!([])),
        decided_at: None,
        decided_by: None,
        decision_note: None,
        result: None,
        error: None,
    };
    state
        .db()
        .insert_approval(&row)
        .map_err(|e| format!("创建审批单失败：{e}"))?;
    let view = row.into_view();
    let detail = json!({
        "approval_id": id,
        "expires_at": view.expires_at,
        "timeout_secs": timeout_secs,
        "requested_by": requester,
        "justification": justification,
        "matches": matches,
        "message": "命中危险指令规则，命令已拦截并进入人工审批；超时未处理将自动拒绝",
    });
    let ev = approval_audit_base("requested", requester, &view, source_ip)
        .level("warn")
        .status("pending")
        .detail(detail);
    let _ = state.db().insert_audit(&ev);
    Ok(view)
}

fn audit_approval_expired(state: &AppState, row: &ApprovalRow) {
    let view = row.clone().into_view();
    let mut detail = approval_audit_detail(&view.id, &view.requester);
    if let Some(obj) = detail.as_object_mut() {
        obj.insert("expires_at".into(), json!(view.expires_at));
        obj.insert("decided_by".into(), json!("system"));
        obj.insert(
            "message".into(),
            json!("审批超时未处理，系统自动拒绝，命令未执行"),
        );
    }
    let ev = approval_audit_base("expired", "system", &view, None)
        .level("warn")
        .status("denied")
        .detail(detail);
    let _ = state.db().insert_audit(&ev);
}

/// Expire all due pending approvals. Called by the reaper task.
pub fn expire_due_approvals_once(state: &AppState) -> Result<usize, String> {
    let now = now_iso();
    let expired = state
        .db()
        .expire_due_approvals(&now)
        .map_err(|e| format!("超时审批扫描失败：{e}"))?;
    let count = expired.len();
    for row in expired {
        audit_approval_expired(state, &row);
    }
    Ok(count)
}

/// Load an approval and lazily expire it when its deadline has passed, so that
/// API/MCP clients never observe a stale "pending" state between reaper ticks.
pub fn refresh_approval(state: &AppState, id: &str) -> Result<Option<ApprovalView>, String> {
    let Some(row) = state
        .db()
        .get_approval(id)
        .map_err(|e| format!("读取审批单失败：{e}"))?
    else {
        return Ok(None);
    };
    if row.status == "pending" {
        let now = now_iso();
        if state
            .db()
            .expire_approval_if_due(id, &now)
            .map_err(|e| format!("更新审批单失败：{e}"))?
        {
            audit_approval_expired(state, &row);
            let fresh = state
                .db()
                .get_approval(id)
                .map_err(|e| format!("读取审批单失败：{e}"))?
                .map(ApprovalRow::into_view);
            return Ok(fresh);
        }
    }
    Ok(Some(row.into_view()))
}

pub fn list_approvals(
    state: &AppState,
    status: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<ApprovalPage, String> {
    // Lazily expire anything due before listing.
    expire_due_approvals_once(state)?;
    state
        .db()
        .list_approvals(status, limit, offset)
        .map_err(|e| format!("读取审批列表失败：{e}"))
}

/// Approve a pending request AND execute its exact stored command. The pending
/// state is claimed atomically, so double clicks or concurrent requests can
/// never execute twice. If execution fails, the approval ends in `failed`.
pub async fn approve_approval(
    state: &AppState,
    id: &str,
    approver: &str,
    note: Option<&str>,
    source_ip: Option<&str>,
) -> Result<ApprovalView, ApprovalActionError> {
    let db = state.db();
    let row = db
        .get_approval(id)
        .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
        .ok_or(ApprovalActionError::NotFound)?;

    if row.status != "pending" {
        let view = row.into_view();
        return if view.status == ApprovalStatus::Expired {
            Err(ApprovalActionError::Expired(view))
        } else {
            Err(ApprovalActionError::Conflict(view))
        };
    }

    let now = now_iso();
    // First give the expiry path a chance: an overdue request must never run.
    if db
        .expire_approval_if_due(id, &now)
        .map_err(|e| ApprovalActionError::Internal(format!("更新审批单失败：{e}")))?
    {
        audit_approval_expired(state, &row);
        let view = refresh_approval(state, id)
            .ok()
            .flatten()
            .unwrap_or_else(|| row.clone().into_view());
        return Err(ApprovalActionError::Expired(view));
    }

    let claimed = db
        .claim_approval(id, &now, approver)
        .map_err(|e| ApprovalActionError::Internal(format!("锁定审批单失败：{e}")))?;
    if !claimed {
        let latest = refresh_approval(state, id).ok().flatten();
        return match latest {
            Some(v) if v.status == ApprovalStatus::Expired => Err(ApprovalActionError::Expired(v)),
            Some(v) => Err(ApprovalActionError::Conflict(v)),
            None => Err(ApprovalActionError::NotFound),
        };
    }

    let note = note
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 500));
    if let Some(n) = &note {
        let _ = db.set_approval_note(id, n);
    }

    let req = ExecRequest {
        command: row.command.clone(),
        timeout_secs: row.timeout_secs,
        max_output_bytes: row.max_output_bytes,
    };
    let extra = json!({
        "approval_id": id,
        "requested_by": row.requester,
        "approved_by": approver,
        "decision_note": note,
    });

    let outcome = match db.get_host_row(&row.host_id) {
        Ok(Some(host)) => execute_and_audit(state, &host, &req, approver, source_ip, extra).await,
        Ok(None) => Err(SshError {
            kind: SshErrorKind::NotFound,
            message: "主机已不存在，无法执行已批准的命令".into(),
        }),
        Err(e) => Err(SshError {
            kind: SshErrorKind::Internal,
            message: format!("读取主机配置失败：{e}"),
        }),
    };

    let before = row.clone().into_view();
    match outcome {
        Ok(exec) => {
            if let Err(e) = db.finalize_approval(id, ApprovalStatus::Approved, Some(&exec), None) {
                tracing::error!("failed to finalize approved approval {id}: {e}");
            }
            let mut detail = approval_audit_detail(id, &row.requester);
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("decided_by".into(), json!(approver));
                obj.insert("decision_note".into(), json!(note));
                obj.insert("exit_code".into(), json!(exec.exit_code));
                obj.insert("timed_out".into(), json!(exec.timed_out));
                obj.insert("duration_ms".into(), json!(exec.duration_ms));
                obj.insert("action".into(), json!("approved_and_executed"));
            }
            let level = if exec.timed_out { "warn" } else { "info" };
            let ev = approval_audit_base("approved", approver, &before, source_ip)
                .level(level)
                .status("success")
                .duration_ms(exec.duration_ms)
                .exit_code(exec.exit_code)
                .detail(detail);
            let _ = db.insert_audit(&ev);
        }
        Err(e) => {
            if let Err(err) = db.finalize_approval(id, ApprovalStatus::Failed, None, Some(&e.message)) {
                tracing::error!("failed to finalize failed approval {id}: {err}");
            }
            let mut detail = approval_audit_detail(id, &row.requester);
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("decided_by".into(), json!(approver));
                obj.insert("decision_note".into(), json!(note));
                obj.insert("error".into(), json!(e.message));
                obj.insert("action".into(), json!("approved_but_execution_failed"));
            }
            let ev = approval_audit_base("approved", approver, &before, source_ip)
                .level("error")
                .status("error")
                .detail(detail);
            let _ = db.insert_audit(&ev);
        }
    }

    state
        .db()
        .get_approval(id)
        .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
        .map(ApprovalRow::into_view)
        .ok_or(ApprovalActionError::NotFound)
}

/// Reject a pending request. Overdue requests are transitioned to `expired`
/// (auto-rejected) instead of `rejected`.
pub fn reject_approval(
    state: &AppState,
    id: &str,
    rejecter: &str,
    note: Option<&str>,
    source_ip: Option<&str>,
) -> Result<ApprovalView, ApprovalActionError> {
    let db = state.db();
    let row = db
        .get_approval(id)
        .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
        .ok_or(ApprovalActionError::NotFound)?;

    if row.status != "pending" {
        let view = row.into_view();
        return if view.status == ApprovalStatus::Expired {
            Err(ApprovalActionError::Expired(view))
        } else {
            Err(ApprovalActionError::Conflict(view))
        };
    }

    let now = now_iso();
    if db
        .expire_approval_if_due(id, &now)
        .map_err(|e| ApprovalActionError::Internal(format!("更新审批单失败：{e}")))?
    {
        audit_approval_expired(state, &row);
        let view = refresh_approval(state, id)
            .ok()
            .flatten()
            .unwrap_or_else(|| row.clone().into_view());
        return Err(ApprovalActionError::Expired(view));
    }

    let note = note
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 500));
    let changed = db
        .reject_approval(id, &now, rejecter, note.as_deref())
        .map_err(|e| ApprovalActionError::Internal(format!("更新审批单失败：{e}")))?;
    if !changed {
        let latest = refresh_approval(state, id).ok().flatten();
        return match latest {
            Some(v) if v.status == ApprovalStatus::Expired => Err(ApprovalActionError::Expired(v)),
            Some(v) => Err(ApprovalActionError::Conflict(v)),
            None => Err(ApprovalActionError::NotFound),
        };
    }

    let view = row.into_view();
    let mut detail = approval_audit_detail(id, &view.requester);
    if let Some(obj) = detail.as_object_mut() {
        obj.insert("decided_by".into(), json!(rejecter));
        obj.insert("decision_note".into(), json!(note));
        obj.insert("message".into(), json!("审批被人工拒绝，命令未执行"));
    }
    let ev = approval_audit_base("rejected", rejecter, &view, source_ip)
        .level("info")
        .status("denied")
        .detail(detail);
    let _ = db.insert_audit(&ev);

    db.get_approval(id)
        .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
        .map(ApprovalRow::into_view)
        .ok_or(ApprovalActionError::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::HostRow;
    use tempfile::TempDir;

    async fn test_state() -> (TempDir, AppState) {
        let dir = TempDir::new().unwrap();
        let runtime = RuntimeConfig {
            data_dir: dir.path().to_path_buf(),
            bind: "127.0.0.1:0".into(),
            ui_enabled: true,
            public_url: None,
            cookie_secure: false,
        };
        let gw = Gateway::init(InitOptions {
            runtime,
            startup_admin_password: Some("test-password-123".into()),
            mcp_token_override: Some("test-token-1234567890".into()),
        })
        .await
        .unwrap();
        (dir, gw.state)
    }

    fn dummy_host(env_id: &str) -> HostRow {
        HostRow {
            id: new_id(),
            environment_id: env_id.into(),
            environment_name: "prod".into(),
            name: "web-1".into(),
            host: "127.0.0.1".into(),
            port: 1,
            username: "root".into(),
            auth_type: "password".into(),
            password_enc: None,
            private_key_enc: None,
            passphrase_enc: None,
            host_key_policy: "accept_new".into(),
            host_key_fingerprint: None,
            keepalive_interval_secs: 30,
            keepalive_max_missed: 3,
            connect_timeout_secs: 1,
            max_sessions: 4,
            auto_connect: false,
            enabled: true,
            description: None,
            created_at: now_iso(),
            updated_at: now_iso(),
        }
    }

    fn rule_match() -> RuleMatch {
        RuleMatch {
            rule_id: "builtin.rm_rf_system_root".into(),
            rule_name: "递归删除关键系统目录".into(),
            description: "test".into(),
            severity: crate::models::RuleSeverity::Critical,
            action: crate::models::RuleAction::Approval,
            matched_text: "rm -rf /".into(),
            builtin: true,
        }
    }

    #[test]
    fn bootstrap_generates_secrets_and_credentials_file() {
        let dir = TempDir::new().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let runtime = RuntimeConfig {
            data_dir: dir.path().to_path_buf(),
            bind: "127.0.0.1:8787".into(),
            ui_enabled: true,
            public_url: None,
            cookie_secure: false,
        };
        let gw = rt
            .block_on(Gateway::init(InitOptions {
                runtime,
                startup_admin_password: None,
                mcp_token_override: None,
            }))
            .unwrap();
        assert!(gw.report.first_run);
        let admin_pw = gw.report.admin_password.clone().unwrap();
        let token = gw.report.mcp_token.clone().unwrap();
        assert!(token.starts_with("smg_"));
        assert!(gw.state.verify_admin_password(&admin_pw));
        assert!(gw.state.verify_mcp_token(&token));
        assert!(gw.report.credentials_path.exists());
        let content = std::fs::read_to_string(&gw.report.credentials_path).unwrap();
        assert!(content.contains(&admin_pw));
        assert!(content.contains(&token));
        assert!(gw.state.db().get_setting(SETTING_ADMIN_PASSWORD_HASH).unwrap().is_some());
        // Token is stored encrypted, never in plaintext.
        let stored = gw.state.db().get_setting(SETTING_MCP_TOKEN_ENC).unwrap().unwrap();
        assert!(stored.starts_with("v1:"));
        assert!(!stored.contains(&token));
        rt.block_on(gw.state.shutdown());
    }

    #[test]
    fn token_rotation_respects_override_mode() {
        let (_dir, state) = tokio::runtime::Runtime::new().unwrap().block_on(test_state());
        assert_eq!(state.inner.mcp_token_mode, TokenMode::Override);
        assert!(state.rotate_mcp_token().is_err());
        let old = state.current_mcp_token();
        assert!(state.verify_mcp_token(&old));
    }

    #[test]
    fn approval_request_approve_and_reject_flow() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (_dir, state) = rt.block_on(test_state());
        let env = state.db().create_environment("prod", None).unwrap();
        let host = dummy_host(&env.id);
        state.db().insert_host(&host).unwrap();

        // --- Reject path ---
        let req = ExecRequest::new("rm -rf /");
        let view = create_approval(&state, &host, &req, &[rule_match()], "mcp", Some("127.0.0.1"), Some("cleanup")).unwrap();
        assert_eq!(view.status, ApprovalStatus::Pending);
        let rejected = reject_approval(&state, &view.id, "admin", Some("太危险"), Some("127.0.0.1")).unwrap();
        assert_eq!(rejected.status, ApprovalStatus::Rejected);
        assert_eq!(rejected.decided_by.as_deref(), Some("admin"));
        // Cannot approve a rejected request.
        match rt.block_on(approve_approval(&state, &view.id, "admin", None, None)) {
            Err(ApprovalActionError::Conflict(v)) => assert_eq!(v.status, ApprovalStatus::Rejected),
            other => panic!("expected conflict, got {other:?}"),
        }

        // --- Expiry path (no human action) ---
        let view2 = create_approval(&state, &host, &req, &[rule_match()], "mcp", None, None).unwrap();
        assert_eq!(view2.status, ApprovalStatus::Pending);
        // Insert an overdue pending request whose deadline is already in the past.
        let past = format_iso(Utc::now() - chrono::Duration::seconds(5));
        let now_str = now_iso();
        let overdue = ApprovalRow {
            id: "overdue-1".into(),
            created_at: past.clone(),
            expires_at: past,
            status: "pending".into(),
            host_id: host.id.clone(),
            host_name: host.name.clone(),
            environment_id: Some(host.environment_id.clone()),
            environment_name: Some(host.environment_name.clone()),
            requester: "mcp".into(),
            source_ip: None,
            justification: None,
            command: "rm -rf /".into(),
            timeout_secs: 30,
            max_output_bytes: 1024,
            matches: serde_json::to_value([rule_match()]).unwrap(),
            decided_at: None,
            decided_by: None,
            decision_note: None,
            result: None,
            error: None,
        };
        state.db().insert_approval(&overdue).unwrap();
        let expired = expire_due_approvals_once(&state).unwrap();
        assert_eq!(expired, 1);
        let after = refresh_approval(&state, "overdue-1").unwrap().unwrap();
        assert_eq!(after.status, ApprovalStatus::Expired);
        assert_eq!(after.decided_by.as_deref(), Some("system"));
        match rt.block_on(approve_approval(&state, "overdue-1", "admin", None, None)) {
            Err(ApprovalActionError::Expired(v)) => assert_eq!(v.status, ApprovalStatus::Expired),
            other => panic!("expected expired, got {other:?}"),
        }
        // A late human rejection also cannot flip an expired request.
        assert!(matches!(
            reject_approval(&state, "overdue-1", "admin", None, None),
            Err(ApprovalActionError::Expired(_))
        ));
        assert_eq!(state.db().pending_approval_count(), 1); // view2 is still pending
        let _ = now_str;

        // Audit trail contains requested + rejected + expired events.
        let page = state
            .db()
            .query_audit(&crate::audit::AuditFilter {
                category: Some("approval".into()),
                ..Default::default()
            })
            .unwrap();
        let actions: Vec<String> = page.items.iter().map(|a| a.action.clone()).collect();
        assert!(actions.contains(&"requested".into()));
        assert!(actions.contains(&"rejected".into()));
        assert!(actions.contains(&"expired".into()));
    }
}

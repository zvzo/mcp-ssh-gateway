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
use crate::dbconn::DbSourceManager;
use crate::crypto::{
    constant_time_eq, generate_token, hash_password, restrict_dir_permissions,
    restrict_file_permissions, token_hash, token_hint, verify_password, Crypto,
};
use crate::db::{
    format_iso, new_id, now_iso, Db, HostRow, DEFAULT_APPROVAL_TIMEOUT_SECS,
    DEFAULT_AUDIT_RETENTION_DAYS, SETTING_ADMIN_PASSWORD_HASH, SETTING_APPROVAL_TIMEOUT_SECS,
    SETTING_AUDIT_RETENTION_DAYS, SETTING_MCP_TOKEN_ENC,
};
use crate::models::{
    token_expiry_from_days, validate_token_name, validate_token_note, ApprovalPage, ApprovalRow,
    ApprovalStatus, ApprovalView, DataSourceRow, ExecOutcome, ExecRequest, McpTokenRow,
    McpTokenView, RuleMatch,
    DEFAULT_TOKEN_NAME, MAX_MCP_TOKENS,
};
use crate::ssh::{SshError, SshErrorKind, SshManager};

pub const CREDENTIALS_FILE: &str = "credentials.txt";
pub const SESSION_TTL_SECONDS: i64 = 12 * 3600;
/// How often `last_used_at` / `last_used_ip` of an MCP token are persisted.
const TOKEN_TOUCH_INTERVAL_SECS: i64 = 60;

/// Identity of the MCP client behind a request, derived from the bearer token
/// used to authenticate. Recorded as audit actor and approval requester.
#[derive(Debug, Clone)]
pub struct McpAuth {
    /// Display name of the token, e.g. "Cursor" or "默认令牌".
    pub token_name: String,
    /// Value recorded as audit actor / approval requester, e.g. "mcp:Cursor".
    pub actor: String,
    /// Capability scopes granted to this token (`ssh`, `db:read`, `db:write`).
    pub scopes: Vec<String>,
}

impl McpAuth {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// Partial update for an MCP token (`None` keeps the current value).
#[derive(Debug, Default, Clone)]
pub struct TokenUpdate {
    pub name: Option<String>,
    pub note: Option<String>,
    pub enabled: Option<bool>,
    /// `Some(0)` clears the expiry, `Some(n)` sets now + n days.
    pub expires_in_days: Option<i64>,
    /// Replacement capability scopes (`None` keeps the current value).
    pub scopes: Option<Vec<String>>,
}

#[derive(Debug)]
pub enum TokenError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
}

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

    pub fn db_sources(&self) -> &Arc<DbSourceManager> {
        &self.inner.db_sources
    }

    pub fn runtime(&self) -> &RuntimeConfig {
        &self.inner.runtime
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

    /// Authenticate a bearer token presented to `/mcp` and return the client
    /// identity it belongs to. Failed attempts are rejected with a short reason
    /// that is safe to record in the audit log.
    pub fn authenticate_mcp_token(
        &self,
        candidate: &str,
        source_ip: Option<&str>,
    ) -> Result<McpAuth, &'static str> {
        self.check_mcp_token(candidate, source_ip, true)
    }

    /// Side-effect free boolean check (tests / internal callers).
    pub fn verify_mcp_token(&self, candidate: &str) -> bool {
        self.check_mcp_token(candidate, None, false).is_ok()
    }

    fn check_mcp_token(
        &self,
        candidate: &str,
        source_ip: Option<&str>,
        record_usage: bool,
    ) -> Result<McpAuth, &'static str> {
        if candidate.is_empty() {
            return Err("missing bearer token");
        }
        match self.inner.mcp_token_mode {
            TokenMode::Override => {
                let expected = self.inner.mcp_token_override.as_deref().unwrap_or("");
                if !expected.is_empty() && constant_time_eq(expected, candidate) {
                    Ok(McpAuth {
                        token_name: "启动参数".into(),
                        actor: "mcp:启动参数".into(),
                        scopes: crate::models::ALL_TOKEN_SCOPES
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                    })
                } else {
                    Err("invalid bearer token")
                }
            }
            TokenMode::Stored => {
                let hash = token_hash(candidate);
                let Ok(Some(row)) = self.db().find_mcp_token_by_hash(&hash) else {
                    return Err("invalid bearer token");
                };
                if !constant_time_eq(&row.token_hash, &hash) {
                    return Err("invalid bearer token");
                }
                if !row.enabled {
                    return Err("token disabled");
                }
                let now = Utc::now();
                if row.is_expired(now) {
                    return Err("token expired");
                }
                if record_usage {
                    self.touch_token_usage(&row, source_ip, now);
                }
                Ok(McpAuth {
                    token_name: row.name.clone(),
                    actor: format!("mcp:{}", row.name),
                    scopes: row.scopes.clone(),
                })
            }
        }
    }

    fn touch_token_usage(&self, row: &McpTokenRow, source_ip: Option<&str>, now: DateTime<Utc>) {
        let stale = match row.last_used_at.as_deref() {
            Some(ts) => DateTime::parse_from_rfc3339(ts)
                .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds() >= TOKEN_TOUCH_INTERVAL_SECS)
                .unwrap_or(true),
            None => true,
        };
        let ip_changed = row.last_used_ip.as_deref() != source_ip;
        if stale || ip_changed {
            if let Err(e) = self.db().touch_mcp_token(&row.id, source_ip, &format_iso(now)) {
                tracing::warn!("failed to update MCP token usage metadata: {e}");
            }
        }
    }

    // ---- MCP token management ----

    fn ensure_tokens_editable(&self) -> Result<(), TokenError> {
        if self.inner.mcp_token_mode == TokenMode::Override {
            return Err(TokenError::Conflict(
                "MCP 令牌当前由启动参数或环境变量（--mcp-token / SSH_MCP_TOKEN）覆盖；请移除覆盖并重启后再管理令牌"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn list_mcp_tokens(&self) -> Vec<McpTokenView> {
        let now = Utc::now();
        match self.db().list_mcp_tokens() {
            Ok(rows) => rows.iter().map(|r| r.to_view(now)).collect(),
            Err(e) => {
                tracing::error!("failed to list MCP tokens: {e}");
                Vec::new()
            }
        }
    }

    /// Create a new named token. Returns `(plaintext, view)`; the plaintext is
    /// only ever available here, right after creation.
    /// Kept for callers that want the default (all) scopes.
    pub fn create_mcp_token(
        &self,
        name: &str,
        note: Option<&str>,
        expires_in_days: Option<i64>,
    ) -> Result<(String, McpTokenView), TokenError> {
        self.create_mcp_token_scoped(name, note, expires_in_days, None)
    }

    /// Create a new named token with explicit capability scopes
    /// (`None` grants all scopes for backwards compatibility).
    pub fn create_mcp_token_scoped(
        &self,
        name: &str,
        note: Option<&str>,
        expires_in_days: Option<i64>,
        scopes: Option<&[String]>,
    ) -> Result<(String, McpTokenView), TokenError> {
        self.ensure_tokens_editable()?;
        let name = validate_token_name(name).map_err(TokenError::BadRequest)?;
        let note = validate_token_note(note).map_err(TokenError::BadRequest)?;
        let scopes = crate::models::normalize_token_scopes(scopes)
            .map_err(TokenError::BadRequest)?;
        let now = Utc::now();
        let expires_at =
            token_expiry_from_days(expires_in_days, now).map_err(TokenError::BadRequest)?;
        let existing = self
            .db()
            .list_mcp_tokens()
            .map_err(|e| TokenError::Internal(e.to_string()))?;
        if existing.len() >= MAX_MCP_TOKENS {
            return Err(TokenError::BadRequest(format!(
                "最多只能创建 {MAX_MCP_TOKENS} 个令牌"
            )));
        }
        if existing.iter().any(|t| t.name.eq_ignore_ascii_case(&name)) {
            return Err(TokenError::Conflict(format!("已存在同名令牌：{name}")));
        }
        let token = generate_token("smg_", 32);
        let row = McpTokenRow {
            id: new_id(),
            name,
            note,
            hint: token_hint(&token),
            token_hash: token_hash(&token),
            enabled: true,
            is_default: false,
            created_at: format_iso(now),
            updated_at: format_iso(now),
            last_used_at: None,
            last_used_ip: None,
            expires_at,
            scopes,
        };
        self.db()
            .insert_mcp_token(&row)
            .map_err(|e| TokenError::Conflict(format!("保存令牌失败：{e}")))?;
        let view = row.to_view(now);
        Ok((token, view))
    }

    /// Update name / note / enabled state / expiry of an existing token.
    pub fn update_mcp_token(
        &self,
        id: &str,
        input: TokenUpdate,
    ) -> Result<McpTokenView, TokenError> {
        self.ensure_tokens_editable()?;
        let row = self
            .db()
            .get_mcp_token(id)
            .map_err(|e| TokenError::Internal(e.to_string()))?
            .ok_or_else(|| TokenError::NotFound("令牌不存在".into()))?;
        let all = self
            .db()
            .list_mcp_tokens()
            .map_err(|e| TokenError::Internal(e.to_string()))?;
        let now = Utc::now();
        let name = match input.name.as_deref() {
            Some(raw) => validate_token_name(raw).map_err(TokenError::BadRequest)?,
            None => row.name.clone(),
        };
        if all
            .iter()
            .any(|t| t.id != id && t.name.eq_ignore_ascii_case(&name))
        {
            return Err(TokenError::Conflict(format!("已存在同名令牌：{name}")));
        }
        let note = match input.note.as_deref() {
            Some(raw) => validate_token_note(Some(raw)).map_err(TokenError::BadRequest)?,
            None => row.note.clone(),
        };
        let enabled = input.enabled.unwrap_or(row.enabled);
        if row.enabled && !enabled && !all.iter().any(|t| t.id != id && t.enabled) {
            return Err(TokenError::Conflict(
                "至少保留一个启用的 MCP 令牌，请先新建另一个令牌再停用此令牌".into(),
            ));
        }
        let expires_at = match input.expires_in_days {
            Some(days) => {
                token_expiry_from_days(Some(days), now).map_err(TokenError::BadRequest)?
            }
            None => row.expires_at.clone(),
        };
        let scopes = match input.scopes.as_deref() {
            Some(raw) => {
                crate::models::normalize_token_scopes(Some(raw)).map_err(TokenError::BadRequest)?
            }
            None => row.scopes.clone(),
        };
        let updated = self
            .db()
            .update_mcp_token(
                id,
                &name,
                note.as_deref(),
                enabled,
                expires_at.as_deref(),
                &scopes,
                &format_iso(now),
            )
            .map_err(|e| TokenError::Conflict(format!("更新令牌失败：{e}")))?;
        if !updated {
            return Err(TokenError::NotFound("令牌不存在".into()));
        }
        let mut fresh = row;
        fresh.name = name;
        fresh.note = note;
        fresh.enabled = enabled;
        fresh.expires_at = expires_at;
        fresh.scopes = scopes;
        fresh.updated_at = format_iso(now);
        Ok(fresh.to_view(now))
    }

    /// Rotate a token's secret (old value stops working immediately).
    pub fn rotate_mcp_token(&self, id: &str) -> Result<(String, McpTokenView), TokenError> {
        self.ensure_tokens_editable()?;
        let row = self
            .db()
            .get_mcp_token(id)
            .map_err(|e| TokenError::Internal(e.to_string()))?
            .ok_or_else(|| TokenError::NotFound("令牌不存在".into()))?;
        let token = generate_token("smg_", 32);
        let hash = token_hash(&token);
        let hint = token_hint(&token);
        let now = Utc::now();
        let changed = self
            .db()
            .rotate_mcp_token_secret(id, &hash, &hint, &format_iso(now))
            .map_err(|e| TokenError::Conflict(format!("轮换令牌失败：{e}")))?;
        if !changed {
            return Err(TokenError::NotFound("令牌不存在".into()));
        }
        let mut fresh = row;
        fresh.token_hash = hash;
        fresh.hint = hint;
        fresh.updated_at = format_iso(now);
        Ok((token, fresh.to_view(now)))
    }

    pub fn delete_mcp_token(&self, id: &str) -> Result<McpTokenView, TokenError> {
        self.ensure_tokens_editable()?;
        let row = self
            .db()
            .get_mcp_token(id)
            .map_err(|e| TokenError::Internal(e.to_string()))?
            .ok_or_else(|| TokenError::NotFound("令牌不存在".into()))?;
        let all = self
            .db()
            .list_mcp_tokens()
            .map_err(|e| TokenError::Internal(e.to_string()))?;
        if row.enabled && !all.iter().any(|t| t.id != id && t.enabled) {
            return Err(TokenError::Conflict(
                "至少保留一个启用的 MCP 令牌，请先新建另一个令牌再删除此令牌".into(),
            ));
        }
        let deleted = self
            .db()
            .delete_mcp_token(id)
            .map_err(|e| TokenError::Internal(e.to_string()))?;
        if !deleted {
            return Err(TokenError::NotFound("令牌不存在".into()));
        }
        Ok(row.to_view(Utc::now()))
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
        if let Some(task) = self.inner.lan_task.lock().await.take() {
            task.abort();
        }
        self.manager().shutdown().await;
        self.db_sources().shutdown().await;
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

        // MCP tokens. In Override mode the startup token wins and database
        // tokens are ignored; otherwise seed the mcp_tokens table (migrating
        // the legacy single-token setting when present).
        let mut token_for_file: Option<String> = None;
        let mut token_for_console: Option<String> = None;
        let token_mode;
        let override_token: Option<String>;
        if let Some(token) = opts.mcp_token_override.as_deref() {
            let token = token.trim();
            if token.len() < 8 {
                anyhow::bail!("MCP 令牌过短，至少需要 8 个字符");
            }
            token_mode = TokenMode::Override;
            override_token = Some(token.to_string());
            token_for_file = Some(token.to_string());
            token_for_console = Some(token.to_string());
        } else {
            token_mode = TokenMode::Stored;
            override_token = None;
            if let Some(token) = seed_mcp_tokens(&db, &crypto)? {
                token_for_file = Some(token.clone());
                token_for_console = Some(token);
            }
        }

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
        let db_sources = DbSourceManager::new(db.clone(), crypto.clone(), data_dir.clone());
        let inner = AppInner {
            db,
            crypto,
            manager: Arc::clone(&manager),
            db_sources: Arc::clone(&db_sources),
            runtime: opts.runtime,
            mcp_token_mode: token_mode,
            mcp_token_override: override_token,
            sessions: RwLock::new(HashMap::new()),
            started_at: Utc::now(),
            login_failures: Mutex::new(HashMap::new()),
            tasks: Mutex::new(Vec::new()),
            lan_task: tokio::sync::Mutex::new(None),
            lan_status: Mutex::new(LanListenerStatus::default()),
        };
        let state = AppState {
            inner: Arc::new(inner),
        };

        manager.init().await;
        db_sources.init().await;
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

/// Ensure the `mcp_tokens` table has at least one row. When the legacy
/// single-token setting exists it is migrated into a default token named
/// "默认令牌"; otherwise a fresh default token is generated and returned so it
/// can be printed / written to `credentials.txt`.
fn seed_mcp_tokens(db: &Db, crypto: &Crypto) -> anyhow::Result<Option<String>> {
    if !db.list_mcp_tokens()?.is_empty() {
        return Ok(None);
    }
    let legacy = db.get_setting(SETTING_MCP_TOKEN_ENC)?;
    let (token, freshly_generated) = match legacy {
        Some(enc) => match crypto.decrypt(&enc) {
            Ok(token) => (token, false),
            Err(_) => {
                tracing::warn!(
                    "stored MCP token could not be decrypted (master key changed?); generating a new token"
                );
                (generate_token("smg_", 32), true)
            }
        },
        None => (generate_token("smg_", 32), true),
    };
    let now = Utc::now();
    let row = McpTokenRow {
        id: new_id(),
        name: DEFAULT_TOKEN_NAME.to_string(),
        note: None,
        hint: token_hint(&token),
        token_hash: token_hash(&token),
        enabled: true,
        is_default: true,
        created_at: format_iso(now),
        updated_at: format_iso(now),
        last_used_at: None,
        last_used_ip: None,
        expires_at: None,
        scopes: crate::models::ALL_TOKEN_SCOPES
            .iter()
            .map(|s| s.to_string())
            .collect(),
    };
    db.insert_mcp_token(&row)?;
    // The legacy settings row is superseded by the mcp_tokens table.
    let _ = db.delete_setting(SETTING_MCP_TOKEN_ENC);
    if freshly_generated {
        Ok(Some(token))
    } else {
        Ok(None)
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
        Some(token) => content.push_str(&format!("默认 MCP 令牌（本次生效）: {token}\n")),
        None => content.push_str(
            "MCP 令牌: （本次未变更；可在管理界面「MCP 接入」页面查看指纹或轮换）\n",
        ),
    }
    content.push_str("------------------------------------------------------------\n");
    content.push_str("提示: 管理界面的「MCP 接入」页面可管理多个 MCP 令牌（按 AI 客户端区分）与查看接入命令；「设置」中可修改密码。\n");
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

    // Update checker: once after startup (first launch / daily) and then at most once per 24h.
    crate::update::reconcile_startup(state);
    crate::update::spawn_update_worker(state);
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

pub fn datasource_view(state: &AppState, row: &DataSourceRow) -> crate::models::DataSourceView {
    let runtime = state.db_sources().runtime(row);
    row.to_view(runtime)
}

pub fn list_datasource_views(
    state: &AppState,
) -> Result<Vec<crate::models::DataSourceView>, String> {
    let rows = state
        .db()
        .list_datasources()
        .map_err(|e| format!("读取数据源列表失败：{e}"))?;
    Ok(rows.iter().map(|r| datasource_view(state, r)).collect())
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
    if view.kind == "db" {
        if let (Some(did), Some(dname)) = (&view.datasource_id, &view.datasource_name) {
            ev = ev.datasource(
                did,
                dname,
                view.environment_id.as_deref().unwrap_or(""),
                view.environment_name.as_deref().unwrap_or(""),
            );
        }
        return ev;
    }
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
        kind: "ssh".into(),
        created_at: format_iso(now),
        expires_at: format_iso(expires_at),
        status: ApprovalStatus::Pending.as_str().to_string(),
        host_id: host.id.clone(),
        host_name: host.name.clone(),
        environment_id: Some(host.environment_id.clone()),
        environment_name: Some(host.environment_name.clone()),
        datasource_id: None,
        datasource_name: None,
        database: None,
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

/// Create an approval request for a dangerous database write statement. The
/// SQL is NOT executed here; it runs only after an administrator approves.
#[allow(clippy::too_many_arguments)]
pub fn create_db_approval(
    state: &AppState,
    ds: &DataSourceRow,
    database: Option<&str>,
    sql: &str,
    requester: &str,
    source_ip: Option<&str>,
    justification: Option<&str>,
    matches: &[RuleMatch],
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
        kind: "db".into(),
        created_at: format_iso(now),
        expires_at: format_iso(expires_at),
        status: ApprovalStatus::Pending.as_str().to_string(),
        host_id: String::new(),
        host_name: String::new(),
        environment_id: Some(ds.environment_id.clone()),
        environment_name: Some(ds.environment_name.clone()),
        datasource_id: Some(ds.id.clone()),
        datasource_name: Some(ds.name.clone()),
        database: database.map(str::to_string),
        requester: requester.to_string(),
        source_ip: source_ip.map(str::to_string),
        justification: justification.clone(),
        command: sql.to_string(),
        timeout_secs,
        max_output_bytes: 0,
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
        "kind": "db",
        "datasource_id": ds.id,
        "datasource_name": ds.name,
        "database": database,
        "expires_at": view.expires_at,
        "timeout_secs": timeout_secs,
        "requested_by": requester,
        "justification": justification,
        "matches": matches,
        "message": "数据库写入语句命中危险操作规则，已转入人工审批；超时未处理将自动拒绝",
    });
    let ev = approval_audit_base("requested", requester, &view, source_ip)
        .level("warn")
        .status("pending")
        .detail(detail);
    let _ = state.db().insert_audit(&ev);
    Ok(view)
}

async fn approve_db_approval(
    state: &AppState,
    row: &ApprovalRow,
    approver: &str,
    note: Option<&str>,
    source_ip: Option<&str>,
) -> Result<ApprovalView, ApprovalActionError> {
    let db = state.db();
    let before = row.clone().into_view();
    let extra = json!({
        "approval_id": row.id,
        "requested_by": row.requester,
        "approved_by": approver,
        "decision_note": note,
        "approval_kind": "db",
    });
    let outcome: Result<crate::models::DbExecResult, crate::dbconn::DbError> =
        match row.datasource_id.as_deref() {
            Some(ds_id) => match db.get_datasource(ds_id) {
                Ok(Some(ds)) => {
                    state
                        .db_sources()
                        .execute_write_audited(
                            &ds,
                            row.database.as_deref(),
                            &row.command,
                            approver,
                            source_ip,
                            extra,
                        )
                        .await
                }
                Ok(None) => Err(crate::dbconn::DbError {
                    kind: crate::dbconn::DbErrorKind::NotFound,
                    message: "数据源已不存在，无法执行已批准的 SQL".into(),
                }),
                Err(e) => Err(crate::dbconn::DbError {
                    kind: crate::dbconn::DbErrorKind::Internal,
                    message: format!("读取数据源配置失败：{e}"),
                }),
            },
            None => Err(crate::dbconn::DbError {
                kind: crate::dbconn::DbErrorKind::Config,
                message: "审批单缺少目标数据源".into(),
            }),
        };

    match outcome {
        Ok(res) => {
            let res_json = serde_json::to_value(&res).ok();
            if let Err(e) =
                db.finalize_approval(&row.id, ApprovalStatus::Approved, res_json.as_ref(), None)
            {
                tracing::error!("failed to finalize approved db approval {}: {e}", row.id);
            }
            let mut detail = approval_audit_detail(&row.id, &row.requester);
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("kind".into(), json!("db"));
                obj.insert("decided_by".into(), json!(approver));
                obj.insert("decision_note".into(), json!(note));
                obj.insert("statement_kind".into(), json!(res.statement_kind));
                obj.insert("affected_rows".into(), json!(res.affected_rows));
                obj.insert("duration_ms".into(), json!(res.duration_ms));
                obj.insert("action".into(), json!("approved_and_executed"));
            }
            let ev = approval_audit_base("approved", approver, &before, source_ip)
                .level("info")
                .status("success")
                .duration_ms(res.duration_ms)
                .detail(detail);
            let _ = db.insert_audit(&ev);
        }
        Err(e) => {
            if let Err(err) =
                db.finalize_approval(&row.id, ApprovalStatus::Failed, None, Some(&e.message))
            {
                tracing::error!("failed to finalize failed db approval {}: {err}", row.id);
            }
            let mut detail = approval_audit_detail(&row.id, &row.requester);
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("kind".into(), json!("db"));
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
        .get_approval(&row.id)
        .map_err(|e| ApprovalActionError::Internal(format!("读取审批单失败：{e}")))?
        .map(ApprovalRow::into_view)
        .ok_or(ApprovalActionError::NotFound)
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

    if row.kind == "db" {
        return approve_db_approval(state, &row, approver, note.as_deref(), source_ip).await;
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
            let exec_json = serde_json::to_value(&exec).ok();
            if let Err(e) =
                db.finalize_approval(id, ApprovalStatus::Approved, exec_json.as_ref(), None)
            {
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
        assert!(!gw.state.verify_mcp_token("smg_definitely-not-the-token"));
        assert!(gw.report.credentials_path.exists());
        let content = std::fs::read_to_string(&gw.report.credentials_path).unwrap();
        assert!(content.contains(&admin_pw));
        assert!(content.contains(&token));
        assert!(gw.state.db().get_setting(SETTING_ADMIN_PASSWORD_HASH).unwrap().is_some());
        // The token is stored hashed (never plaintext) as the default named token.
        let rows = gw.state.db().list_mcp_tokens().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, DEFAULT_TOKEN_NAME);
        assert!(rows[0].is_default);
        assert_eq!(rows[0].hint, token_hint(&token));
        assert_eq!(rows[0].token_hash, token_hash(&token));
        assert!(!rows[0].token_hash.contains(&token));
        assert!(gw.state.db().get_setting(SETTING_MCP_TOKEN_ENC).unwrap().is_none());
        rt.block_on(gw.state.shutdown());

        // Restarting on the same data dir keeps the token instead of regenerating.
        let runtime2 = RuntimeConfig {
            data_dir: dir.path().to_path_buf(),
            bind: "127.0.0.1:8787".into(),
            ui_enabled: true,
            public_url: None,
            cookie_secure: false,
        };
        let gw2 = rt
            .block_on(Gateway::init(InitOptions {
                runtime: runtime2,
                startup_admin_password: None,
                mcp_token_override: None,
            }))
            .unwrap();
        assert!(!gw2.report.first_run);
        assert!(gw2.report.mcp_token.is_none(), "restart must not regenerate the default token");
        assert!(gw2.state.verify_mcp_token(&token));
        rt.block_on(gw2.state.shutdown());
    }

    #[test]
    fn legacy_single_token_is_migrated_to_default_token() {
        let dir = TempDir::new().unwrap();
        // Simulate a v0.0.1 data dir: legacy encrypted token setting, no token rows.
        let (crypto, _) = Crypto::load_or_create(dir.path()).unwrap();
        let legacy = "smg_legacy_token_1234567890";
        let db = Db::open(&dir.path().join("gateway.db")).unwrap();
        db.set_setting(SETTING_MCP_TOKEN_ENC, &crypto.encrypt(legacy).unwrap())
            .unwrap();
        drop(db);

        let rt = tokio::runtime::Runtime::new().unwrap();
        let runtime = RuntimeConfig {
            data_dir: dir.path().to_path_buf(),
            bind: "127.0.0.1:0".into(),
            ui_enabled: false,
            public_url: None,
            cookie_secure: false,
        };
        let gw = rt
            .block_on(Gateway::init(InitOptions {
                runtime,
                startup_admin_password: Some("test-password-123".into()),
                mcp_token_override: None,
            }))
            .unwrap();
        assert!(gw.report.mcp_token.is_none(), "migrated token must not be regenerated");
        assert!(gw.state.verify_mcp_token(legacy));
        let rows = gw.state.list_mcp_tokens();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, DEFAULT_TOKEN_NAME);
        assert!(rows[0].is_default);
        assert_eq!(rows[0].hint, token_hint(legacy));
        assert!(gw.state.db().get_setting(SETTING_MCP_TOKEN_ENC).unwrap().is_none());
        rt.block_on(gw.state.shutdown());
    }

    #[test]
    fn mcp_token_lifecycle_and_attribution() {
        let dir = TempDir::new().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let runtime = RuntimeConfig {
            data_dir: dir.path().to_path_buf(),
            bind: "127.0.0.1:0".into(),
            ui_enabled: true,
            public_url: None,
            cookie_secure: false,
        };
        let gw = rt
            .block_on(Gateway::init(InitOptions {
                runtime,
                startup_admin_password: Some("test-password-123".into()),
                mcp_token_override: None,
            }))
            .unwrap();
        let state = gw.state;
        let default_token = gw.report.mcp_token.clone().unwrap();

        // Default token authenticates, maps to its name and records last use.
        let auth = state
            .authenticate_mcp_token(&default_token, Some("10.0.0.5"))
            .unwrap();
        assert_eq!(auth.actor, format!("mcp:{DEFAULT_TOKEN_NAME}"));
        let rows = state.list_mcp_tokens();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "active");
        assert!(rows[0].last_used_at.is_some());
        assert_eq!(rows[0].last_used_ip.as_deref(), Some("10.0.0.5"));

        // Create a named token for another client.
        let (cursor_token, cursor) = state
            .create_mcp_token("Cursor", Some("IDE 插件"), Some(30))
            .unwrap();
        assert!(cursor_token.starts_with("smg_"));
        assert_eq!(cursor.name, "Cursor");
        assert_eq!(cursor.note.as_deref(), Some("IDE 插件"));
        assert_eq!(cursor.status, "active");
        assert!(cursor.expires_at.is_some());
        assert!(cursor.hint.starts_with("smg_"));
        assert_ne!(cursor.hint, cursor_token);
        assert_eq!(
            state.authenticate_mcp_token(&cursor_token, None).unwrap().actor,
            "mcp:Cursor"
        );

        // Duplicate names (case-insensitive) and bad input are rejected.
        match state.create_mcp_token("cursor", None, None) {
            Err(TokenError::Conflict(_)) => {}
            other => panic!("expected conflict, got {other:?}"),
        }
        assert!(matches!(
            state.create_mcp_token("  ", None, None),
            Err(TokenError::BadRequest(_))
        ));
        assert!(matches!(
            state.create_mcp_token("X", None, Some(-1)),
            Err(TokenError::BadRequest(_))
        ));
        assert!(matches!(
            state.create_mcp_token("X", None, Some(99_999)),
            Err(TokenError::BadRequest(_))
        ));

        // Rotation invalidates the old secret immediately.
        let (rotated, rotated_view) = state.rotate_mcp_token(&cursor.id).unwrap();
        assert_ne!(rotated, cursor_token);
        assert_eq!(rotated_view.name, "Cursor");
        assert_eq!(
            state.authenticate_mcp_token(&cursor_token, None).unwrap_err(),
            "invalid bearer token"
        );
        assert_eq!(
            state.authenticate_mcp_token(&rotated, None).unwrap().actor,
            "mcp:Cursor"
        );

        // Disabling blocks authentication with a specific reason.
        let disabled = state
            .update_mcp_token(
                &cursor.id,
                TokenUpdate {
                    enabled: Some(false),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(disabled.status, "disabled");
        assert_eq!(
            state.authenticate_mcp_token(&rotated, None).unwrap_err(),
            "token disabled"
        );

        // Re-enable and set an expiry; then force the stored expiry into the past.
        let expiring = state
            .update_mcp_token(
                &cursor.id,
                TokenUpdate {
                    enabled: Some(true),
                    expires_in_days: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(expiring.expires_at.is_some());
        assert_eq!(
            state.authenticate_mcp_token(&rotated, None).unwrap().actor,
            "mcp:Cursor"
        );
        let past = format_iso(Utc::now() - chrono::Duration::seconds(5));
        {
            let mut row = state.db().get_mcp_token(&cursor.id).unwrap().unwrap();
            row.expires_at = Some(past);
            assert!(state
                .db()
                .update_mcp_token(
                    &row.id,
                    &row.name,
                    row.note.as_deref(),
                    row.enabled,
                    row.expires_at.as_deref(),
                    &row.scopes,
                    &now_iso(),
                )
                .unwrap());
        }
        assert_eq!(
            state.authenticate_mcp_token(&rotated, None).unwrap_err(),
            "token expired"
        );
        let view = state
            .list_mcp_tokens()
            .into_iter()
            .find(|t| t.id == cursor.id)
            .unwrap();
        assert_eq!(view.status, "expired");

        // Clearing the expiry (0) makes the token usable again.
        let cleared = state
            .update_mcp_token(
                &cursor.id,
                TokenUpdate {
                    expires_in_days: Some(0),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(cleared.expires_at.is_none());
        assert_eq!(cleared.status, "active");
        assert_eq!(
            state.authenticate_mcp_token(&rotated, None).unwrap().actor,
            "mcp:Cursor"
        );

        // Renaming works and duplicate names are still rejected.
        let renamed = state
            .update_mcp_token(
                &cursor.id,
                TokenUpdate {
                    name: Some("Claude Desktop".into()),
                    note: Some(String::new()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(renamed.name, "Claude Desktop");
        assert!(renamed.note.is_none());
        assert_eq!(
            state.authenticate_mcp_token(&rotated, None).unwrap().actor,
            "mcp:Claude Desktop"
        );

        // The last enabled token can neither be disabled nor deleted.
        state.delete_mcp_token(&cursor.id).unwrap();
        assert_eq!(state.list_mcp_tokens().len(), 1);
        match state.update_mcp_token(
            &rows[0].id,
            TokenUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        ) {
            Err(TokenError::Conflict(_)) => {}
            other => panic!("expected conflict disabling last token, got {other:?}"),
        }
        match state.delete_mcp_token(&rows[0].id) {
            Err(TokenError::Conflict(_)) => {}
            other => panic!("expected conflict deleting last token, got {other:?}"),
        }
        assert!(matches!(
            state.delete_mcp_token("missing"),
            Err(TokenError::NotFound(_))
        ));
        assert!(matches!(
            state.update_mcp_token(
                "missing",
                TokenUpdate {
                    name: Some("x".into()),
                    ..Default::default()
                },
            ),
            Err(TokenError::NotFound(_))
        ));
        assert!(matches!(
            state.rotate_mcp_token("missing"),
            Err(TokenError::NotFound(_))
        ));

        rt.block_on(state.shutdown());
    }

    #[test]
    fn override_mode_token_wins_and_blocks_management() {
        let (_dir, state) = tokio::runtime::Runtime::new().unwrap().block_on(test_state());
        assert_eq!(state.inner.mcp_token_mode, TokenMode::Override);
        let auth = state
            .authenticate_mcp_token("test-token-1234567890", Some("127.0.0.1"))
            .unwrap();
        assert_eq!(auth.actor, "mcp:启动参数");
        assert_eq!(
            state
                .authenticate_mcp_token("wrong-token-000000", None)
                .unwrap_err(),
            "invalid bearer token"
        );
        // Token management is read-only while a startup override is active.
        assert!(matches!(
            state.create_mcp_token("Cursor", None, None),
            Err(TokenError::Conflict(_))
        ));
        assert!(matches!(
            state.update_mcp_token("x", TokenUpdate::default()),
            Err(TokenError::Conflict(_))
        ));
        assert!(matches!(
            state.rotate_mcp_token("x"),
            Err(TokenError::Conflict(_))
        ));
        assert!(matches!(
            state.delete_mcp_token("x"),
            Err(TokenError::Conflict(_))
        ));
        assert!(state.list_mcp_tokens().is_empty());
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
            kind: "ssh".into(),
            created_at: past.clone(),
            expires_at: past,
            status: "pending".into(),
            host_id: host.id.clone(),
            host_name: host.name.clone(),
            environment_id: Some(host.environment_id.clone()),
            environment_name: Some(host.environment_name.clone()),
            datasource_id: None,
            datasource_name: None,
            database: None,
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

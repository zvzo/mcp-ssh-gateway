//! Persistent SSH connection pool with keepalive probes and automatic reconnect.
//!
//! One supervisor task per active host owns the lifecycle of that host's
//! connection: it connects, sends periodic keepalive pings, marks degraded
//! state on missed probes, tears down dead connections and reconnects with
//! exponential backoff. Command execution borrows the shared connection and
//! opens an independent SSH session channel, so a long-running command never
//! blocks keepalive or other commands.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use russh::client::{self, Handle};
use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, Sig};
use serde::Serialize;
use serde_json::json;
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};

use crate::audit::AuditEvent;
use crate::crypto::Crypto;
use crate::db::{format_iso, Db, HostRow};
use crate::models::{
    ExecOutcome, ExecRequest, HostKeyPolicy, HostRuntime, MAX_OUTPUT_BYTES_LIMIT,
    MIN_OUTPUT_BYTES_LIMIT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshErrorKind {
    Disabled,
    NotFound,
    Config,
    Connection,
    Busy,
    Internal,
}

#[derive(Debug, Clone)]
pub struct SshError {
    pub kind: SshErrorKind,
    pub message: String,
}

impl SshError {
    fn new(kind: SshErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    fn connection(message: impl Into<String>) -> Self {
        Self::new(SshErrorKind::Connection, message)
    }
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SshError {}

#[derive(Debug, Clone, Serialize)]
pub struct TestConnectionResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub fingerprint: Option<String>,
    pub message: String,
}

/// Per-connection handler used to enforce host key policy and capture what the
/// server presented.
struct ClientHandler {
    policy: HostKeyPolicy,
    expected_fp: Option<String>,
    observed_fp: Arc<parking_lot::Mutex<String>>,
    reject_reason: Arc<parking_lot::Mutex<Option<String>>>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = server_public_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        match self.policy {
            HostKeyPolicy::Insecure => {
                *self.observed_fp.lock() = fp;
                Ok(true)
            }
            HostKeyPolicy::Strict => match &self.expected_fp {
                Some(expected) if expected == &fp => {
                    *self.observed_fp.lock() = fp;
                    Ok(true)
                }
                Some(expected) => {
                    *self.reject_reason.lock() = Some(format!(
                        "主机密钥指纹不匹配，已拒绝连接（期望 {expected}，实际 {fp}）。如确认主机密钥已合法变更，请更新主机指纹后再试"
                    ));
                    Ok(false)
                }
                None => {
                    *self.reject_reason.lock() =
                        Some("主机密钥策略为 strict，但未配置期望指纹，已拒绝连接".into());
                    Ok(false)
                }
            },
            HostKeyPolicy::AcceptNew => match &self.expected_fp {
                Some(expected) if expected == &fp => {
                    *self.observed_fp.lock() = fp;
                    Ok(true)
                }
                Some(expected) => {
                    *self.reject_reason.lock() = Some(format!(
                        "主机密钥指纹不匹配，已拒绝连接（期望 {expected}，实际 {fp}）。如确认主机密钥已合法变更，请更新主机指纹后再试"
                    ));
                    Ok(false)
                }
                None => {
                    // Trust on first use: accept, caller pins the fingerprint after auth succeeds.
                    *self.observed_fp.lock() = fp;
                    Ok(true)
                }
            },
        }
    }

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        tracing::debug!("SSH auth banner: {}", banner.trim());
        Ok(())
    }
}

#[derive(Clone)]
struct ConnRuntime {
    state: &'static str,
    connected_at: Option<DateTime<Utc>>,
    last_keepalive_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    keepalive_failures: u32,
    reconnect_attempts: u32,
    active_sessions: u32,
}

impl Default for ConnRuntime {
    fn default() -> Self {
        Self {
            state: "disconnected",
            connected_at: None,
            last_keepalive_at: None,
            last_error: None,
            keepalive_failures: 0,
            reconnect_attempts: 0,
            active_sessions: 0,
        }
    }
}

struct HostConnection {
    host_id: String,
    handle: RwLock<Option<Arc<Handle<ClientHandler>>>>,
    runtime: RwLock<ConnRuntime>,
    desired: AtomicBool,
    /// Set by a manual disconnect; background reconnects and on-demand tool
    /// execution stay paused until an explicit connect/reconnect.
    manual_disconnect: AtomicBool,
    ever_connected: AtomicBool,
    removed: AtomicBool,
    generation: AtomicU64,
    connect_lock: AsyncMutex<()>,
    supervisor: AsyncMutex<Option<JoinHandle<()>>>,
    notify: Notify,
    semaphore: RwLock<Arc<Semaphore>>,
}

impl HostConnection {
    fn new(host_id: &str, max_sessions: u32) -> Self {
        Self {
            host_id: host_id.to_string(),
            handle: RwLock::new(None),
            runtime: RwLock::new(ConnRuntime::default()),
            desired: AtomicBool::new(false),
            manual_disconnect: AtomicBool::new(false),
            ever_connected: AtomicBool::new(false),
            removed: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            connect_lock: AsyncMutex::new(()),
            supervisor: AsyncMutex::new(None),
            notify: Notify::new(),
            semaphore: RwLock::new(Arc::new(Semaphore::new(max_sessions.max(1) as usize))),
        }
    }

    fn live_handle(&self) -> Option<Arc<Handle<ClientHandler>>> {
        let guard = self.handle.read();
        match guard.as_ref() {
            Some(h) if !h.is_closed() => Some(Arc::clone(h)),
            _ => None,
        }
    }

    fn take_handle(&self) -> Option<Arc<Handle<ClientHandler>>> {
        let mut guard = self.handle.write();
        guard.take().filter(|h| !h.is_closed())
    }

    fn semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.semaphore.read())
    }

    fn update<F: FnOnce(&mut ConnRuntime)>(&self, f: F) {
        let mut guard = self.runtime.write();
        f(&mut guard);
    }

    fn runtime_view(&self) -> HostRuntime {
        let r = self.runtime.read();
        HostRuntime {
            state: r.state.to_string(),
            connected_at: r.connected_at.map(format_iso),
            last_keepalive_at: r.last_keepalive_at.map(format_iso),
            last_error: r.last_error.clone(),
            keepalive_failures: r.keepalive_failures,
            reconnect_attempts: r.reconnect_attempts,
            active_sessions: r.active_sessions,
        }
    }

    fn add_active(&self, delta: i32) {
        self.update(|r| {
            if delta >= 0 {
                r.active_sessions = r.active_sessions.saturating_add(delta as u32);
            } else {
                r.active_sessions = r.active_sessions.saturating_sub((-delta) as u32);
            }
        });
    }
}

/// Returns true when `new` changes anything that affects how the SSH
/// connection is established or authenticated. Display-only / runtime-tuning
/// fields (name, description, limits, keepalive, timeouts, auto_connect,
/// enabled) are handled separately and do not require reconnecting.
pub fn host_connection_changed(old: &HostRow, new: &HostRow) -> bool {
    old.host != new.host
        || old.port != new.port
        || old.username != new.username
        || old.auth_type != new.auth_type
        || old.password_enc != new.password_enc
        || old.private_key_enc != new.private_key_enc
        || old.passphrase_enc != new.passphrase_enc
        || old.host_key_policy != new.host_key_policy
        || old.host_key_fingerprint != new.host_key_fingerprint
}

pub struct SshManager {
    db: Db,
    crypto: Crypto,
    connections: RwLock<HashMap<String, Arc<HostConnection>>>,
    shutdown: AtomicBool,
    shutdown_notify: Notify,
}

impl SshManager {
    pub fn new(db: Db, crypto: Crypto) -> Arc<Self> {
        Arc::new(Self {
            db,
            crypto,
            connections: RwLock::new(HashMap::new()),
            shutdown: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
        })
    }

    fn entry(&self, host_id: &str, max_sessions: u32) -> Arc<HostConnection> {
        let mut map = self.connections.write();
        map.entry(host_id.to_string())
            .or_insert_with(|| Arc::new(HostConnection::new(host_id, max_sessions)))
            .clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn audit(
        &self,
        host: &HostRow,
        action: &str,
        level: &str,
        status: &str,
        actor: &str,
        source_ip: Option<&str>,
        detail: serde_json::Value,
    ) {
        let ev = AuditEvent::new("ssh", action, actor)
            .level(level)
            .status(status)
            .source_ip(source_ip.map(str::to_string))
            .host(
                &host.id,
                &host.name,
                &host.environment_id,
                &host.environment_name,
            )
            .detail(detail);
        if let Err(e) = self.db.insert_audit(&ev) {
            tracing::error!("failed to write SSH audit event: {e}");
        }
    }

    pub fn is_online(&self, host_id: &str) -> bool {
        self.connections
            .read()
            .get(host_id)
            .map(|c| c.live_handle().is_some())
            .unwrap_or(false)
    }

    /// Runtime status for a host (falls back to config-derived defaults).
    pub fn runtime(&self, host: &HostRow) -> HostRuntime {
        if let Some(conn) = self.connections.read().get(&host.id) {
            return conn.runtime_view();
        }
        if !host.enabled {
            HostRuntime::disabled()
        } else {
            HostRuntime::default()
        }
    }

    // ------------------------------------------------------------------
    // Lifecycle
    // ------------------------------------------------------------------

    /// Attach all hosts from the database. Auto-connect hosts begin connecting
    /// immediately in the background; this call does not wait for SSH handshakes.
    pub async fn init(self: &Arc<Self>) {
        let hosts = match self.db.list_hosts() {
            Ok(h) => h,
            Err(e) => {
                tracing::error!("failed to load hosts during init: {e}");
                return;
            }
        };
        for host in hosts {
            self.on_host_created(&host).await;
        }
    }

    /// Register a newly created host.
    pub async fn on_host_created(self: &Arc<Self>, host: &HostRow) {
        let conn = self.entry(&host.id, host.max_sessions);
        *conn.semaphore.write() = Arc::new(Semaphore::new(host.max_sessions.max(1) as usize));
        conn.generation.fetch_add(1, Ordering::SeqCst);
        conn.ever_connected.store(false, Ordering::SeqCst);
        conn.manual_disconnect.store(false, Ordering::SeqCst);
        if !host.enabled {
            conn.update(|r| {
                r.state = "disabled";
                r.last_error = None;
            });
            return;
        }
        if host.auto_connect {
            conn.desired.store(true, Ordering::SeqCst);
            conn.update(|r| {
                r.state = "connecting";
                r.connected_at = None;
                r.last_error = None;
                r.keepalive_failures = 0;
                r.reconnect_attempts = 0;
            });
            self.ensure_supervisor(&conn).await;
        } else {
            conn.desired.store(false, Ordering::SeqCst);
            conn.update(|r| {
                r.state = "disconnected";
                r.connected_at = None;
                r.last_error = None;
            });
        }
    }

    /// Apply updated host configuration. When any connection-relevant field
    /// changed the old connection is dropped and the supervisor reconnects with
    /// the new settings; otherwise the live connection is preserved untouched.
    /// Returns whether the connection pool was reset.
    pub async fn on_host_updated(
        self: &Arc<Self>,
        previous: &HostRow,
        host: &HostRow,
        actor: &str,
    ) -> bool {
        let conn = self.entry(&host.id, host.max_sessions);
        let connection_changed = host_connection_changed(previous, host);
        let lifecycle_changed = previous.enabled != host.enabled;
        let auto_connect_activated = !previous.auto_connect && host.auto_connect && host.enabled;
        let host_reenabled = !previous.enabled && host.enabled;

        if !connection_changed && !lifecycle_changed && !auto_connect_activated {
            // Only metadata / limits / keepalive settings changed: keep the
            // live SSH connection and its supervisor state intact.
            *conn.semaphore.write() = Arc::new(Semaphore::new(host.max_sessions.max(1) as usize));
            tracing::info!(
                actor,
                host = %host.target_label(),
                "host metadata updated; existing connection kept"
            );
            // Wake the supervisor so a changed keepalive interval applies promptly.
            if conn.live_handle().is_some() {
                conn.notify.notify_one();
            }
            return false;
        }

        conn.generation.fetch_add(1, Ordering::SeqCst);
        // Explicitly turning auto-connect back on or re-enabling the host lifts
        // a previous manual-disconnect pause; other config edits keep it paused.
        if auto_connect_activated || host_reenabled {
            conn.manual_disconnect.store(false, Ordering::SeqCst);
        }
        let manual_paused = conn.manual_disconnect.load(Ordering::SeqCst);
        let was_desired = conn.desired.load(Ordering::SeqCst);
        let old_handle = { conn.handle.write().take() };
        if let Some(old) = old_handle {
            let _ = timeout(
                Duration::from_secs(2),
                old.disconnect(Disconnect::ByApplication, "", "en"),
            )
            .await;
        }
        *conn.semaphore.write() = Arc::new(Semaphore::new(host.max_sessions.max(1) as usize));

        let should_connect = host.enabled && !manual_paused && (host.auto_connect || was_desired);
        conn.desired.store(should_connect, Ordering::SeqCst);
        conn.ever_connected.store(false, Ordering::SeqCst);
        conn.update(|r| {
            r.connected_at = None;
            r.last_error = None;
            r.keepalive_failures = 0;
            r.reconnect_attempts = 0;
            r.state = if !host.enabled {
                "disabled"
            } else if should_connect {
                "connecting"
            } else {
                "disconnected"
            };
        });
        tracing::info!(
            actor,
            host = %host.target_label(),
            should_connect,
            "host connection settings updated; connection pool reset"
        );
        conn.notify.notify_one();
        if should_connect {
            self.ensure_supervisor(&conn).await;
        }
        true
    }

    /// Remove a host from the pool and stop its supervisor.
    pub async fn on_host_deleted(&self, host_id: &str) {
        let conn = self.connections.write().remove(host_id);
        if let Some(conn) = conn {
            conn.removed.store(true, Ordering::SeqCst);
            conn.generation.fetch_add(1, Ordering::SeqCst);
            conn.desired.store(false, Ordering::SeqCst);
            conn.notify.notify_one();
            if let Some(old) = conn.take_handle() {
                let _ = timeout(
                    Duration::from_secs(2),
                    old.disconnect(Disconnect::ByApplication, "", "en"),
                )
                .await;
            }
            if let Some(task) = conn.supervisor.lock().await.take() {
                task.abort();
            }
        }
    }

    pub async fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        let conns: Vec<Arc<HostConnection>> = self.connections.read().values().cloned().collect();
        for conn in conns {
            conn.desired.store(false, Ordering::SeqCst);
            conn.notify.notify_one();
            if let Some(old) = conn.take_handle() {
                let _ = timeout(
                    Duration::from_secs(1),
                    old.disconnect(Disconnect::ByApplication, "", "en"),
                )
                .await;
            }
        }
        let conns: Vec<Arc<HostConnection>> = self.connections.read().values().cloned().collect();
        for conn in conns {
            if let Some(task) = conn.supervisor.lock().await.take() {
                task.abort();
            }
        }
    }

    // ------------------------------------------------------------------
    // Public connection control
    // ------------------------------------------------------------------

    /// Explicitly connect (or verify) a host. Keeps retrying in the background
    /// when the host has `auto_connect` enabled.
    pub async fn connect_host(
        self: &Arc<Self>,
        host_id: &str,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<HostRow, SshError> {
        let host = self.load_host(host_id)?;
        if !host.enabled {
            return Err(SshError::new(
                SshErrorKind::Disabled,
                "主机已停用，无法建立连接",
            ));
        }
        let conn = self.entry(&host.id, host.max_sessions);
        conn.manual_disconnect.store(false, Ordering::SeqCst);
        conn.desired.store(true, Ordering::SeqCst);
        conn.update(|r| {
            r.reconnect_attempts = 0;
            r.last_error = None;
            if r.state == "offline" || r.state == "disconnected" {
                r.state = "connecting";
            }
        });
        conn.notify.notify_one();
        match self
            .ensure_connected(&host.id, "manual", actor, source_ip)
            .await
        {
            Ok((_, row)) => {
                conn.notify.notify_one();
                Ok(row)
            }
            Err(e) => {
                if host.auto_connect {
                    conn.desired.store(true, Ordering::SeqCst);
                    conn.update(|r| r.state = "reconnecting");
                    self.ensure_supervisor(&conn).await;
                } else {
                    conn.desired.store(false, Ordering::SeqCst);
                    conn.update(|r| r.state = "offline");
                    conn.notify.notify_one();
                }
                Err(e)
            }
        }
    }

    /// Close a host's connection and stop keepalive until the next connect/exec.
    pub async fn disconnect_host(
        self: &Arc<Self>,
        host_id: &str,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<HostRow, SshError> {
        let host = self.load_host(host_id)?;
        let conn = self.entry(&host.id, host.max_sessions);
        conn.manual_disconnect.store(true, Ordering::SeqCst);
        conn.desired.store(false, Ordering::SeqCst);
        // Cancel any in-flight connect attempt so it cannot restore the link.
        conn.generation.fetch_add(1, Ordering::SeqCst);
        conn.notify.notify_one();
        let _ = self
            .invalidate_handle(&conn, None, "已手动断开连接", actor, source_ip)
            .await;
        conn.update(|r| {
            r.state = if host.enabled {
                "disconnected"
            } else {
                "disabled"
            };
            r.keepalive_failures = 0;
            r.last_error = None;
        });
        Ok(host)
    }

    /// Force a fresh connection (drops the current one first).
    pub async fn reconnect_host(
        self: &Arc<Self>,
        host_id: &str,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<HostRow, SshError> {
        let host = self.load_host(host_id)?;
        if !host.enabled {
            return Err(SshError::new(
                SshErrorKind::Disabled,
                "主机已停用，无法重连",
            ));
        }
        let conn = self.entry(&host.id, host.max_sessions);
        // Bump generation so any in-flight connect with old settings is discarded.
        conn.generation.fetch_add(1, Ordering::SeqCst);
        conn.manual_disconnect.store(false, Ordering::SeqCst);
        conn.desired.store(true, Ordering::SeqCst);
        let _ = self
            .invalidate_handle(&conn, None, "正在重新建立连接", actor, source_ip)
            .await;
        conn.update(|r| {
            r.state = "connecting";
            r.last_error = None;
            r.keepalive_failures = 0;
            r.reconnect_attempts = 0;
        });
        conn.ever_connected.store(false, Ordering::SeqCst);
        match self
            .ensure_connected(&host.id, "reconnect", actor, source_ip)
            .await
        {
            Ok((_, row)) => {
                conn.notify.notify_one();
                Ok(row)
            }
            Err(e) => {
                if host.auto_connect {
                    conn.update(|r| r.state = "reconnecting");
                    self.ensure_supervisor(&conn).await;
                } else {
                    conn.desired.store(false, Ordering::SeqCst);
                    conn.update(|r| r.state = "offline");
                }
                conn.notify.notify_one();
                Err(e)
            }
        }
    }

    /// Test a saved host by running a harmless command on the existing pooled
    /// connection. Does not open a temporary connection or reset the pool; when
    /// the host is not connected the test fails without reconnecting.
    pub async fn test_host(
        self: &Arc<Self>,
        host: &HostRow,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<TestConnectionResult, SshError> {
        if !host.enabled {
            return Err(SshError::new(SshErrorKind::Disabled, "主机已停用"));
        }
        let started = Instant::now();
        let conn = self.entry(&host.id, host.max_sessions);
        let handle = conn
            .live_handle()
            .ok_or_else(|| SshError::connection("主机当前未连接，无法在现有连接上执行测试命令"))?;

        let sem = conn.semaphore();
        let permit = match timeout(Duration::from_secs(5), sem.acquire_owned()).await {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => {
                return Err(SshError::new(
                    SshErrorKind::Busy,
                    "主机连接已关闭，无法执行测试命令",
                ))
            }
            Err(_) => {
                return Err(SshError::new(
                    SshErrorKind::Busy,
                    "主机并发会话已满，请稍后再试",
                ))
            }
        };

        let req = ExecRequest {
            command: "echo ok".into(),
            timeout_secs: 10,
            max_output_bytes: 4096,
        };
        conn.add_active(1);
        let result = run_channel(&handle, &req).await;
        conn.add_active(-1);
        drop(permit);

        match result {
            Ok(outcome) if !outcome.timed_out && outcome.exit_code == Some(0) => {
                let latency_ms = outcome.duration_ms;
                let fingerprint = host.host_key_fingerprint.clone();
                self.audit(
                    host,
                    "test",
                    "info",
                    "success",
                    actor,
                    source_ip,
                    json!({
                        "via": "existing_connection",
                        "command": req.command,
                        "exit_code": outcome.exit_code,
                        "latency_ms": latency_ms,
                        "fingerprint": fingerprint,
                    }),
                );
                Ok(TestConnectionResult {
                    ok: true,
                    latency_ms,
                    fingerprint,
                    message: "命令执行成功".into(),
                })
            }
            Ok(outcome) => {
                let reason = if outcome.timed_out {
                    "测试命令执行超时".to_string()
                } else {
                    let code = outcome
                        .exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "未知".into());
                    let stderr: String = outcome.stderr.trim().chars().take(120).collect();
                    if stderr.is_empty() {
                        format!("测试命令执行失败（退出码 {code}）")
                    } else {
                        format!("测试命令执行失败（退出码 {code}）：{stderr}")
                    }
                };
                self.audit(
                    host,
                    "test",
                    "warn",
                    "error",
                    actor,
                    source_ip,
                    json!({
                        "via": "existing_connection",
                        "command": req.command,
                        "exit_code": outcome.exit_code,
                        "timed_out": outcome.timed_out,
                        "error": reason,
                        "duration_ms": started.elapsed().as_millis() as u64,
                    }),
                );
                Err(SshError::connection(reason))
            }
            Err(RunError::Retryable(msg)) | Err(RunError::Fatal(msg)) => {
                self.invalidate_handle(
                    &conn,
                    Some(&handle),
                    &format!("测试命令执行失败：{msg}"),
                    actor,
                    source_ip,
                )
                .await;
                let reason = format!("测试命令执行失败：{msg}");
                self.audit(
                    host,
                    "test",
                    "warn",
                    "error",
                    actor,
                    source_ip,
                    json!({
                        "via": "existing_connection",
                        "command": req.command,
                        "error": reason,
                    }),
                );
                Err(SshError::connection(reason))
            }
        }
    }

    // ------------------------------------------------------------------
    // Keepalive supervisor
    // ------------------------------------------------------------------

    async fn ensure_supervisor(self: &Arc<Self>, conn: &Arc<HostConnection>) {
        let mut guard = conn.supervisor.lock().await;
        if let Some(task) = guard.as_ref() {
            if !task.is_finished() {
                return;
            }
        }
        let manager = Arc::clone(self);
        let conn_clone = Arc::clone(conn);
        let task = tokio::spawn(async move {
            manager.supervisor_loop(conn_clone).await;
        });
        *guard = Some(task);
    }

    async fn supervisor_loop(self: Arc<Self>, conn: Arc<HostConnection>) {
        tracing::debug!(host_id = %conn.host_id, "SSH supervisor started");
        let mut backoff = Duration::from_secs(1);
        loop {
            // The supervisor only exits when the host is removed or the gateway
            // shuts down. While the host is disconnected (desired == false) it
            // waits idly, so rapid reconnect/update calls can never race with a
            // finishing task.
            if self.shutdown.load(Ordering::SeqCst) || conn.removed.load(Ordering::SeqCst) {
                break;
            }
            if conn.manual_disconnect.load(Ordering::SeqCst) {
                conn.desired.store(false, Ordering::SeqCst);
            }
            if !conn.desired.load(Ordering::SeqCst) {
                tokio::select! {
                    _ = conn.notify.notified() => {}
                    _ = self.shutdown_notify.notified() => {}
                    _ = sleep(Duration::from_secs(30)) => {}
                }
                continue;
            }

            let Some(handle) = conn.live_handle() else {
                // Drop any stale handle left in the slot.
                {
                    let mut guard = conn.handle.write();
                    if guard.as_ref().map(|h| h.is_closed()).unwrap_or(false) {
                        guard.take();
                    }
                }
                // Acquire the per-host connect lock and use the non-recursive
                // connect path (this task *is* the supervisor, so it must not
                // try to spawn itself).
                let connect_result = {
                    let _guard = conn.connect_lock.lock().await;
                    if conn.live_handle().is_some() {
                        Ok(None)
                    } else {
                        let trigger = if conn.ever_connected.load(Ordering::SeqCst) {
                            "reconnect"
                        } else {
                            "auto"
                        };
                        conn.update(|r| {
                            if r.state != "connecting" {
                                r.state = "reconnecting";
                            }
                            r.reconnect_attempts = r.reconnect_attempts.saturating_add(1);
                        });
                        self.connect_locked(&conn, trigger, "system", None)
                            .await
                            .map(Some)
                    }
                };
                match connect_result {
                    Ok(Some((_, row))) => {
                        tracing::info!(host = %row.target_label(), "SSH connection re-established");
                        backoff = Duration::from_secs(1);
                        continue;
                    }
                    Ok(None) => {
                        backoff = Duration::from_secs(1);
                        continue;
                    }
                    Err(e) if matches!(e.kind, SshErrorKind::Disabled | SshErrorKind::NotFound) => {
                        // Host was disabled/deleted underneath us: go idle until a
                        // future config update wakes us (deletion also aborts us).
                        conn.desired.store(false, Ordering::SeqCst);
                        conn.update(|r| {
                            r.state = if e.kind == SshErrorKind::Disabled {
                                "disabled"
                            } else {
                                "disconnected"
                            };
                            r.last_error = Some(e.message);
                        });
                        continue;
                    }
                    Err(e) => {
                        if conn.manual_disconnect.load(Ordering::SeqCst) {
                            conn.desired.store(false, Ordering::SeqCst);
                            conn.update(|r| {
                                r.state = "disconnected";
                                r.connected_at = None;
                                r.last_error = None;
                                r.reconnect_attempts = 0;
                            });
                            continue;
                        }
                        conn.update(|r| {
                            r.state = "reconnecting";
                            r.last_error = Some(e.message);
                        });
                        tokio::select! {
                            _ = sleep(backoff) => {}
                            _ = conn.notify.notified() => {
                                backoff = Duration::from_secs(1);
                                continue;
                            }
                            _ = self.shutdown_notify.notified() => {
                                if self.shutdown.load(Ordering::SeqCst) {
                                    break;
                                }
                            }
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                        continue;
                    }
                }
            };

            let host = match self.db.get_host_row(&conn.host_id) {
                Ok(Some(h)) => h,
                Ok(None) => {
                    conn.desired.store(false, Ordering::SeqCst);
                    continue;
                }
                Err(e) => {
                    tracing::warn!(host_id = %conn.host_id, "failed to load host for keepalive: {e}");
                    sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };
            if !host.enabled {
                conn.desired.store(false, Ordering::SeqCst);
                continue;
            }
            let interval = Duration::from_secs(host.keepalive_interval_secs.max(1) as u64);
            tokio::select! {
                _ = sleep(interval) => {}
                _ = conn.notify.notified() => { continue; }
                _ = self.shutdown_notify.notified() => {
                    if self.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                }
            }
            if self.shutdown.load(Ordering::SeqCst) || conn.removed.load(Ordering::SeqCst) {
                break;
            }
            if !conn.desired.load(Ordering::SeqCst) {
                continue;
            }

            let Some(current) = conn.live_handle() else {
                continue;
            };
            if !Arc::ptr_eq(&current, &handle) {
                // Connection was replaced while sleeping; use the fresh one next round.
                continue;
            }

            let ping_timeout =
                Duration::from_secs((host.keepalive_interval_secs as u64).clamp(3, 15));
            let res = timeout(ping_timeout, current.send_ping()).await;
            let ok = matches!(&res, Ok(Ok(()))) && !current.is_closed();
            if ok {
                conn.update(|r| {
                    r.state = "online";
                    r.keepalive_failures = 0;
                    r.last_keepalive_at = Some(Utc::now());
                    r.last_error = None;
                });
                tracing::debug!(
                    host = %host.target_label(),
                    "keepalive pong received"
                );
            } else {
                let error_text = match &res {
                    Err(_) => format!("保活探测超时（{} 秒未响应）", ping_timeout.as_secs()),
                    Ok(Err(e)) => format!("保活探测发送失败：{e}"),
                    Ok(Ok(())) => "连接已关闭".to_string(),
                };
                let failures = {
                    let mut r = conn.runtime.write();
                    r.keepalive_failures = r.keepalive_failures.saturating_add(1);
                    r.state = "degraded";
                    r.last_error = Some(format!(
                        "{error_text}，连续失败 {}/{}",
                        r.keepalive_failures, host.keepalive_max_missed
                    ));
                    r.keepalive_failures
                };
                self.audit(
                    &host,
                    "keepalive",
                    "warn",
                    "error",
                    "system",
                    None,
                    json!({
                        "failures": failures,
                        "max_missed": host.keepalive_max_missed,
                        "interval_secs": host.keepalive_interval_secs,
                        "error": error_text,
                    }),
                );
                if failures >= host.keepalive_max_missed {
                    self.invalidate_handle(
                        &conn,
                        Some(&current),
                        "保活探测连续失败，连接判定失效，准备自动重连",
                        "system",
                        None,
                    )
                    .await;
                    backoff = Duration::from_secs(1);
                }
            }
        }
        if self.shutdown.load(Ordering::SeqCst) || conn.removed.load(Ordering::SeqCst) {
            tracing::debug!(host_id = %conn.host_id, "SSH supervisor stopped");
            *conn.supervisor.lock().await = None;
        }
    }

    // ------------------------------------------------------------------
    // Connection establishment
    // ------------------------------------------------------------------

    fn load_host(&self, host_id: &str) -> Result<HostRow, SshError> {
        self.db
            .get_host_row(host_id)
            .map_err(|e| SshError::new(SshErrorKind::Internal, format!("读取主机配置失败：{e}")))?
            .ok_or_else(|| SshError::new(SshErrorKind::NotFound, "主机不存在或已被删除"))
    }

    /// Ensure a live connection exists. Concurrent callers are serialized by a
    /// per-host connect lock; waiters reuse the connection created by the winner.
    async fn ensure_connected(
        self: &Arc<Self>,
        host_id: &str,
        trigger: &str,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<(Arc<Handle<ClientHandler>>, HostRow), SshError> {
        let host = self.load_host(host_id)?;
        if !host.enabled {
            return Err(SshError::new(SshErrorKind::Disabled, "主机已停用"));
        }
        let conn = self.entry(&host.id, host.max_sessions);
        if conn.manual_disconnect.load(Ordering::SeqCst) {
            return Err(SshError::new(
                SshErrorKind::Connection,
                "主机已手动断开连接，请先重新连接后再执行",
            ));
        }

        if let Some(handle) = conn.live_handle() {
            conn.desired.store(true, Ordering::SeqCst);
            conn.update(|r| {
                if r.state != "online" && r.state != "degraded" {
                    r.state = "online";
                }
            });
            self.ensure_supervisor(&conn).await;
            return Ok((handle, host));
        }

        let result = {
            let _guard = conn.connect_lock.lock().await;
            // Re-check under the lock: another caller may have connected already.
            if let Some(handle) = conn.live_handle() {
                conn.desired.store(true, Ordering::SeqCst);
                let fresh = self.load_host(host_id)?;
                Ok((handle, fresh))
            } else {
                self.connect_locked(&conn, trigger, actor, source_ip).await
            }
        };
        if result.is_ok() {
            self.ensure_supervisor(&conn).await;
        }
        result
    }

    /// Connect while holding `conn.connect_lock`. Installs the new handle into
    /// the pool on success and never spawns or touches the supervisor task
    /// (making it safe to call from inside the supervisor itself).
    async fn connect_locked(
        &self,
        conn: &Arc<HostConnection>,
        trigger: &str,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<(Arc<Handle<ClientHandler>>, HostRow), SshError> {
        let host_id = conn.host_id.as_str();
        for attempt in 0..2 {
            if conn.manual_disconnect.load(Ordering::SeqCst) {
                conn.desired.store(false, Ordering::SeqCst);
                return Err(SshError::new(
                    SshErrorKind::Connection,
                    "主机已手动断开连接，请先重新连接后再执行",
                ));
            }
            let fresh = self.load_host(host_id)?;
            if !fresh.enabled {
                conn.update(|r| {
                    r.state = "disabled";
                    r.last_error = None;
                });
                return Err(SshError::new(SshErrorKind::Disabled, "主机已停用"));
            }
            let generation = conn.generation.load(Ordering::SeqCst);
            conn.update(|r| {
                r.state = "connecting";
                r.last_error = None;
            });
            let started = Instant::now();
            match self.connect_once(&fresh, trigger).await {
                Ok((handle, observed_fp)) => {
                    // A manual disconnect happened while the handshake was in
                    // flight: drop the result instead of reviving the link.
                    if conn.manual_disconnect.load(Ordering::SeqCst) {
                        let _ = timeout(
                            Duration::from_secs(1),
                            handle.disconnect(Disconnect::ByApplication, "", "en"),
                        )
                        .await;
                        conn.desired.store(false, Ordering::SeqCst);
                        conn.update(|r| {
                            r.state = "disconnected";
                            r.connected_at = None;
                            r.last_error = None;
                            r.keepalive_failures = 0;
                            r.reconnect_attempts = 0;
                        });
                        return Err(SshError::new(
                            SshErrorKind::Connection,
                            "主机已手动断开连接，请先重新连接后再执行",
                        ));
                    }
                    // Discard the result if configuration changed (or host was removed)
                    // while the handshake was in flight, then retry with fresh settings.
                    if conn.removed.load(Ordering::SeqCst)
                        || conn.generation.load(Ordering::SeqCst) != generation
                    {
                        let _ = timeout(
                            Duration::from_secs(1),
                            handle.disconnect(Disconnect::ByApplication, "", "en"),
                        )
                        .await;
                        if conn.removed.load(Ordering::SeqCst) {
                            return Err(SshError::new(SshErrorKind::NotFound, "主机已被删除"));
                        }
                        if attempt == 0 {
                            continue;
                        }
                        return Err(SshError::connection(
                            "主机配置在连接过程中发生变化，已放弃旧的连接结果",
                        ));
                    }

                    // Pin a newly learned host key (accept_new + no expected fingerprint).
                    let mut pinned_fp = fresh.host_key_fingerprint.clone();
                    if fresh.host_key_policy() == HostKeyPolicy::AcceptNew
                        && fresh.host_key_fingerprint.is_none()
                    {
                        if let Some(fp) = &observed_fp {
                            if let Err(e) = self.db.set_host_fingerprint(&fresh.id, fp) {
                                tracing::warn!("failed to persist learned fingerprint: {e}");
                            } else {
                                pinned_fp = Some(fp.clone());
                                self.audit(
                                    &fresh,
                                    "host_key",
                                    "info",
                                    "success",
                                    actor,
                                    source_ip,
                                    json!({"message": "首次连接，已信任并固定主机密钥指纹", "fingerprint": fp}),
                                );
                            }
                        }
                    }

                    let handle = Arc::new(handle);
                    *conn.handle.write() = Some(Arc::clone(&handle));
                    // Re-check after publishing the handle: a manual disconnect
                    // racing with the install must win and tear it down.
                    if conn.manual_disconnect.load(Ordering::SeqCst) {
                        {
                            let mut guard = conn.handle.write();
                            if guard
                                .as_ref()
                                .map(|h| Arc::ptr_eq(h, &handle))
                                .unwrap_or(false)
                            {
                                guard.take();
                            }
                        }
                        let _ = timeout(
                            Duration::from_secs(1),
                            handle.disconnect(Disconnect::ByApplication, "", "en"),
                        )
                        .await;
                        conn.desired.store(false, Ordering::SeqCst);
                        conn.update(|r| {
                            r.state = "disconnected";
                            r.connected_at = None;
                            r.last_error = None;
                            r.keepalive_failures = 0;
                            r.reconnect_attempts = 0;
                        });
                        return Err(SshError::new(
                            SshErrorKind::Connection,
                            "主机已手动断开连接，请先重新连接后再执行",
                        ));
                    }
                    conn.ever_connected.store(true, Ordering::SeqCst);
                    conn.desired.store(true, Ordering::SeqCst);
                    conn.update(|r| {
                        r.state = "online";
                        r.connected_at = Some(Utc::now());
                        r.last_error = None;
                        r.keepalive_failures = 0;
                        r.reconnect_attempts = 0;
                    });
                    self.audit(
                        &fresh,
                        "connect",
                        "info",
                        "success",
                        actor,
                        source_ip,
                        json!({
                            "via": trigger,
                            "endpoint": format!("{}@{}:{}", fresh.username, fresh.host, fresh.port),
                            "duration_ms": started.elapsed().as_millis() as u64,
                            "host_key_policy": fresh.host_key_policy().as_str(),
                            "fingerprint": pinned_fp,
                        }),
                    );
                    return Ok((handle, fresh));
                }
                Err(e) => {
                    let manual = conn.manual_disconnect.load(Ordering::SeqCst);
                    if manual {
                        conn.desired.store(false, Ordering::SeqCst);
                    }
                    let state = if manual {
                        "disconnected"
                    } else if matches!(trigger, "auto" | "reconnect") {
                        "reconnecting"
                    } else {
                        "offline"
                    };
                    conn.update(|r| {
                        r.state = state;
                        r.connected_at = None;
                        r.keepalive_failures = 0;
                        r.last_error = if manual {
                            None
                        } else {
                            Some(e.message.clone())
                        };
                        if manual {
                            r.reconnect_attempts = 0;
                        }
                    });
                    self.audit(
                        &fresh,
                        "connect",
                        "warn",
                        "error",
                        actor,
                        source_ip,
                        json!({
                            "via": trigger,
                            "endpoint": format!("{}@{}:{}", fresh.username, fresh.host, fresh.port),
                            "duration_ms": started.elapsed().as_millis() as u64,
                            "error": e.message,
                        }),
                    );
                    return Err(e);
                }
            }
        }
        Err(SshError::connection("无法建立 SSH 连接"))
    }

    /// Perform TCP connect, host key verification and authentication with a
    /// single overall timeout. Returns the authenticated handle and the
    /// fingerprint actually presented by the server.
    async fn connect_once(
        &self,
        host: &HostRow,
        _trigger: &str,
    ) -> Result<(Handle<ClientHandler>, Option<String>), SshError> {
        let policy = host.host_key_policy();
        let expected_fp = host.host_key_fingerprint.clone();

        enum PreparedAuth {
            Password(String),
            PrivateKey {
                key: String,
                passphrase: Option<String>,
            },
        }

        let auth = match host.auth_type() {
            crate::models::AuthType::Password => {
                let enc = host.password_enc.as_ref().ok_or_else(|| {
                    SshError::new(
                        SshErrorKind::Config,
                        "主机未保存密码凭据，请编辑主机并填写密码",
                    )
                })?;
                let password = self.crypto.decrypt(enc).map_err(|_| {
                    SshError::new(
                        SshErrorKind::Config,
                        "无法解密主机密码，请确认主密钥未变更，或重新填写密码",
                    )
                })?;
                PreparedAuth::Password(password)
            }
            crate::models::AuthType::PrivateKey => {
                let enc = host.private_key_enc.as_ref().ok_or_else(|| {
                    SshError::new(
                        SshErrorKind::Config,
                        "主机未保存私钥凭据，请编辑主机并粘贴私钥",
                    )
                })?;
                let key = self.crypto.decrypt(enc).map_err(|_| {
                    SshError::new(
                        SshErrorKind::Config,
                        "无法解密主机私钥，请确认主密钥未变更，或重新填写私钥",
                    )
                })?;
                let passphrase = match &host.passphrase_enc {
                    Some(enc) => Some(self.crypto.decrypt(enc).map_err(|_| {
                        SshError::new(SshErrorKind::Config, "无法解密私钥口令，请重新填写私钥口令")
                    })?),
                    None => None,
                };
                PreparedAuth::PrivateKey { key, passphrase }
            }
        };

        let observed_fp = Arc::new(parking_lot::Mutex::new(String::new()));
        let reject_reason: Arc<parking_lot::Mutex<Option<String>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let handler = ClientHandler {
            policy,
            expected_fp,
            observed_fp: Arc::clone(&observed_fp),
            reject_reason: Arc::clone(&reject_reason),
        };

        let cfg = client::Config {
            inactivity_timeout: None,
            keepalive_interval: None, // keepalive is driven by the supervisor so the UI can observe it
            nodelay: true,
            window_size: 4 * 1024 * 1024,
            channel_buffer_size: 256,
            ..Default::default()
        };
        let connect_timeout = Duration::from_secs(host.connect_timeout_secs.max(1) as u64);
        let user = host.username.clone();
        let host_addr = host.host.clone();
        let port = host.port;
        let label = host.target_label();
        let rr = Arc::clone(&reject_reason);

        let fut = async move {
            let mut handle = client::connect(Arc::new(cfg), (host_addr.as_str(), port), handler)
                .await
                .map_err(|e| {
                    let reason = rr.lock().clone();
                    SshError::connection(
                        reason.unwrap_or_else(|| format!("SSH 连接失败（{label}）：{e}")),
                    )
                })?;

            match auth {
                PreparedAuth::Password(password) => {
                    let res = handle
                        .authenticate_password(user.clone(), password)
                        .await
                        .map_err(|e| SshError::connection(format!("密码认证通信失败：{e}")))?;
                    if !res.success() {
                        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
                        return Err(SshError::connection("密码认证被拒绝，请检查用户名和密码"));
                    }
                }
                PreparedAuth::PrivateKey { key, passphrase } => {
                    let key = decode_secret_key(&key, passphrase.as_deref()).map_err(|e| {
                        let msg = match e {
                            russh::keys::Error::KeyIsEncrypted => {
                                "私钥已加密，请填写私钥口令（passphrase）".to_string()
                            }
                            other => format!("无法解析私钥：{other}"),
                        };
                        SshError::new(SshErrorKind::Config, msg)
                    })?;
                    let hash_alg = handle
                        .best_supported_rsa_hash()
                        .await
                        .map_err(|e| SshError::connection(format!("协商签名算法失败：{e}")))?
                        .flatten();
                    let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
                    let res = handle
                        .authenticate_publickey(user.clone(), key)
                        .await
                        .map_err(|e| SshError::connection(format!("公钥认证通信失败：{e}")))?;
                    if !res.success() {
                        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
                        return Err(SshError::connection(
                            "公钥认证被拒绝，请检查用户名、私钥及目标账号的 authorized_keys",
                        ));
                    }
                }
            }
            Ok::<_, SshError>(handle)
        };

        let handle = timeout(connect_timeout, fut).await.map_err(|_| {
            SshError::connection(format!(
                "SSH 连接超时（{} 秒）：{}",
                connect_timeout.as_secs(),
                host.target_label()
            ))
        })??;

        let observed = observed_fp.lock().clone();
        let observed = if observed.is_empty() {
            None
        } else {
            Some(observed)
        };
        Ok((handle, observed))
    }

    /// Remove the current handle if it is still `failed` (or unconditionally when
    /// `failed` is `None`), disconnect it, audit the event and wake the supervisor.
    async fn invalidate_handle(
        &self,
        conn: &Arc<HostConnection>,
        failed: Option<&Arc<Handle<ClientHandler>>>,
        reason: &str,
        actor: &str,
        source_ip: Option<&str>,
    ) -> bool {
        let removed = {
            let mut guard = conn.handle.write();
            let should_take = match (guard.as_ref(), failed) {
                (Some(cur), Some(failed)) => Arc::ptr_eq(cur, failed),
                (Some(_), None) => true,
                (None, _) => false,
            };
            if should_take {
                guard.take()
            } else {
                None
            }
        };
        let Some(old) = removed else {
            return false;
        };
        let _ = timeout(
            Duration::from_secs(2),
            old.disconnect(Disconnect::ByApplication, "", "en"),
        )
        .await;
        let reconnecting = conn.desired.load(Ordering::SeqCst);
        conn.update(|r| {
            r.keepalive_failures = 0;
            r.connected_at = None;
            r.state = if reconnecting {
                "reconnecting"
            } else {
                "disconnected"
            };
            r.last_error = Some(reason.to_string());
        });
        if let Ok(Some(host)) = self.db.get_host_row(&conn.host_id) {
            self.audit(
                &host,
                "disconnected",
                "warn",
                "error",
                actor,
                source_ip,
                json!({"reason": reason, "will_reconnect": reconnecting}),
            );
        }
        conn.notify.notify_one();
        true
    }

    // ------------------------------------------------------------------
    // Command execution
    // ------------------------------------------------------------------

    /// Execute a command on a host using the pooled connection. Retries once
    /// only when the failure happened before the command request was handed to
    /// the server (e.g. a stale handle discovered while opening the channel).
    pub async fn execute(
        self: &Arc<Self>,
        host: &HostRow,
        req: &ExecRequest,
        actor: &str,
        source_ip: Option<&str>,
    ) -> Result<ExecOutcome, SshError> {
        if !host.enabled {
            return Err(SshError::new(SshErrorKind::Disabled, "主机已停用"));
        }
        let conn = self.entry(&host.id, host.max_sessions);
        let mut last_err: Option<SshError> = None;

        for attempt in 0..2 {
            let (handle, fresh) = self
                .ensure_connected(&host.id, "exec", actor, source_ip)
                .await?;
            let sem = conn.semaphore();
            let acquire_timeout = Duration::from_secs(req.timeout_secs.clamp(5, 60));
            let permit = match timeout(acquire_timeout, sem.acquire_owned()).await {
                Ok(Ok(p)) => p,
                Ok(Err(_)) => {
                    return Err(SshError::new(
                        SshErrorKind::Busy,
                        "主机连接已关闭，无法获取会话",
                    ))
                }
                Err(_) => {
                    return Err(SshError::new(
                        SshErrorKind::Busy,
                        format!(
                            "主机并发会话已满（上限 {}），请稍后重试",
                            fresh.max_sessions
                        ),
                    ))
                }
            };

            conn.add_active(1);
            let result = run_channel(&handle, req).await;
            conn.add_active(-1);
            drop(permit);

            match result {
                Ok(outcome) => return Ok(outcome),
                Err(RunError::Retryable(msg)) => {
                    // Retry once only if the failure happened before the command
                    // request reached sshd; never auto-retry once it was sent.
                    self.invalidate_handle(
                        &conn,
                        Some(&handle),
                        &format!("发送命令前连接失效：{msg}"),
                        actor,
                        source_ip,
                    )
                    .await;
                    if attempt == 0 {
                        last_err = Some(SshError::connection(msg));
                        continue;
                    }
                    return Err(SshError::connection(msg));
                }
                Err(RunError::Fatal(msg)) => {
                    self.invalidate_handle(
                        &conn,
                        Some(&handle),
                        &format!("执行命令期间连接中断：{msg}"),
                        actor,
                        source_ip,
                    )
                    .await;
                    return Err(SshError::connection(msg));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| SshError::connection("执行命令失败：连接不可用")))
    }
}

enum RunError {
    /// Failure before the command was handed to the server; safe to retry once.
    Retryable(String),
    /// Failure after execution started; must not be retried automatically.
    Fatal(String),
}

struct Captured {
    buf: Vec<u8>,
    cap: usize,
    truncated: bool,
}

impl Captured {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap.min(64 * 1024)),
            cap,
            truncated: false,
        }
    }

    fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.buf.len() >= self.cap {
            self.truncated = true;
            return;
        }
        let remaining = self.cap - self.buf.len();
        if data.len() > remaining {
            self.buf.extend_from_slice(&data[..remaining]);
            self.truncated = true;
        } else {
            self.buf.extend_from_slice(data);
        }
    }

    fn into_string(self) -> (String, bool) {
        (
            String::from_utf8_lossy(&self.buf).into_owned(),
            self.truncated,
        )
    }
}

async fn run_channel(
    handle: &Arc<Handle<ClientHandler>>,
    req: &ExecRequest,
) -> Result<ExecOutcome, RunError> {
    let started = Instant::now();
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| RunError::Retryable(format!("打开 SSH 会话失败：{e}")))?;
    channel
        .exec(true, req.command.clone().into_bytes())
        .await
        .map_err(|e| RunError::Retryable(format!("发送命令请求失败：{e}")))?;

    let cap = req
        .max_output_bytes
        .clamp(MIN_OUTPUT_BYTES_LIMIT, MAX_OUTPUT_BYTES_LIMIT);
    let mut stdout = Captured::new(cap);
    let mut stderr = Captured::new(cap);
    let mut exit_code: Option<i64> = None;
    let mut signal: Option<String> = None;
    let mut timed_out = false;

    let deadline = Instant::now() + Duration::from_secs(req.timeout_secs.max(1));
    loop {
        let next = tokio::time::timeout_at(deadline, channel.wait()).await;
        let msg = match next {
            Err(_) => {
                timed_out = true;
                // Best-effort interruption of the remote process when the timeout hits.
                let _ = channel.signal(Sig::INT).await;
                let _ = channel.eof().await;
                let _ = channel.close().await;
                break;
            }
            Ok(None) => break,
            Ok(Some(m)) => m,
        };
        match msg {
            ChannelMsg::Data { ref data } => stdout.push(data),
            ChannelMsg::ExtendedData { ref data, ext: 1 } => stderr.push(data),
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = Some(exit_status as i64);
            }
            ChannelMsg::ExitSignal { signal_name, .. } => {
                signal = Some(format!("{signal_name:?}"));
            }
            ChannelMsg::Close => break,
            _ => {}
        }
    }

    // A vanished connection mid-command surfaces as a closed channel without an
    // exit status. Treat it as a fatal transport error (never auto-retried).
    if !timed_out && exit_code.is_none() && signal.is_none() && handle.is_closed() {
        return Err(RunError::Fatal("连接在命令完成前中断".into()));
    }

    let (stdout, stdout_truncated) = stdout.into_string();
    let (stderr, stderr_truncated) = stderr.into_string();
    Ok(ExecOutcome {
        stdout,
        stderr,
        exit_code,
        signal,
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        stdout_truncated,
        stderr_truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_host() -> HostRow {
        HostRow {
            id: "h1".into(),
            environment_id: "e1".into(),
            environment_name: "dev".into(),
            name: "web-1".into(),
            host: "10.0.0.8".into(),
            port: 22,
            username: "deploy".into(),
            auth_type: "password".into(),
            password_enc: Some("enc-pw".into()),
            private_key_enc: None,
            passphrase_enc: None,
            host_key_policy: "accept_new".into(),
            host_key_fingerprint: Some("SHA256:abc".into()),
            keepalive_interval_secs: 15,
            keepalive_max_missed: 3,
            connect_timeout_secs: 10,
            max_sessions: 4,
            auto_connect: true,
            enabled: true,
            description: Some("primary".into()),
            created_at: "2026-01-01T00:00:00.000Z".into(),
            updated_at: "2026-01-01T00:00:00.000Z".into(),
        }
    }

    #[test]
    fn metadata_changes_do_not_require_reconnect() {
        let old = sample_host();
        let mut new = old.clone();
        new.name = "web-renamed".into();
        new.description = Some("updated".into());
        new.max_sessions = 8;
        new.keepalive_interval_secs = 30;
        new.keepalive_max_missed = 5;
        new.connect_timeout_secs = 20;
        new.auto_connect = false;
        new.enabled = false;
        new.updated_at = "2026-01-02T00:00:00.000Z".into();
        assert!(!host_connection_changed(&old, &new));
    }

    #[test]
    fn connection_field_changes_require_reconnect() {
        let old = sample_host();
        for mutate in [
            (|h: &mut HostRow| h.host = "10.0.0.9".into()) as fn(&mut HostRow),
            |h: &mut HostRow| h.port = 2222,
            |h: &mut HostRow| h.username = "root".into(),
            |h: &mut HostRow| h.auth_type = "private_key".into(),
            |h: &mut HostRow| h.password_enc = Some("enc-new".into()),
            |h: &mut HostRow| h.private_key_enc = Some("enc-key".into()),
            |h: &mut HostRow| h.passphrase_enc = Some("enc-pp".into()),
            |h: &mut HostRow| h.host_key_policy = "strict".into(),
            |h: &mut HostRow| h.host_key_fingerprint = None,
        ] {
            let mut new = old.clone();
            mutate(&mut new);
            assert!(host_connection_changed(&old, &new));
        }
    }

    #[tokio::test]
    async fn test_host_uses_existing_connection_only() {
        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().join("gateway");
        std::fs::create_dir_all(&data_dir).unwrap();
        let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
        let db = Db::open(&data_dir.join("gateway.db")).unwrap();
        let host = sample_host();
        let manager = SshManager::new(db, crypto);

        // Not connected: fail without opening a temporary connection.
        let err = manager.test_host(&host, "admin", None).await.unwrap_err();
        assert_eq!(err.kind, SshErrorKind::Connection);
        assert!(err.message.contains("未连接"));
        assert!(manager
            .connections
            .read()
            .get(&host.id)
            .map(|c| c.live_handle().is_none())
            .unwrap_or(true));

        // Disabled host: rejected up front.
        let mut disabled = sample_host();
        disabled.enabled = false;
        let err = manager
            .test_host(&disabled, "admin", None)
            .await
            .unwrap_err();
        assert_eq!(err.kind, SshErrorKind::Disabled);
    }

    #[tokio::test]
    async fn manual_disconnect_stays_paused_until_explicit_connect() {
        let dir = tempfile::TempDir::new().unwrap();
        let data_dir = dir.path().join("gateway");
        std::fs::create_dir_all(&data_dir).unwrap();
        let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
        let db = Db::open(&data_dir.join("gateway.db")).unwrap();
        let env = db.create_environment("dev", None).unwrap();
        let mut host = sample_host();
        host.environment_id = env.id.clone();
        db.insert_host(&host).unwrap();
        let manager = SshManager::new(db.clone(), crypto);
        let conn = manager.entry(&host.id, host.max_sessions);

        manager
            .disconnect_host(&host.id, "admin", None)
            .await
            .unwrap();
        assert!(conn.manual_disconnect.load(Ordering::SeqCst));
        assert_eq!(manager.runtime(&host).state, "disconnected");

        // Saving connection settings while paused must not auto-reconnect.
        let mut edited = host.clone();
        edited.host = "10.0.0.9".into();
        assert!(manager.on_host_updated(&host, &edited, "admin").await);
        assert!(conn.manual_disconnect.load(Ordering::SeqCst));
        assert!(!conn.desired.load(Ordering::SeqCst));
        assert_eq!(manager.runtime(&edited).state, "disconnected");

        // On-demand tool execution must not silently revive the connection.
        let req = ExecRequest {
            command: "echo ok".into(),
            timeout_secs: 5,
            max_output_bytes: 1024,
        };
        let err = manager
            .execute(&edited, &req, "mcp", None)
            .await
            .unwrap_err();
        assert!(err.message.contains("手动断开"));
        assert!(conn.live_handle().is_none());
        manager.shutdown().await;
    }
}

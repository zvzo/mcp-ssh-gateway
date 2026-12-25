//! Per-datasource LAN direct-connect TCP listener and protocol dispatcher.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

use crate::audit::AuditEvent;
use crate::models::{DataSourceLanRuntime, DataSourceRow, DbAccessMode, DbLanIpMode, DbType};
use crate::netaccess::{self, IpDenyReason, LanIpMode};

use super::mysql_wire::{serve_mysql_client, MySqlLanAuthConfig};
use super::pg_wire::{serve_pg_client, PgLanAuthConfig};
use super::redis_wire::{serve_redis_client, RedisLanAuthConfig};
use super::DbSourceManager;

const MAX_LAN_CLIENTS_PER_SOURCE: u32 = 64;

static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

pub(super) struct LanSlot {
    port: Mutex<u16>,
    active: Mutex<bool>,
    bind: Mutex<Option<String>>,
    error: Mutex<Option<String>>,
    active_clients: Arc<AtomicU32>,
    total_connections: Arc<AtomicU64>,
    task: AsyncMutex<Option<JoinHandle<()>>>,
}

impl LanSlot {
    pub fn new() -> Self {
        Self {
            port: Mutex::new(0),
            active: Mutex::new(false),
            bind: Mutex::new(None),
            error: Mutex::new(None),
            active_clients: Arc::new(AtomicU32::new(0)),
            total_connections: Arc::new(AtomicU64::new(0)),
            task: AsyncMutex::new(None),
        }
    }

    pub fn view(&self, row: &DataSourceRow) -> DataSourceLanRuntime {
        let active = *self.active.lock();
        let port = if active {
            *self.port.lock()
        } else {
            row.lan_port
        };
        let addresses = if active && port > 0 {
            netaccess::local_ipv4_addresses()
                .into_iter()
                .map(|a| format!("{}:{port}", a.ip))
                .collect()
        } else {
            Vec::new()
        };
        DataSourceLanRuntime {
            active,
            bind: self.bind.lock().clone(),
            active_clients: self.active_clients.load(Ordering::SeqCst),
            total_connections: self.total_connections.load(Ordering::SeqCst),
            error: self.error.lock().clone(),
            addresses,
        }
    }

    pub async fn stop(&self) {
        if let Some(task) = self.task.lock().await.take() {
            task.abort();
            let _ = task.await;
        }
        *self.port.lock() = 0;
        *self.active.lock() = false;
        *self.bind.lock() = None;
        *self.error.lock() = None;
    }
}

fn check_datasource_lan_ip(
    mgr: &DbSourceManager,
    row: &DataSourceRow,
    ip: IpAddr,
) -> Result<(), IpDenyReason> {
    let ip = netaccess::canonical_ip(ip);
    if ip.is_loopback() {
        return Ok(());
    }
    let global_blacklist = mgr.db.lan_blacklist();
    if netaccess::ip_in_rules(&global_blacklist, ip) {
        return Err(IpDenyReason::Blacklisted);
    }
    match row.lan_ip_mode() {
        DbLanIpMode::Inherit => {
            let mode = LanIpMode::from_setting(Some(&mgr.db.lan_ip_mode_raw()));
            let whitelist = mgr.db.lan_whitelist();
            netaccess::check_ip_policy(mode, &whitelist, &global_blacklist, ip)
        }
        DbLanIpMode::All | DbLanIpMode::Blacklist => Ok(()),
        DbLanIpMode::Whitelist => {
            if netaccess::ip_in_rules(&row.lan_whitelist, ip) {
                Ok(())
            } else {
                Err(IpDenyReason::WhitelistMiss)
            }
        }
    }
}

fn gateway_audit(
    mgr: &DbSourceManager,
    row: &DataSourceRow,
    category: &str,
    action: &str,
    level: &str,
    status: &str,
    actor: &str,
    source_ip: Option<&str>,
    detail: serde_json::Value,
) {
    let ev = AuditEvent::new(category, action, actor)
        .level(level)
        .status(status)
        .source_ip(source_ip.map(str::to_string))
        .datasource(
            &row.id,
            &row.name,
            &row.environment_id,
            &row.environment_name,
        )
        .detail(detail);
    if let Err(e) = mgr.db.insert_audit(&ev) {
        tracing::error!("failed to write DB gateway audit: {e}");
    }
}

impl DbSourceManager {
    /// Evaluate the effective LAN read-only mode from the latest persisted
    /// datasource configuration. Called per client statement so switching the
    /// datasource `mode` or LAN access mode to read-only applies immediately to
    /// already-open LAN connections without reconnecting.
    pub(super) fn lan_effective_read_only(&self, source_id: &str) -> Result<bool, String> {
        let row = self
            .db
            .get_datasource(source_id)
            .map_err(|e| format!("读取数据源配置失败：{e}"))?
            .ok_or_else(|| "数据源不存在或已被删除".to_string())?;
        if !row.enabled || !row.lan_enabled {
            return Err("数据源或局域网网关已停用".into());
        }
        Ok(row.mode() == DbAccessMode::Readonly
            || row.lan_access_mode() == DbAccessMode::Readonly)
    }

    pub fn lan_runtime(&self, row: &DataSourceRow) -> DataSourceLanRuntime {
        if let Some(conn) = self.entries.read().get(&row.id) {
            return conn.lan.view(row);
        }
        DataSourceLanRuntime::default()
    }

    pub async fn reconcile_all_lan_listeners(self: &Arc<Self>) {
        let rows = match self.db.list_datasources() {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("failed to list datasources for LAN proxy startup: {e}");
                return;
            }
        };
        for row in rows {
            if row.enabled && row.lan_enabled && row.lan_port > 0 {
                if let Err(e) = self.reconcile_lan_listener(&row).await {
                    tracing::warn!(
                        datasource = %row.name,
                        port = row.lan_port,
                        "failed to start DB LAN gateway listener: {e}"
                    );
                }
            }
        }
    }

    pub async fn reconcile_lan_listener(
        self: &Arc<Self>,
        row: &DataSourceRow,
    ) -> Result<DataSourceLanRuntime, String> {
        let conn = self.entry(&row.id);
        let should_run =
            row.enabled && row.lan_enabled && row.lan_port > 0 && row.db_type().supports_lan_gateway();

        let mut task_guard = conn.lan.task.lock().await;
        if let Some(t) = task_guard.as_ref() {
            if t.is_finished() {
                task_guard.take();
            }
        }

        if !should_run {
            let was_active = *conn.lan.active.lock();
            if let Some(t) = task_guard.take() {
                t.abort();
                let _ = t.await;
            }
            *conn.lan.port.lock() = 0;
            *conn.lan.active.lock() = false;
            *conn.lan.bind.lock() = None;
            *conn.lan.error.lock() = None;
            if was_active {
                gateway_audit(
                    self,
                    row,
                    "db",
                    "db_gateway.stopped",
                    "info",
                    "success",
                    "system",
                    None,
                    json!({ "message": "数据库局域网网关监听已停止" }),
                );
            }
            return Ok(conn.lan.view(row));
        }

        if task_guard.is_some()
            && *conn.lan.active.lock()
            && *conn.lan.port.lock() == row.lan_port
        {
            return Ok(conn.lan.view(row));
        }

        if let Some(t) = task_guard.take() {
            t.abort();
            let _ = t.await;
        }

        let addr = SocketAddr::from(([0, 0, 0, 0], row.lan_port));
        let listener = match TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) => {
                let msg = format!(
                    "无法在 {addr} 上监听数据库局域网网关：{e}（端口可能已被占用）"
                );
                *conn.lan.port.lock() = 0;
                *conn.lan.active.lock() = false;
                *conn.lan.bind.lock() = None;
                *conn.lan.error.lock() = Some(msg.clone());
                return Err(msg);
            }
        };

        let actual = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| addr.to_string());
        *conn.lan.port.lock() = row.lan_port;
        *conn.lan.active.lock() = true;
        *conn.lan.bind.lock() = Some(actual.clone());
        *conn.lan.error.lock() = None;

        let mgr = Arc::clone(self);
        let source_id = row.id.clone();
        let conn_clone = Arc::clone(&conn);
        let actual_log = actual.clone();
        let db_type_label = row.db_type.clone();
        let ds_name = row.name.clone();

        let task = tokio::spawn(async move {
            tracing::info!(
                datasource = %ds_name,
                db_type = %db_type_label,
                bind = %actual_log,
                "DB LAN gateway listener started"
            );
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::error!(datasource = %ds_name, "DB LAN accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                if mgr.shutdown.load(Ordering::SeqCst)
                    || conn_clone.removed.load(Ordering::SeqCst)
                {
                    break;
                }

                let mgr_c = Arc::clone(&mgr);
                let conn_c = Arc::clone(&conn_clone);
                let sid = source_id.clone();
                tokio::spawn(async move {
                    let peer_ip = netaccess::canonical_ip(peer.ip());
                    let peer_str = peer_ip.to_string();
                    let Ok(Some(fresh_row)) = mgr_c.db.get_datasource(&sid) else {
                        return;
                    };
                    if !fresh_row.enabled || !fresh_row.lan_enabled {
                        return;
                    }
                    if let Err(reason) = check_datasource_lan_ip(&mgr_c, &fresh_row, peer_ip) {
                        gateway_audit(
                            &mgr_c,
                            &fresh_row,
                            "security",
                            "db_gateway.ip_blocked",
                            "warn",
                            "denied",
                            "lan_client",
                            Some(&peer_str),
                            json!({
                                "ip": peer_str,
                                "port": fresh_row.lan_port,
                                "reason": reason.as_str(),
                                "message": reason.message(),
                            }),
                        );
                        return;
                    }

                    let prev = conn_c.lan.active_clients.fetch_add(1, Ordering::SeqCst);
                    if prev >= MAX_LAN_CLIENTS_PER_SOURCE {
                        conn_c.lan.active_clients.fetch_sub(1, Ordering::SeqCst);
                        tracing::warn!(
                            datasource = %fresh_row.name,
                            peer = %peer_str,
                            "DB LAN max concurrent clients reached"
                        );
                        return;
                    }
                    conn_c.lan.total_connections.fetch_add(1, Ordering::SeqCst);

                    let lan_password = fresh_row
                        .lan_password_enc
                        .as_deref()
                        .and_then(|enc| mgr_c.crypto.decrypt(enc).ok())
                        .unwrap_or_default();
                    let wait_timeout =
                        Duration::from_secs(fresh_row.timeout_seconds.clamp(5, 120) as u64);
                    let lan_read_only = fresh_row.mode() == DbAccessMode::Readonly
                        || fresh_row.lan_access_mode() == DbAccessMode::Readonly;
                    let client_id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
                    let manager = Arc::clone(&mgr_c);
                    let source_row = fresh_row.clone();

                    gateway_audit(
                        &mgr_c,
                        &fresh_row,
                        "db",
                        "db_gateway.client_connected",
                        "info",
                        "success",
                        "lan_client",
                        Some(&peer_str),
                        json!({
                            "client_id": client_id,
                            "port": fresh_row.lan_port,
                            "db_type": fresh_row.db_type,
                            "read_only": lan_read_only,
                        }),
                    );

                    let res = match fresh_row.db_type() {
                        DbType::Postgres => {
                            serve_pg_client(
                                stream,
                                PgLanAuthConfig {
                                    manager,
                                    row: source_row,
                                    lan_username: fresh_row.lan_username.clone(),
                                    lan_password,
                                    wait_timeout,
                                },
                                client_id,
                            )
                            .await
                        }
                        DbType::MySql => {
                            serve_mysql_client(
                                stream,
                                MySqlLanAuthConfig {
                                    manager,
                                    row: source_row,
                                    lan_username: fresh_row.lan_username.clone(),
                                    lan_password,
                                    wait_timeout,
                                },
                                client_id,
                            )
                            .await
                        }
                        DbType::Redis => {
                            serve_redis_client(
                                stream,
                                RedisLanAuthConfig {
                                    manager,
                                    row: source_row,
                                    lan_username: fresh_row.lan_username.clone(),
                                    lan_password,
                                    wait_timeout,
                                },
                            )
                            .await
                        }
                        _ => Err("不支持的数据库类型".into()),
                    };

                    conn_c.lan.active_clients.fetch_sub(1, Ordering::SeqCst);

                    if let Err(err) = res {
                        if err.starts_with("auth_failed:") {
                            gateway_audit(
                                &mgr_c,
                                &fresh_row,
                                "security",
                                "db_gateway.client_auth_failed",
                                "warn",
                                "denied",
                                "lan_client",
                                Some(&peer_str),
                                json!({
                                    "client_id": client_id,
                                    "port": fresh_row.lan_port,
                                    "detail": err,
                                    "message": "局域网数据库网关认证失败",
                                }),
                            );
                        } else {
                            tracing::debug!(
                                datasource = %fresh_row.name,
                                client_id,
                                peer = %peer_str,
                                "DB LAN client ended: {err}"
                            );
                        }
                    }
                });
            }
        });

        *task_guard = Some(task);
        gateway_audit(
            self,
            row,
            "db",
            "db_gateway.started",
            "info",
            "success",
            "system",
            None,
            json!({
                "bind": actual,
                "port": row.lan_port,
                "db_type": row.db_type,
                "access_mode": row.lan_access_mode,
                "ip_mode": row.lan_ip_mode,
                "pool_size": row.lan_pool_size,
            }),
        );
        Ok(conn.lan.view(row))
    }
}

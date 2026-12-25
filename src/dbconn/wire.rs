//! Shared wire-protocol transport, TLS helper and persistent upstream session
//! pool for database keepalive, MCP SQL tools and the LAN direct-connect gateway.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex as SyncMutex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::{timeout, Instant};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::models::{DataSourceRow, DbType};

use super::mysql_wire::MySqlWireSession;
use super::pg_wire::PgWireSession;
use super::redis_wire::RedisWireSession;

/// Plain TCP or TLS-upgraded upstream database stream.
pub enum MaybeTlsStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            MaybeTlsStream::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            MaybeTlsStream::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_flush(cx),
            MaybeTlsStream::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MaybeTlsStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            MaybeTlsStream::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug)]
struct PreferTlsNoVerify;

impl ServerCertVerifier for PreferTlsNoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// `ring` is the only crypto provider enabled in `Cargo.toml`; its deprecated
/// constructor remains the supported way to obtain the provider in rustls 0.23
/// with the `ring` feature alone.
#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Build a rustls connector matching `sslmode=prefer` semantics (encrypts
/// transport when supported by upstream, including self-signed certs).
pub fn permissive_tls_connector() -> TlsConnector {
    let provider = ring_provider();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PreferTlsNoVerify))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

pub fn server_name_for_host(host: &str) -> ServerName<'static> {
    if let Ok(ip) = host.trim().parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else if let Ok(dns) = ServerName::try_from(host.trim().to_string()) {
        dns
    } else {
        ServerName::try_from("localhost".to_string()).expect("valid fallback server name")
    }
}

/// Result of a simple SQL query executed over a persistent wire session.
#[derive(Debug, Clone)]
pub struct WireQueryData {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    pub truncated: bool,
}

/// Result of a write SQL statement executed over a persistent wire session.
#[derive(Debug, Clone)]
pub struct WireExecData {
    pub affected_rows: u64,
}

/// Persistent authenticated upstream session reused across keepalive pings,
/// MCP tools and LAN direct-connect clients.
pub enum WireSession {
    Postgres(PgWireSession),
    MySql(MySqlWireSession),
    Redis(RedisWireSession),
}

impl WireSession {
    pub async fn connect(row: &DataSourceRow, password: Option<&str>) -> Result<Self, String> {
        Self::connect_to(row, password, None).await
    }

    /// Connect an upstream persistent wire session, optionally targeting a
    /// database other than the datasource's default one.
    pub async fn connect_to(
        row: &DataSourceRow,
        password: Option<&str>,
        database: Option<&str>,
    ) -> Result<Self, String> {
        match row.db_type() {
            DbType::Postgres => Ok(Self::Postgres(
                PgWireSession::connect_to(row, password, database).await?,
            )),
            DbType::MySql => Ok(Self::MySql(
                MySqlWireSession::connect_to(row, password, database).await?,
            )),
            DbType::Redis => Ok(Self::Redis(
                RedisWireSession::connect_to(row, password, database).await?,
            )),
            other => Err(format!(
                "{} 不支持持久化线协议会话",
                other.label()
            )),
        }
    }

    pub async fn ping(&mut self, limit: Duration) -> Result<u32, String> {
        let started = Instant::now();
        timeout(limit, async {
            match self {
                Self::Postgres(s) => s.ping().await,
                Self::MySql(s) => s.ping().await,
                Self::Redis(s) => s.ping().await,
            }
        })
        .await
        .map_err(|_| "数据库探测超时".to_string())??;
        Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
    }

    #[allow(dead_code)]
    pub fn connected_database(&self) -> Option<&str> {
        match self {
            Self::Postgres(s) => Some(s.database()),
            Self::MySql(s) => s.database(),
            Self::Redis(_) => None,
        }
    }

    pub fn is_broken(&self) -> bool {
        match self {
            Self::Postgres(s) => s.is_broken(),
            Self::MySql(s) => s.is_broken(),
            Self::Redis(s) => s.is_broken(),
        }
    }

    /// Execute a simple SQL query over the already-authenticated upstream
    /// session so one-time credentials are never spent a second time.
    pub async fn query_simple(
        &mut self,
        sql: &str,
        max_rows: usize,
    ) -> Result<WireQueryData, String> {
        match self {
            Self::Postgres(s) => s.query_simple(sql, max_rows).await,
            Self::MySql(s) => s.query_simple(sql, max_rows).await,
            Self::Redis(_) => Err("Redis 不支持 SQL 查询".into()),
        }
    }

    /// Execute a simple SQL write statement over the kept-alive session.
    pub async fn execute_simple(&mut self, sql: &str) -> Result<WireExecData, String> {
        match self {
            Self::Postgres(s) => s.execute_simple(sql).await,
            Self::MySql(s) => s.execute_simple(sql).await,
            Self::Redis(_) => Err("Redis 不支持 SQL 写入".into()),
        }
    }
}

/// Pool of persistent upstream wire sessions.
///
/// Defaults to capacity 1 so one-time upstream credentials are never spent
/// twice while keepalive, MCP tools and LAN dev clients share the session.
pub struct WirePool {
    idle: AsyncMutex<VecDeque<WireSession>>,
    notify: Notify,
    live_count: AtomicUsize,
    generation: AtomicU64,
}

impl WirePool {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            idle: AsyncMutex::new(VecDeque::new()),
            notify: Notify::new(),
            live_count: AtomicUsize::new(0),
            generation: AtomicU64::new(1),
        })
    }

    pub fn live_count(&self) -> usize {
        self.live_count.load(Ordering::SeqCst)
    }

    #[allow(dead_code)]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Replace all idle sessions and bump generation (in-flight borrowers will
    /// discard old-generation sessions upon return).
    pub async fn clear(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let mut q = self.idle.lock().await;
        let drained = q.len();
        q.clear();
        if drained > 0 {
            self.live_count.fetch_sub(drained, Ordering::SeqCst);
        }
        self.notify.notify_waiters();
    }

    /// Push a freshly connected upstream session into the pool.
    pub async fn push_fresh(&self, session: WireSession) {
        let mut q = self.idle.lock().await;
        q.push_back(session);
        self.live_count.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// Try to acquire an idle session immediately without waiting.
    pub async fn try_acquire(self: &Arc<Self>) -> Option<PooledWire> {
        let gen = self.generation.load(Ordering::SeqCst);
        let mut q = self.idle.lock().await;
        q.pop_front().map(|session| PooledWire {
            pool: Arc::clone(self),
            session: Some(session),
            generation: gen,
        })
    }

    /// Acquire a session from the pool, waiting up to `wait_limit` if all live
    /// sessions are currently busy serving another query or transaction.
    pub async fn acquire(self: &Arc<Self>, wait_limit: Duration) -> Result<PooledWire, String> {
        let deadline = Instant::now() + wait_limit;
        loop {
            let gen = self.generation.load(Ordering::SeqCst);
            {
                let mut q = self.idle.lock().await;
                if let Some(session) = q.pop_front() {
                    return Ok(PooledWire {
                        pool: Arc::clone(self),
                        session: Some(session),
                        generation: gen,
                    });
                }
            }
            if self.live_count.load(Ordering::SeqCst) == 0 {
                return Err("上游数据库当前未建立持久化连接，请等待保活连接就绪或手动重连".into());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("等待可用上游数据库连接超时（连接池正忙）".into());
            }
            let step = (deadline - now).min(Duration::from_millis(200));
            tokio::select! {
                _ = self.notify.notified() => {}
                _ = tokio::time::sleep(step) => {}
            }
        }
    }

    async fn return_session(&self, session: WireSession, borrowed_gen: u64) {
        if self.generation.load(Ordering::SeqCst) != borrowed_gen {
            self.live_count.fetch_sub(1, Ordering::SeqCst);
            self.notify.notify_waiters();
            return;
        }
        let mut q = self.idle.lock().await;
        q.push_back(session);
        self.notify.notify_waiters();
    }

    fn discard_session(&self) {
        // Guard against underflow if cleared concurrently; live_count was incremented
        // once per pushed session and decremented once per discard/drain.
        let mut cur = self.live_count.load(Ordering::SeqCst);
        while let Some(next) = cur.checked_sub(1) {
            match self.live_count.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.notify.notify_waiters();
    }
}

/// RAII handle for a borrowed `WireSession`.
///
/// Call [`PooledWire::return_clean`] after the protocol stream is back at an
/// idle message boundary; otherwise dropping the guard discards the potentially
/// desynchronized stream so the supervisor can reconnect cleanly.
pub struct PooledWire {
    pool: Arc<WirePool>,
    session: Option<WireSession>,
    generation: u64,
}

impl PooledWire {
    pub fn as_mut(&mut self) -> &mut WireSession {
        self.session.as_mut().expect("session still present")
    }

    pub fn as_ref(&self) -> &WireSession {
        self.session.as_ref().expect("session still present")
    }

    pub async fn return_clean(mut self) {
        if let Some(session) = self.session.take() {
            self.pool.return_session(session, self.generation).await;
        }
    }

    pub fn discard(mut self) {
        if self.session.take().is_some() {
            self.pool.discard_session();
        }
    }
}

impl Drop for PooledWire {
    fn drop(&mut self) {
        if self.session.take().is_some() {
            self.pool.discard_session();
        }
    }
}

/// Per-datasource collection of persistent upstream session pools, keyed by
/// normalized database name. Each `(datasource, database)` pair owns its own
/// upstream connection(s), so switching databases never desynchronizes another
/// database's pooled session and each database only logs in once.
pub(super) struct WirePoolSet {
    pools: SyncMutex<HashMap<String, Arc<WirePool>>>,
}

impl WirePoolSet {
    pub fn new() -> Self {
        Self {
            pools: SyncMutex::new(HashMap::new()),
        }
    }

    pub fn get(&self, database: &str) -> Option<Arc<WirePool>> {
        self.pools.lock().get(database).cloned()
    }

    pub fn get_or_create(&self, database: &str) -> Arc<WirePool> {
        self.pools
            .lock()
            .entry(database.to_string())
            .or_insert_with(WirePool::new)
            .clone()
    }

    pub fn live_count(&self) -> usize {
        self.pools
            .lock()
            .values()
            .map(|p| p.live_count())
            .sum()
    }

    pub fn keys(&self) -> Vec<String> {
        self.pools.lock().keys().cloned().collect()
    }

    pub async fn remove(&self, database: &str) -> Option<Arc<WirePool>> {
        let pool = self.pools.lock().remove(database);
        if let Some(p) = &pool {
            p.clear().await;
        }
        pool
    }

    /// Invalidate all databases (bumping every pool generation so in-flight
    /// borrowers discard their sessions) and forget the pool entries.
    pub async fn clear(&self) {
        let pools: Vec<Arc<WirePool>> = self.pools.lock().drain().map(|(_, p)| p).collect();
        for p in pools {
            p.clear().await;
        }
    }
}

impl Default for WirePoolSet {
    fn default() -> Self {
        Self::new()
    }
}

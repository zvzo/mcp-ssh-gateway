//! PostgreSQL v3 wire-protocol client, persistent session and LAN proxy.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::crypto::constant_time_eq;
use crate::models::DataSourceRow;

use super::lan_guard::check_lan_readonly_sql;
use super::wire::{
    permissive_tls_connector, server_name_for_host, MaybeTlsStream, PooledWire, WireExecData,
    WireQueryData, WireSession,
};

type HmacSha256 = Hmac<Sha256>;

pub struct PgWireSession {
    stream: MaybeTlsStream,
    database: String,
    parameter_statuses: Vec<Vec<u8>>,
    backend_key: Option<Vec<u8>>,
    session_read_only: bool,
    broken: bool,
}

impl PgWireSession {
    pub fn database(&self) -> &str {
        &self.database
    }

    pub fn is_broken(&self) -> bool {
        self.broken
    }

    #[allow(dead_code)]
    pub async fn connect(row: &DataSourceRow, password: Option<&str>) -> Result<Self, String> {
        Self::connect_to(row, password, None).await
    }

    pub async fn connect_to(
        row: &DataSourceRow,
        password: Option<&str>,
        database_override: Option<&str>,
    ) -> Result<Self, String> {
        let connect_secs = row.connect_timeout_secs.clamp(1, 60) as u64;
        let t = Duration::from_secs(connect_secs);
        let database = database_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if row.database_name.trim().is_empty() {
                    "postgres".to_string()
                } else {
                    row.database_name.trim().to_string()
                }
            });

        let addr = format!("{}:{}", row.host, row.port);
        let mut tcp = timeout(t, TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("连接 PostgreSQL 超时（{connect_secs} 秒）"))?
            .map_err(|e| format!("连接 PostgreSQL 失败：{e}"))?;
        let _ = tcp.set_nodelay(true);

        // Negotiate TLS (SslMode::Prefer).
        let ssl_req: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
        timeout(t, tcp.write_all(&ssl_req))
            .await
            .map_err(|_| "PostgreSQL SSL 握手超时".to_string())?
            .map_err(|e| format!("PostgreSQL SSL 握手失败：{e}"))?;
        let mut resp = [0u8; 1];
        timeout(t, tcp.read_exact(&mut resp))
            .await
            .map_err(|_| "PostgreSQL SSL 握手超时".to_string())?
            .map_err(|e| format!("PostgreSQL SSL 握手失败：{e}"))?;

        let mut stream = if resp[0] == b'S' {
            let connector = permissive_tls_connector();
            let sni = server_name_for_host(&row.host);
            let tls = timeout(t, connector.connect(sni, tcp))
                .await
                .map_err(|_| "PostgreSQL TLS 握手超时".to_string())?
                .map_err(|e| format!("PostgreSQL TLS 握手失败：{e}"))?;
            MaybeTlsStream::Tls(Box::new(tls))
        } else if resp[0] == b'N' {
            MaybeTlsStream::Plain(tcp)
        } else {
            return Err(format!("PostgreSQL SSL 响应异常：0x{:02x}", resp[0]));
        };

        // StartupMessage.
        let mut params = Vec::new();
        params.extend_from_slice(b"user\0");
        params.extend_from_slice(row.username.as_bytes());
        params.push(0);
        params.extend_from_slice(b"database\0");
        params.extend_from_slice(database.as_bytes());
        params.push(0);
        params.extend_from_slice(b"application_name\0ssh-mcp-gateway\0");
        params.extend_from_slice(b"client_encoding\0UTF8\0\0");
        let startup_len = (8 + params.len()) as u32;
        let mut startup = Vec::with_capacity(startup_len as usize);
        startup.extend_from_slice(&startup_len.to_be_bytes());
        startup.extend_from_slice(&196608u32.to_be_bytes());
        startup.extend_from_slice(&params);

        timeout(t, async {
            stream.write_all(&startup).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| "PostgreSQL 启动超时".to_string())?
        .map_err(|e| format!("PostgreSQL 启动失败：{e}"))?;

        let mut parameter_statuses = Vec::new();
        let mut backend_key = None;
        let mut scram_state: Option<(String, String)> = None; // (client_first_bare, client_nonce)
        let mut scram_server_sig: Option<Vec<u8>> = None;

        loop {
            let (tag, body) = timeout(t, read_pg_frame(&mut stream))
                .await
                .map_err(|_| "PostgreSQL 认证超时".to_string())?
                .map_err(|e| format!("PostgreSQL 认证失败：{e}"))?;
            match tag {
                b'R' => {
                    if body.len() < 4 {
                        return Err("PostgreSQL 认证报文格式错误".into());
                    }
                    let code = i32::from_be_bytes(body[0..4].try_into().unwrap());
                    match code {
                        0 => {} // AuthenticationOk
                        3 => {
                            let pw = password.unwrap_or("");
                            let mut payload = Vec::with_capacity(pw.len() + 1);
                            payload.extend_from_slice(pw.as_bytes());
                            payload.push(0);
                            write_pg_frame(&mut stream, b'p', &payload)
                                .await
                                .map_err(|e| format!("发送 PostgreSQL 密码失败：{e}"))?;
                        }
                        5 => {
                            if body.len() < 8 {
                                return Err("PostgreSQL MD5 盐值长度不足".into());
                            }
                            let pw = password.unwrap_or("");
                            let inner =
                                format!("{:x}", md5::compute(format!("{pw}{}", row.username)));
                            let mut outer_in = Vec::with_capacity(inner.len() + 4);
                            outer_in.extend_from_slice(inner.as_bytes());
                            outer_in.extend_from_slice(&body[4..8]);
                            let digest = format!("md5{:x}", md5::compute(&outer_in));
                            let mut payload = Vec::with_capacity(digest.len() + 1);
                            payload.extend_from_slice(digest.as_bytes());
                            payload.push(0);
                            write_pg_frame(&mut stream, b'p', &payload)
                                .await
                                .map_err(|e| format!("发送 PostgreSQL MD5 认证失败：{e}"))?;
                        }
                        10 => {
                            let mechs = parse_cstrings(&body[4..]);
                            if !mechs.iter().any(|m| m == "SCRAM-SHA-256") {
                                return Err(format!(
                                    "PostgreSQL 要求不支持的 SASL 认证方式：{}",
                                    mechs.join(", ")
                                ));
                            }
                            let mut nonce_raw = [0u8; 18];
                            rand::rngs::OsRng.fill_bytes(&mut nonce_raw);
                            let client_nonce = STANDARD.encode(nonce_raw);
                            let client_first_bare = format!("n=,r={client_nonce}");
                            let client_first = format!("n,,{client_first_bare}");
                            let mut payload = Vec::new();
                            payload.extend_from_slice(b"SCRAM-SHA-256\0");
                            payload.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
                            payload.extend_from_slice(client_first.as_bytes());
                            write_pg_frame(&mut stream, b'p', &payload)
                                .await
                                .map_err(|e| format!("发送 SCRAM 握手失败：{e}"))?;
                            scram_state = Some((client_first_bare, client_nonce));
                        }
                        11 => {
                            let (client_first_bare, client_nonce) = scram_state
                                .take()
                                .ok_or_else(|| "收到意外的 SCRAM-SHA-256 继续报文".to_string())?;
                            let server_first = std::str::from_utf8(&body[4..])
                                .map_err(|_| "SCRAM server-first 非法 UTF-8".to_string())?;
                            let pw = password.unwrap_or("");
                            let (client_final, expected_sig) =
                                scram_sha256_finish(&client_first_bare, &client_nonce, server_first, pw)?;
                            scram_server_sig = Some(expected_sig);
                            write_pg_frame(&mut stream, b'p', client_final.as_bytes())
                                .await
                                .map_err(|e| format!("发送 SCRAM 响应失败：{e}"))?;
                        }
                        12 => {
                            let server_final = std::str::from_utf8(&body[4..])
                                .map_err(|_| "SCRAM server-final 非法 UTF-8".to_string())?;
                            if let Some(expected) = scram_server_sig.take() {
                                let verified = server_final
                                    .split(',')
                                    .find_map(|p| p.strip_prefix("v="))
                                    .and_then(|v| STANDARD.decode(v).ok())
                                    .map(|got| got == expected)
                                    .unwrap_or(false);
                                if !verified {
                                    return Err("PostgreSQL SCRAM 服务端签名校验失败".into());
                                }
                            }
                        }
                        other => {
                            return Err(format!("不支持的 PostgreSQL 认证方式（code={other}）"));
                        }
                    }
                }
                b'S' => {
                    parameter_statuses.push(encode_pg_frame(b'S', &body));
                }
                b'K' => {
                    backend_key = Some(encode_pg_frame(b'K', &body));
                }
                b'N' => {} // NoticeResponse
                b'Z' => break,
                b'E' => {
                    let msg = parse_pg_error(&body);
                    return Err(format!("连接 PostgreSQL 失败：{msg}"));
                }
                _ => {}
            }
        }

        let mut sess = Self {
            stream,
            database,
            parameter_statuses,
            backend_key,
            session_read_only: false,
            broken: false,
        };
        timeout(t, sess.ping())
            .await
            .map_err(|_| "PostgreSQL 探测超时".to_string())?
            .map_err(|e| format!("PostgreSQL 探测失败：{e}"))?;
        Ok(sess)
    }

    pub async fn ping(&mut self) -> Result<(), String> {
        self.set_session_read_only(false).await?;
        let mut payload = Vec::from(&b"SELECT 1\0"[..]);
        if let Err(e) = write_pg_frame(&mut self.stream, b'Q', &payload).await {
            self.broken = true;
            return Err(e);
        }
        payload.clear();
        let mut err_msg: Option<String> = None;
        loop {
            let (tag, body) = match read_pg_frame(&mut self.stream).await {
                Ok(f) => f,
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            };
            match tag {
                b'E' => err_msg = Some(parse_pg_error(&body)),
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(msg) = err_msg {
            return Err(msg);
        }
        Ok(())
    }

    pub async fn set_session_read_only(&mut self, read_only: bool) -> Result<(), String> {
        if self.session_read_only == read_only {
            return Ok(());
        }
        let sql = if read_only {
            "SET default_transaction_read_only = on\0"
        } else {
            "SET default_transaction_read_only = off\0"
        };
        if let Err(e) = write_pg_frame(&mut self.stream, b'Q', sql.as_bytes()).await {
            self.broken = true;
            return Err(e);
        }
        let mut err_msg: Option<String> = None;
        loop {
            let (tag, body) = match read_pg_frame(&mut self.stream).await {
                Ok(f) => f,
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            };
            match tag {
                b'E' => err_msg = Some(parse_pg_error(&body)),
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(msg) = err_msg {
            return Err(msg);
        }
        self.session_read_only = read_only;
        Ok(())
    }

    /// Execute a simple query (`Query` 'Q') over the persistent wire stream.
    pub async fn query_simple(
        &mut self,
        sql: &str,
        max_rows: usize,
    ) -> Result<WireQueryData, String> {
        self.set_session_read_only(false).await?;
        let mut payload = Vec::with_capacity(sql.len() + 1);
        payload.extend_from_slice(sql.as_bytes());
        payload.push(0);
        if let Err(e) = write_pg_frame(&mut self.stream, b'Q', &payload).await {
            self.broken = true;
            return Err(e);
        }
        self.read_query_result(max_rows).await
    }

    /// Execute a parameterized query using Extended Query (`Parse`/`Bind`/`Execute`/`Sync`).
    #[allow(dead_code)]
    pub async fn query_params(
        &mut self,
        sql: &str,
        params: &[&str],
        max_rows: usize,
    ) -> Result<WireQueryData, String> {
        self.set_session_read_only(false).await?;
        let mut parse_buf = Vec::new();
        parse_buf.push(0); // unnamed stmt
        parse_buf.extend_from_slice(sql.as_bytes());
        parse_buf.push(0);
        parse_buf.extend_from_slice(&0i16.to_be_bytes()); // let PG infer param types

        let mut bind_buf = Vec::new();
        bind_buf.push(0); // unnamed portal
        bind_buf.push(0); // unnamed stmt
        bind_buf.extend_from_slice(&0i16.to_be_bytes()); // param format: all text
        bind_buf.extend_from_slice(&(params.len() as i16).to_be_bytes());
        for p in params {
            bind_buf.extend_from_slice(&(p.len() as i32).to_be_bytes());
            bind_buf.extend_from_slice(p.as_bytes());
        }
        bind_buf.extend_from_slice(&0i16.to_be_bytes()); // result format: all text

        let mut exec_buf = Vec::new();
        exec_buf.push(0); // unnamed portal
        exec_buf.extend_from_slice(&0i32.to_be_bytes()); // unlimited rows (enforced on read)

        let mut batch = Vec::new();
        batch.extend_from_slice(&encode_pg_frame(b'P', &parse_buf));
        batch.extend_from_slice(&encode_pg_frame(b'B', &bind_buf));
        batch.extend_from_slice(&encode_pg_frame(b'D', b"P\0"));
        batch.extend_from_slice(&encode_pg_frame(b'E', &exec_buf));
        batch.extend_from_slice(&encode_pg_frame(b'S', &[]));

        if let Err(e) = self.write_raw(&batch).await {
            self.broken = true;
            return Err(e);
        }
        self.read_query_result(max_rows).await
    }

    pub async fn execute_simple(&mut self, sql: &str) -> Result<WireExecData, String> {
        self.set_session_read_only(false).await?;
        let mut payload = Vec::with_capacity(sql.len() + 1);
        payload.extend_from_slice(sql.as_bytes());
        payload.push(0);
        if let Err(e) = write_pg_frame(&mut self.stream, b'Q', &payload).await {
            self.broken = true;
            return Err(e);
        }
        let mut affected: u64 = 0;
        let mut err_msg: Option<String> = None;
        loop {
            let (tag, body) = match read_pg_frame(&mut self.stream).await {
                Ok(f) => f,
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            };
            match tag {
                b'C' => {
                    if let Some(n) = parse_command_complete_rows(&body) {
                        affected = affected.saturating_add(n);
                    }
                }
                b'E' => {
                    if err_msg.is_none() {
                        err_msg = Some(parse_pg_error(&body));
                    }
                }
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(msg) = err_msg {
            return Err(msg);
        }
        Ok(WireExecData {
            affected_rows: affected,
        })
    }

    async fn read_query_result(&mut self, max_rows: usize) -> Result<WireQueryData, String> {
        let mut columns: Vec<String> = Vec::new();
        let mut col_oids: Vec<u32> = Vec::new();
        let mut rows: Vec<Vec<Value>> = Vec::new();
        let mut truncated = false;
        let mut err_msg: Option<String> = None;
        loop {
            let (tag, body) = match read_pg_frame(&mut self.stream).await {
                Ok(f) => f,
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            };
            match tag {
                b'T' => {
                    let (names, oids) = parse_row_description(&body);
                    columns = names;
                    col_oids = oids;
                }
                b'D' => {
                    if rows.len() >= max_rows {
                        truncated = true;
                    } else {
                        rows.push(parse_data_row(&body, &col_oids));
                    }
                }
                b'E' => {
                    if err_msg.is_none() {
                        err_msg = Some(parse_pg_error(&body));
                    }
                }
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(msg) = err_msg {
            return Err(msg);
        }
        Ok(WireQueryData {
            columns,
            rows,
            truncated,
        })
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .await
            .map_err(|e| format!("写入 PostgreSQL 报文失败：{e}"))?;
        self.stream
            .flush()
            .await
            .map_err(|e| format!("刷新 PostgreSQL 报文失败：{e}"))
    }

    async fn read_frame(&mut self) -> Result<(u8, Vec<u8>), String> {
        read_pg_frame(&mut self.stream).await
    }
}

// ---------------------------------------------------------------------------
// LAN Client Proxy for PostgreSQL
// ---------------------------------------------------------------------------

pub struct PgLanAuthConfig {
    pub manager: std::sync::Arc<super::DbSourceManager>,
    pub row: DataSourceRow,
    pub lan_username: String,
    pub lan_password: String,
    pub wait_timeout: Duration,
}

/// Serve one LAN PostgreSQL client connection, multiplexing queries and
/// pinning transactions onto the persistent upstream `WirePool` bound to the
/// client's requested database.
pub async fn serve_pg_client(
    mut client: TcpStream,
    cfg: PgLanAuthConfig,
    client_id: u64,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);

    // 1. Handle optional SSLRequest / GSSENCRequest, then read StartupMessage.
    let startup_body = loop {
        let mut len_buf = [0u8; 4];
        if let Err(e) = client.read_exact(&mut len_buf).await {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                return Ok(());
            }
            return Err(format!("读取客户端启动报文失败：{e}"));
        }
        let len = i32::from_be_bytes(len_buf);
        if !(8..=65536).contains(&len) {
            return Err("客户端启动报文长度不合法".into());
        }
        let mut body = vec![0u8; (len - 4) as usize];
        client
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("读取客户端启动报文失败：{e}"))?;
        let code = i32::from_be_bytes(body[0..4].try_into().unwrap());
        match code {
            80877103 | 80877104 => {
                // SSLRequest / GSSENCRequest -> decline TLS on LAN listener.
                client
                    .write_all(b"N")
                    .await
                    .map_err(|e| format!("回复 SSL 协商失败：{e}"))?;
                client.flush().await.ok();
            }
            80877102 => {
                // CancelRequest: close gracefully.
                return Ok(());
            }
            196608 => break body[4..].to_vec(),
            other => {
                let err = pg_error_frame("FATAL", "0A000", &format!("不支持的协议版本：{other}"));
                let _ = client.write_all(&err).await;
                return Err(format!("不支持的 PostgreSQL 启动协议：{other}"));
            }
        }
    };

    let startup_params = parse_startup_kv(&startup_body);
    let client_user = startup_params
        .iter()
        .find(|(k, _)| k == "user")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let client_db = startup_params
        .iter()
        .find(|(k, _)| k == "database")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");

    // 2. Authenticate client locally using independent LAN gateway credentials.
    let auth_req = encode_pg_frame(b'R', &3i32.to_be_bytes());
    client
        .write_all(&auth_req)
        .await
        .map_err(|e| format!("发送认证挑战失败：{e}"))?;
    client.flush().await.ok();

    let (pw_tag, pw_body) = read_pg_frame(&mut client).await?;
    if pw_tag != b'p' {
        return Err("客户端未发送密码报文".into());
    }
    let client_pw = std::str::from_utf8(pw_body.strip_suffix(&[0]).unwrap_or(&pw_body))
        .map_err(|_| "客户端密码非有效 UTF-8".to_string())?;

    let user_ok = cfg.lan_username.is_empty() || client_user == cfg.lan_username;
    let pw_ok = !cfg.lan_password.is_empty() && constant_time_eq(client_pw, &cfg.lan_password);
    if !user_ok || !pw_ok {
        let err = pg_error_frame(
            "FATAL",
            "28P01",
            "局域网数据库网关认证失败：用户名或连接密码错误",
        );
        let _ = client.write_all(&err).await;
        let _ = client.shutdown().await;
        return Err(format!("auth_failed:user={client_user}"));
    }

    // 3. Resolve and authorize the requested database, then borrow the
    // persistent upstream pool bound to that exact database.
    let requested_db = if client_db.is_empty() {
        None
    } else {
        Some(client_db)
    };
    if let Err(msg) = cfg.row.resolve_database(requested_db) {
        let err = pg_error_frame("FATAL", "3D000", &msg);
        let _ = client.write_all(&err).await;
        let _ = client.shutdown().await;
        return Err(msg);
    }
    let pool = match cfg
        .manager
        .wire_pool_for_database(&cfg.row, requested_db)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            let msg = e.message;
            let err = pg_error_frame("FATAL", "08006", &msg);
            let _ = client.write_all(&err).await;
            let _ = client.shutdown().await;
            return Err(msg);
        }
    };

    let (param_frames, backend_key) = {
        let guard = match pool.acquire(cfg.wait_timeout).await {
            Ok(g) => g,
            Err(e) => {
                let err = pg_error_frame("FATAL", "08006", &e);
                let _ = client.write_all(&err).await;
                let _ = client.shutdown().await;
                return Err(e);
            }
        };
        let WireSession::Postgres(pg) = guard.as_ref() else {
            let msg = "内部错误：连接类型不匹配".to_string();
            let err = pg_error_frame("FATAL", "08006", &msg);
            let _ = client.write_all(&err).await;
            let _ = client.shutdown().await;
            return Err(msg);
        };
        let params = pg.parameter_statuses.clone();
        let bkey = pg.backend_key.clone();
        guard.return_clean().await;
        (params, bkey)
    };

    // Send AuthenticationOk + upstream ParameterStatus + BackendKeyData + ReadyForQuery('I').
    let mut init_buf = Vec::new();
    init_buf.extend_from_slice(&encode_pg_frame(b'R', &0i32.to_be_bytes()));
    for frame in &param_frames {
        init_buf.extend_from_slice(frame);
    }
    if let Some(bk) = backend_key {
        init_buf.extend_from_slice(&bk);
    } else {
        let mut bk = Vec::with_capacity(8);
        bk.extend_from_slice(&(client_id as i32).to_be_bytes());
        bk.extend_from_slice(&12345i32.to_be_bytes());
        init_buf.extend_from_slice(&encode_pg_frame(b'K', &bk));
    }
    init_buf.extend_from_slice(&encode_pg_frame(b'Z', b"I"));
    client
        .write_all(&init_buf)
        .await
        .map_err(|e| format!("发送初始化响应失败：{e}"))?;
    client.flush().await.ok();

    // 4. Multiplexing command loop.
    let prefix = format!("g{client_id}_");
    let mut pinned: Option<PooledWire> = None;
    let mut tx_status: u8 = b'I';
    let mut created_stmts: HashSet<String> = HashSet::new();
    let mut pending_ext: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut ext_in_error = false;
    // Raw (unprefixed) statement -> SQL text and portal -> statement maps used
    // to re-check prepared statements against the live read-only mode.
    let mut stmt_sql: HashMap<String, String> = HashMap::new();
    let mut portal_stmt: HashMap<String, String> = HashMap::new();
    let mut pending_ext_error: Option<String> = None;

    loop {
        let (tag, body) = match read_pg_frame(&mut client).await {
            Ok(f) => f,
            Err(_) => break,
        };

        match tag {
            b'X' => break,
            b'Q' => {
                pending_ext_error = None;
                let read_only = match cfg.manager.lan_effective_read_only(&cfg.row.id) {
                    Ok(v) => v,
                    Err(msg) => {
                        let _ = client
                            .write_all(&pg_error_frame("FATAL", "57P01", &msg))
                            .await;
                        let _ = client.shutdown().await;
                        break;
                    }
                };
                if read_only {
                    let sql = String::from_utf8_lossy(
                        body.strip_suffix(&[0]).unwrap_or(&body),
                    )
                    .into_owned();
                    if let Err(msg) = check_lan_readonly_sql(&sql, false) {
                        let mut out = pg_error_frame("ERROR", "25006", &msg);
                        out.extend_from_slice(&encode_pg_frame(b'Z', &[tx_status]));
                        if client.write_all(&out).await.is_err() {
                            break;
                        }
                        client.flush().await.ok();
                        continue;
                    }
                }
                // Ensure upstream session is borrowed.
                let mut guard = match pinned.take() {
                    Some(g) => g,
                    None => match pool.acquire(cfg.wait_timeout).await {
                        Ok(g) => g,
                        Err(e) => {
                            let mut out = pg_error_frame("ERROR", "08006", &e);
                            out.extend_from_slice(&encode_pg_frame(b'Z', &[tx_status]));
                            if client.write_all(&out).await.is_err() {
                                break;
                            }
                            client.flush().await.ok();
                            continue;
                        }
                    },
                };

                let res = async {
                    let WireSession::Postgres(pg) = guard.as_mut() else {
                        return Err("内部错误：连接类型不匹配".to_string());
                    };
                    pg.set_session_read_only(read_only).await?;
                    pg.write_raw(&encode_pg_frame(b'Q', &body)).await?;
                    loop {
                        let (rtag, rbody) = pg.read_frame().await?;
                        if rtag == b'G' {
                            // CopyInResponse -> stream CopyData/CopyDone/CopyFail from client.
                            client
                                .write_all(&encode_pg_frame(rtag, &rbody))
                                .await
                                .map_err(|e| format!("转发 CopyInResponse 失败：{e}"))?;
                            client.flush().await.ok();
                            loop {
                                let (ctag, cbody) = read_pg_frame(&mut client).await?;
                                pg.write_raw(&encode_pg_frame(ctag, &cbody)).await?;
                                if ctag == b'c' || ctag == b'f' {
                                    break;
                                }
                            }
                            continue;
                        }
                        client
                            .write_all(&encode_pg_frame(rtag, &rbody))
                            .await
                            .map_err(|e| format!("写入客户端报文失败：{e}"))?;
                        if rtag == b'Z' {
                            if let Some(&s) = rbody.first() {
                                tx_status = s;
                            }
                            break;
                        }
                    }
                    client.flush().await.ok();
                    Ok::<(), String>(())
                }
                .await;

                if let Err(e) = res {
                    let broken = matches!(guard.as_ref(), WireSession::Postgres(pg) if pg.is_broken());
                    if broken {
                        guard.discard();
                    } else {
                        guard.return_clean().await;
                    }
                    let _ = client
                        .write_all(&pg_error_frame("FATAL", "08006", &e))
                        .await;
                    break;
                }

                if tx_status == b'I' {
                    guard.return_clean().await;
                } else {
                    pinned = Some(guard);
                }
            }
            b'P' => {
                if pending_ext_error.is_some() {
                    continue;
                }
                let parsed = parse_pg_parse_body(&body);
                if let Some((name, sql)) = &parsed {
                    stmt_sql.insert(name.clone(), sql.clone());
                }
                let read_only = match cfg.manager.lan_effective_read_only(&cfg.row.id) {
                    Ok(v) => v,
                    Err(msg) => {
                        pending_ext.clear();
                        let _ = client
                            .write_all(&pg_error_frame("FATAL", "57P01", &msg))
                            .await;
                        let _ = client.shutdown().await;
                        break;
                    }
                };
                if read_only {
                    if let Some((_, sql)) = &parsed {
                        if let Err(msg) = check_lan_readonly_sql(sql, false) {
                            pending_ext.clear();
                            pending_ext_error = Some(msg);
                            continue;
                        }
                    }
                }
                let rewritten = rewrite_ext_frame(tag, &body, &prefix, &mut created_stmts);
                pending_ext.push((tag, rewritten));
            }
            b'B' => {
                if pending_ext_error.is_some() {
                    continue;
                }
                let parsed = parse_pg_bind_body(&body);
                if let Some((portal, stmt)) = &parsed {
                    portal_stmt.insert(portal.clone(), stmt.clone());
                }
                let read_only = match cfg.manager.lan_effective_read_only(&cfg.row.id) {
                    Ok(v) => v,
                    Err(msg) => {
                        pending_ext.clear();
                        let _ = client
                            .write_all(&pg_error_frame("FATAL", "57P01", &msg))
                            .await;
                        let _ = client.shutdown().await;
                        break;
                    }
                };
                if read_only {
                    if let Some((_, stmt)) = &parsed {
                        let reason = match stmt_sql.get(stmt) {
                            Some(sql) => check_lan_readonly_sql(sql, false).err(),
                            None => Some(
                                "当前连接为只读模式，无法校验未跟踪的预编译语句".to_string(),
                            ),
                        };
                        if let Some(msg) = reason {
                            pending_ext.clear();
                            pending_ext_error = Some(msg);
                            continue;
                        }
                    }
                }
                let rewritten = rewrite_ext_frame(tag, &body, &prefix, &mut created_stmts);
                pending_ext.push((tag, rewritten));
            }
            b'E' => {
                if pending_ext_error.is_some() {
                    continue;
                }
                let parsed = parse_pg_execute_portal(&body);
                let read_only = match cfg.manager.lan_effective_read_only(&cfg.row.id) {
                    Ok(v) => v,
                    Err(msg) => {
                        pending_ext.clear();
                        let _ = client
                            .write_all(&pg_error_frame("FATAL", "57P01", &msg))
                            .await;
                        let _ = client.shutdown().await;
                        break;
                    }
                };
                if read_only {
                    if let Some(portal) = &parsed {
                        let reason = match portal_stmt
                            .get(portal)
                            .and_then(|stmt| stmt_sql.get(stmt))
                        {
                            Some(sql) => check_lan_readonly_sql(sql, false).err(),
                            None => Some(
                                "当前连接为只读模式，无法校验未跟踪的预编译语句".to_string(),
                            ),
                        };
                        if let Some(msg) = reason {
                            pending_ext.clear();
                            pending_ext_error = Some(msg);
                            continue;
                        }
                    }
                }
                let rewritten = rewrite_ext_frame(tag, &body, &prefix, &mut created_stmts);
                pending_ext.push((tag, rewritten));
            }
            b'D' => {
                if pending_ext_error.is_some() {
                    continue;
                }
                let rewritten = rewrite_ext_frame(tag, &body, &prefix, &mut created_stmts);
                pending_ext.push((tag, rewritten));
            }
            b'C' => {
                if pending_ext_error.is_some() {
                    continue;
                }
                if let Some((kind, name)) = parse_pg_close_name(&body) {
                    if kind == b'S' {
                        stmt_sql.remove(&name);
                        portal_stmt.retain(|_, stmt| stmt != &name);
                    } else if kind == b'P' {
                        portal_stmt.remove(&name);
                    }
                }
                let rewritten = rewrite_ext_frame(tag, &body, &prefix, &mut created_stmts);
                pending_ext.push((tag, rewritten));
            }
            b'H' | b'S' => {
                let is_sync = tag == b'S';
                if pending_ext_error.is_some() {
                    if is_sync {
                        let msg = pending_ext_error.take().unwrap_or_default();
                        pending_ext.clear();
                        let mut out = pg_error_frame("ERROR", "25006", &msg);
                        out.extend_from_slice(&encode_pg_frame(b'Z', &[tx_status]));
                        if client.write_all(&out).await.is_err() {
                            break;
                        }
                        client.flush().await.ok();
                    }
                    continue;
                }
                pending_ext.push((tag, body));
                let read_only = match cfg.manager.lan_effective_read_only(&cfg.row.id) {
                    Ok(v) => v,
                    Err(msg) => {
                        pending_ext.clear();
                        if is_sync {
                            let mut out = pg_error_frame("ERROR", "08006", &msg);
                            out.extend_from_slice(&encode_pg_frame(b'Z', &[tx_status]));
                            if client.write_all(&out).await.is_err() {
                                break;
                            }
                            client.flush().await.ok();
                        }
                        continue;
                    }
                };
                let mut guard = match pinned.take() {
                    Some(g) => g,
                    None => match pool.acquire(cfg.wait_timeout).await {
                        Ok(g) => g,
                        Err(e) => {
                            pending_ext.clear();
                            if is_sync {
                                let mut out = pg_error_frame("ERROR", "08006", &e);
                                out.extend_from_slice(&encode_pg_frame(b'Z', &[tx_status]));
                                if client.write_all(&out).await.is_err() {
                                    break;
                                }
                                client.flush().await.ok();
                            }
                            continue;
                        }
                    },
                };

                let batch = std::mem::take(&mut pending_ext);
                let res = async {
                    let WireSession::Postgres(pg) = guard.as_mut() else {
                        return Err("内部错误：连接类型不匹配".to_string());
                    };
                    pg.set_session_read_only(read_only).await?;
                    let mut raw = Vec::new();
                    for (t, b) in &batch {
                        raw.extend_from_slice(&encode_pg_frame(*t, b));
                    }
                    pg.write_raw(&raw).await?;

                    if is_sync {
                        loop {
                            let (rtag, rbody) = pg.read_frame().await?;
                            client
                                .write_all(&encode_pg_frame(rtag, &rbody))
                                .await
                                .map_err(|e| format!("写入客户端报文失败：{e}"))?;
                            if rtag == b'Z' {
                                if let Some(&s) = rbody.first() {
                                    tx_status = s;
                                }
                                ext_in_error = false;
                                break;
                            }
                        }
                    } else if !ext_in_error {
                        // Flushed batch without Sync: read the exact expected response for
                        // each command before the Flush.
                        for (cmd_tag, cmd_body) in &batch {
                            if *cmd_tag == b'H' {
                                continue;
                            }
                            if ext_in_error {
                                break;
                            }
                            let done_err = match *cmd_tag {
                                b'P' => read_until_one_of(pg, &mut client, &[b'1']).await?,
                                b'B' => read_until_one_of(pg, &mut client, &[b'2']).await?,
                                b'C' => read_until_one_of(pg, &mut client, &[b'3']).await?,
                                b'D' => {
                                    if cmd_body.first() == Some(&b'S') {
                                        let got_err =
                                            read_until_one_of(pg, &mut client, &[b't']).await?;
                                        if got_err {
                                            true
                                        } else {
                                            read_until_one_of(pg, &mut client, &[b'T', b'n']).await?
                                        }
                                    } else {
                                        read_until_one_of(pg, &mut client, &[b'T', b'n']).await?
                                    }
                                }
                                b'E' => {
                                    read_until_one_of(pg, &mut client, &[b'C', b'I', b's']).await?
                                }
                                _ => false,
                            };
                            if done_err {
                                ext_in_error = true;
                            }
                        }
                    }
                    client.flush().await.ok();
                    Ok::<(), String>(())
                }
                .await;

                if let Err(e) = res {
                    let broken = matches!(guard.as_ref(), WireSession::Postgres(pg) if pg.is_broken());
                    if broken {
                        guard.discard();
                    } else {
                        guard.return_clean().await;
                    }
                    let _ = client
                        .write_all(&pg_error_frame("FATAL", "08006", &e))
                        .await;
                    break;
                }

                // Only release when Sync finished in Idle ('I').
                if is_sync && tx_status == b'I' {
                    guard.return_clean().await;
                } else {
                    pinned = Some(guard);
                }
            }
            _ => {
                // Ignore unsupported auxiliary messages cleanly.
            }
        }
    }

    // Clean up any open transaction or client-scoped prepared statements before returning upstream.
    if let Some(mut guard) = pinned.take() {
        let cleanup_ok = match guard.as_mut() {
            WireSession::Postgres(pg) => {
                if tx_status != b'I' {
                    pg.execute_simple("ROLLBACK").await.is_ok()
                } else {
                    true
                }
            }
            _ => true,
        };
        if cleanup_ok {
            guard.return_clean().await;
        } else {
            guard.discard();
        }
    }
    if !created_stmts.is_empty() {
        if let Some(mut guard) = pool.try_acquire().await {
            if let WireSession::Postgres(pg) = guard.as_mut() {
                let mut ok = true;
                for stmt in created_stmts {
                    let escaped = stmt.replace('"', "\"\"");
                    if pg
                        .execute_simple(&format!("DEALLOCATE \"{escaped}\""))
                        .await
                        .is_err()
                    {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    guard.return_clean().await;
                } else {
                    guard.discard();
                }
            }
        }
    }

    Ok(())
}

async fn read_until_one_of(
    pg: &mut PgWireSession,
    client: &mut TcpStream,
    targets: &[u8],
) -> Result<bool, String> {
    loop {
        let (rtag, rbody) = pg.read_frame().await?;
        client
            .write_all(&encode_pg_frame(rtag, &rbody))
            .await
            .map_err(|e| format!("写入客户端报文失败：{e}"))?;
        if rtag == b'E' {
            return Ok(true);
        }
        if targets.contains(&rtag) {
            return Ok(false);
        }
    }
}

/// Parse the statement name and SQL text from a PostgreSQL `Parse` ('P') frame.
fn parse_pg_parse_body(body: &[u8]) -> Option<(String, String)> {
    let z1 = body.iter().position(|&b| b == 0)?;
    let name = String::from_utf8_lossy(&body[..z1]).into_owned();
    let rest = &body[z1 + 1..];
    let z2 = rest.iter().position(|&b| b == 0)?;
    let sql = String::from_utf8_lossy(&rest[..z2]).into_owned();
    Some((name, sql))
}

/// Parse portal name and statement name from a PostgreSQL `Bind` ('B') frame.
fn parse_pg_bind_body(body: &[u8]) -> Option<(String, String)> {
    let z1 = body.iter().position(|&b| b == 0)?;
    let portal = String::from_utf8_lossy(&body[..z1]).into_owned();
    let rest = &body[z1 + 1..];
    let z2 = rest.iter().position(|&b| b == 0)?;
    let stmt = String::from_utf8_lossy(&rest[..z2]).into_owned();
    Some((portal, stmt))
}

fn parse_pg_execute_portal(body: &[u8]) -> Option<String> {
    let z = body.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&body[..z]).into_owned())
}

/// Parse Close ('C') frame: kind byte is 'S' (statement) or 'P' (portal).
fn parse_pg_close_name(body: &[u8]) -> Option<(u8, String)> {
    if body.len() < 2 {
        return None;
    }
    let kind = body[0];
    let rest = &body[1..];
    let z = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some((kind, String::from_utf8_lossy(&rest[..z]).into_owned()))
}

/// Prefix non-empty statement/portal names in extended query messages so
/// concurrent LAN clients sharing one upstream session never collide.
fn rewrite_ext_frame(
    tag: u8,
    body: &[u8],
    prefix: &str,
    created_stmts: &mut HashSet<String>,
) -> Vec<u8> {
    let prefix_name = |name: &[u8]| -> Vec<u8> {
        if name.is_empty() {
            Vec::new()
        } else {
            let mut out = Vec::with_capacity(prefix.len() + name.len());
            out.extend_from_slice(prefix.as_bytes());
            out.extend_from_slice(name);
            out
        }
    };
    match tag {
        b'P' => {
            if let Some(z) = body.iter().position(|&b| b == 0) {
                let name = &body[..z];
                let prefixed = prefix_name(name);
                if !prefixed.is_empty() {
                    if let Ok(s) = std::str::from_utf8(&prefixed) {
                        created_stmts.insert(s.to_string());
                    }
                }
                let mut out = Vec::with_capacity(body.len() + prefix.len());
                out.extend_from_slice(&prefixed);
                out.extend_from_slice(&body[z..]);
                return out;
            }
        }
        b'B' => {
            if let Some(z1) = body.iter().position(|&b| b == 0) {
                let portal = &body[..z1];
                let rest1 = &body[z1 + 1..];
                if let Some(z2) = rest1.iter().position(|&b| b == 0) {
                    let stmt = &rest1[..z2];
                    let mut out = Vec::with_capacity(body.len() + prefix.len() * 2);
                    out.extend_from_slice(&prefix_name(portal));
                    out.push(0);
                    out.extend_from_slice(&prefix_name(stmt));
                    out.extend_from_slice(&rest1[z2..]);
                    return out;
                }
            }
        }
        b'D' | b'C' => {
            if body.len() >= 2 {
                let kind = body[0];
                let rest = &body[1..];
                let name_end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                let name = &rest[..name_end];
                let prefixed = prefix_name(name);
                if tag == b'C' && kind == b'S' && !prefixed.is_empty() {
                    if let Ok(s) = std::str::from_utf8(&prefixed) {
                        created_stmts.remove(s);
                    }
                }
                let mut out = Vec::with_capacity(body.len() + prefix.len());
                out.push(kind);
                out.extend_from_slice(&prefixed);
                out.extend_from_slice(&rest[name_end..]);
                return out;
            }
        }
        b'E' => {
            if let Some(z) = body.iter().position(|&b| b == 0) {
                let portal = &body[..z];
                let mut out = Vec::with_capacity(body.len() + prefix.len());
                out.extend_from_slice(&prefix_name(portal));
                out.extend_from_slice(&body[z..]);
                return out;
            }
        }
        _ => {}
    }
    body.to_vec()
}

// ---------------------------------------------------------------------------
// Wire helpers & SCRAM-SHA-256
// ---------------------------------------------------------------------------

async fn read_pg_frame<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("读取 PostgreSQL 报文失败：{e}"))?;
    let tag = hdr[0];
    let len = i32::from_be_bytes(hdr[1..5].try_into().unwrap());
    if !(4..=64 * 1024 * 1024).contains(&len) {
        return Err(format!("PostgreSQL 报文长度异常：{len}"));
    }
    let mut body = vec![0u8; (len - 4) as usize];
    if !body.is_empty() {
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("读取 PostgreSQL 报文体失败：{e}"))?;
    }
    Ok((tag, body))
}

fn encode_pg_frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = (body.len() + 4) as i32;
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

async fn write_pg_frame<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    tag: u8,
    body: &[u8],
) -> Result<(), String> {
    let frame = encode_pg_frame(tag, body);
    stream
        .write_all(&frame)
        .await
        .map_err(|e| format!("写入 PostgreSQL 报文失败：{e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("刷新 PostgreSQL 报文失败：{e}"))
}

fn pg_error_frame(severity: &str, code: &str, message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(severity.as_bytes());
    body.push(0);
    body.push(b'V');
    body.extend_from_slice(severity.as_bytes());
    body.push(0);
    body.push(b'C');
    body.extend_from_slice(code.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);
    encode_pg_frame(b'E', &body)
}

fn parse_cstrings(mut data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
        let s = String::from_utf8_lossy(&data[..end]).into_owned();
        if !s.is_empty() {
            out.push(s);
        }
        if end >= data.len() {
            break;
        }
        data = &data[end + 1..];
    }
    out
}

fn parse_startup_kv(mut data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let k_end = match data.iter().position(|&b| b == 0) {
            Some(0) | None => break,
            Some(i) => i,
        };
        let key = String::from_utf8_lossy(&data[..k_end]).into_owned();
        data = &data[k_end + 1..];
        let v_end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
        let val = String::from_utf8_lossy(&data[..v_end]).into_owned();
        out.push((key, val));
        if v_end >= data.len() {
            break;
        }
        data = &data[v_end + 1..];
    }
    out
}

fn parse_pg_error(body: &[u8]) -> String {
    let mut i = 0;
    let mut msg = None;
    let mut sev = None;
    while i < body.len() {
        let field = body[i];
        if field == 0 {
            break;
        }
        i += 1;
        let end = body[i..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| i + p)
            .unwrap_or(body.len());
        let val = String::from_utf8_lossy(&body[i..end]).into_owned();
        if field == b'M' {
            msg = Some(val);
        } else if field == b'S' {
            sev = Some(val);
        }
        i = (end + 1).min(body.len());
    }
    match (sev, msg) {
        (Some(s), Some(m)) => format!("{s}: {m}"),
        (_, Some(m)) => m,
        _ => "PostgreSQL 返回未知错误".to_string(),
    }
}

fn parse_row_description(body: &[u8]) -> (Vec<String>, Vec<u32>) {
    if body.len() < 2 {
        return (Vec::new(), Vec::new());
    }
    let count = i16::from_be_bytes(body[0..2].try_into().unwrap()).max(0) as usize;
    let mut pos = 2;
    let mut names = Vec::with_capacity(count);
    let mut oids = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(z) = body[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        names.push(String::from_utf8_lossy(&body[pos..pos + z]).into_owned());
        pos += z + 1;
        if pos + 18 > body.len() {
            break;
        }
        // table_oid (4) + col_attr (2) + type_oid (4) + ...
        let oid = u32::from_be_bytes(body[pos + 6..pos + 10].try_into().unwrap());
        oids.push(oid);
        pos += 18;
    }
    (names, oids)
}

fn parse_data_row(body: &[u8], oids: &[u32]) -> Vec<Value> {
    if body.len() < 2 {
        return Vec::new();
    }
    let count = i16::from_be_bytes(body[0..2].try_into().unwrap()).max(0) as usize;
    let mut pos = 2;
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        if pos + 4 > body.len() {
            break;
        }
        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            out.push(Value::Null);
            continue;
        }
        let len = len as usize;
        if pos + len > body.len() {
            break;
        }
        let raw = String::from_utf8_lossy(&body[pos..pos + len]);
        pos += len;
        let oid = oids.get(idx).copied().unwrap_or(25);
        out.push(decode_pg_text_value(oid, &raw));
    }
    out
}

fn decode_pg_text_value(oid: u32, raw: &str) -> Value {
    match oid {
        16 => Value::Bool(raw == "t" || raw.eq_ignore_ascii_case("true")),
        20 | 21 | 23 | 26 => raw
            .parse::<i64>()
            .map(|n| json!(n))
            .unwrap_or_else(|_| Value::String(raw.to_string())),
        700 | 701 => raw
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(|f| json!(f))
            .unwrap_or_else(|| Value::String(raw.to_string())),
        114 | 3802 => {
            serde_json::from_str::<Value>(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
        }
        _ => Value::String(raw.to_string()),
    }
}

fn parse_command_complete_rows(body: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(body.strip_suffix(&[0]).unwrap_or(body)).ok()?;
    s.split_whitespace().last()?.parse::<u64>().ok()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt);
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut acc = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (a, b) in acc.iter_mut().zip(u.iter()) {
            *a ^= *b;
        }
    }
    acc
}

fn scram_sha256_finish(
    client_first_bare: &str,
    client_nonce: &str,
    server_first: &str,
    password: &str,
) -> Result<(String, Vec<u8>), String> {
    let mut server_nonce = None;
    let mut salt_b64 = None;
    let mut iterations = None;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            server_nonce = Some(v);
        } else if let Some(v) = part.strip_prefix("s=") {
            salt_b64 = Some(v);
        } else if let Some(v) = part.strip_prefix("i=") {
            iterations = v.parse::<u32>().ok();
        }
    }
    let server_nonce =
        server_nonce.ok_or_else(|| "SCRAM server-first 缺少 nonce".to_string())?;
    if !server_nonce.starts_with(client_nonce) {
        return Err("SCRAM 服务端 nonce 不匹配".into());
    }
    let salt_b64 = salt_b64.ok_or_else(|| "SCRAM server-first 缺少 salt".to_string())?;
    let salt = STANDARD
        .decode(salt_b64)
        .map_err(|_| "SCRAM salt Base64 无效".to_string())?;
    let iterations = iterations
        .filter(|&i| (1..=1_000_000).contains(&i))
        .ok_or_else(|| "SCRAM 迭代次数无效".to_string())?;

    let salted = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations);
    let client_key = hmac_sha256(&salted, b"Client Key");
    let stored_key: [u8; 32] = Sha256::digest(client_key).into();
    let client_final_no_proof = format!("c=biws,r={server_nonce}");
    let auth_message = format!("{client_first_bare},{server_first},{client_final_no_proof}");
    let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    let server_key = hmac_sha256(&salted, b"Server Key");
    let server_sig = hmac_sha256(&server_key, auth_message.as_bytes()).to_vec();
    let client_final = format!("{client_final_no_proof},p={}", STANDARD.encode(proof));
    Ok((client_final, server_sig))
}

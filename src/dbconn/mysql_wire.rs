//! MySQL / MariaDB 4.1 wire-protocol client, persistent session and LAN proxy.

use std::collections::HashMap;
use std::time::Duration;

use rand::RngCore;
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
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

const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_FOUND_ROWS: u32 = 0x0000_0002;
const CLIENT_LONG_FLAG: u32 = 0x0000_0004;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_SSL: u32 = 0x0000_0800;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_MULTI_STATEMENTS: u32 = 0x0001_0000;
const CLIENT_MULTI_RESULTS: u32 = 0x0002_0000;
const CLIENT_PS_MULTI_RESULTS: u32 = 0x0004_0000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;

const SERVER_STATUS_IN_TRANS: u16 = 0x0001;
const SERVER_MORE_RESULTS_EXISTS: u16 = 0x0008;

pub struct MySqlWireSession {
    stream: MaybeTlsStream,
    database: Option<String>,
    session_read_only: bool,
    /// Upstream engine rejected `SET SESSION TRANSACTION READ ONLY/WRITE` as
    /// unsupported (e.g. Doris / StarRocks). Once observed, further attempts
    /// are skipped so each statement does not pay an extra failed round trip.
    session_read_only_unsupported: bool,
    /// Prepared statement id -> whether its SQL was classified as read-only.
    prepared_stmts: HashMap<u32, bool>,
    broken: bool,
}

/// Outcome of forwarding one client command to the upstream session.
#[derive(Debug, Clone, Copy)]
pub(super) struct ForwardOutcome {
    /// Whether the upstream session is inside an explicit transaction after
    /// the command.
    pub in_trans: bool,
    /// Statement id when a `COM_STMT_PREPARE` received a valid `PrepareOk`.
    pub prepared_stmt_id: Option<u32>,
}

impl MySqlWireSession {
    pub fn database(&self) -> Option<&str> {
        self.database.as_deref()
    }

    pub fn is_broken(&self) -> bool {
        self.broken
    }

    pub fn is_session_read_only(&self) -> bool {
        self.session_read_only
    }

    /// Whether the prepared statement `stmt_id` was prepared from a SQL
    /// statement that passes the read-only guard (None if unknown).
    pub fn prepared_stmt_readonly_safe(&self, stmt_id: u32) -> Option<bool> {
        self.prepared_stmts.get(&stmt_id).copied()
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
        let addr = format!("{}:{}", row.host, row.port);
        let tcp = timeout(t, TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("连接 MySQL 超时（{connect_secs} 秒）"))?
            .map_err(|e| format!("连接 MySQL 失败：{e}"))?;
        let _ = tcp.set_nodelay(true);

        let mut stream = MaybeTlsStream::Plain(tcp);
        let (_seq, greeting) = timeout(t, read_mysql_packet(&mut stream))
            .await
            .map_err(|_| "MySQL 握手超时".to_string())?
            .map_err(|e| format!("读取 MySQL 握手失败：{e}"))?;
        let hs = parse_handshake_v10(&greeting)?;

        let database = database_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                let d = row.database_name.trim();
                if d.is_empty() {
                    None
                } else {
                    Some(d.to_string())
                }
            });

        let mut caps = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_MULTI_STATEMENTS
            | CLIENT_MULTI_RESULTS
            | CLIENT_PS_MULTI_RESULTS
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;
        if database.is_some() {
            caps |= CLIENT_CONNECT_WITH_DB;
        }

        let mut next_seq: u8 = 1;
        let use_tls = (hs.server_caps & CLIENT_SSL) != 0;
        if use_tls {
            caps |= CLIENT_SSL;
            let mut ssl_req = Vec::with_capacity(32);
            ssl_req.extend_from_slice(&caps.to_le_bytes());
            ssl_req.extend_from_slice(&16_777_216u32.to_le_bytes());
            ssl_req.push(45); // utf8mb4_general_ci
            ssl_req.extend_from_slice(&[0u8; 23]);
            timeout(t, write_mysql_packet(&mut stream, next_seq, &ssl_req))
                .await
                .map_err(|_| "MySQL SSL 请求超时".to_string())?
                .map_err(|e| format!("MySQL SSL 请求失败：{e}"))?;
            next_seq = next_seq.wrapping_add(1);

            let MaybeTlsStream::Plain(raw_tcp) = stream else {
                unreachable!()
            };
            let connector = permissive_tls_connector();
            let sni = server_name_for_host(&row.host);
            let tls = timeout(t, connector.connect(sni, raw_tcp))
                .await
                .map_err(|_| "MySQL TLS 握手超时".to_string())?
                .map_err(|e| format!("MySQL TLS 握手失败：{e}"))?;
            stream = MaybeTlsStream::Tls(Box::new(tls));
        }

        let pw = password.unwrap_or("");
        let mut plugin = hs.auth_plugin.clone();
        let auth_resp = compute_mysql_auth(&plugin, pw, &hs.scramble);

        let mut resp = Vec::new();
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&16_777_216u32.to_le_bytes());
        resp.push(45);
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(row.username.as_bytes());
        resp.push(0);
        write_lenenc_int(&mut resp, auth_resp.len() as u64);
        resp.extend_from_slice(&auth_resp);
        if let Some(db) = &database {
            resp.extend_from_slice(db.as_bytes());
            resp.push(0);
        }
        resp.extend_from_slice(plugin.as_bytes());
        resp.push(0);

        timeout(t, write_mysql_packet(&mut stream, next_seq, &resp))
            .await
            .map_err(|_| "发送 MySQL 登录报文超时".to_string())?
            .map_err(|e| format!("发送 MySQL 登录报文失败：{e}"))?;

        loop {
            let (seq, pkt) = timeout(t, read_mysql_packet(&mut stream))
                .await
                .map_err(|_| "MySQL 认证超时".to_string())?
                .map_err(|e| format!("MySQL 认证失败：{e}"))?;
            if pkt.is_empty() {
                return Err("MySQL 返回空认证报文".into());
            }
            match pkt[0] {
                0x00 => break,
                0xff => return Err(format!("连接 MySQL 失败：{}", parse_err_packet(&pkt))),
                0xfe => {
                    // AuthSwitchRequest
                    let rest = &pkt[1..];
                    let z = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                    plugin = String::from_utf8_lossy(&rest[..z]).into_owned();
                    let seed = rest
                        .get(z + 1..)
                        .unwrap_or(&[])
                        .strip_suffix(&[0])
                        .unwrap_or(rest.get(z + 1..).unwrap_or(&[]));
                    let sw_resp = compute_mysql_auth(&plugin, pw, seed);
                    write_mysql_packet(&mut stream, seq.wrapping_add(1), &sw_resp)
                        .await
                        .map_err(|e| format!("发送 MySQL 认证切换响应失败：{e}"))?;
                }
                0x01 => {
                    // AuthMoreData (caching_sha2_password)
                    let flag = pkt.get(1).copied().unwrap_or(0);
                    if flag == 0x03 {
                        // Fast auth succeeded, wait for OK packet.
                        continue;
                    } else if flag == 0x04 {
                        if use_tls {
                            let mut plain_pw = Vec::with_capacity(pw.len() + 1);
                            plain_pw.extend_from_slice(pw.as_bytes());
                            plain_pw.push(0);
                            write_mysql_packet(&mut stream, seq.wrapping_add(1), &plain_pw)
                                .await
                                .map_err(|e| format!("发送 MySQL 明文密码失败：{e}"))?;
                        } else {
                            return Err(
                                "MySQL caching_sha2_password 在非 TLS 连接下需要启用 TLS 或切换为 mysql_native_password".into(),
                            );
                        }
                    } else {
                        return Err(format!("不支持的 MySQL AuthMoreData 状态：0x{flag:02x}"));
                    }
                }
                other => {
                    return Err(format!("MySQL 认证响应异常（0x{other:02x}）"));
                }
            }
        }

        let mut sess = Self {
            stream,
            database,
            session_read_only: false,
            session_read_only_unsupported: false,
            prepared_stmts: HashMap::new(),
            broken: false,
        };
        timeout(t, sess.ping())
            .await
            .map_err(|_| "MySQL 探测超时".to_string())?
            .map_err(|e| format!("MySQL 探测失败：{e}"))?;
        Ok(sess)
    }

    pub async fn ping(&mut self) -> Result<(), String> {
        if let Err(e) = write_mysql_packet(&mut self.stream, 0, &[0x0e]).await {
            self.broken = true;
            return Err(e);
        }
        let (_seq, pkt) = match read_mysql_packet(&mut self.stream).await {
            Ok(p) => p,
            Err(e) => {
                self.broken = true;
                return Err(e);
            }
        };
        if pkt.first() == Some(&0xff) {
            return Err(parse_err_packet(&pkt));
        }
        Ok(())
    }

    /// Close a prepared statement on the upstream session. `COM_STMT_CLOSE`
    /// has no response packet, so success only means the command was written.
    pub(super) async fn close_prepared_statement(&mut self, stmt_id: u32) -> Result<(), String> {
        self.prepared_stmts.remove(&stmt_id);
        let mut cmd = Vec::with_capacity(5);
        cmd.push(0x19);
        cmd.extend_from_slice(&stmt_id.to_le_bytes());
        if let Err(e) = write_mysql_packet(&mut self.stream, 0, &cmd).await {
            self.broken = true;
            return Err(e);
        }
        Ok(())
    }

    pub async fn set_session_read_only(&mut self, read_only: bool) -> Result<(), String> {
        if self.session_read_only == read_only || self.session_read_only_unsupported {
            return Ok(());
        }
        let sql = if read_only {
            "SET SESSION TRANSACTION READ ONLY"
        } else {
            "SET SESSION TRANSACTION READ WRITE"
        };
        match self.execute_simple(sql).await {
            Ok(_) => {
                self.session_read_only = read_only;
                Ok(())
            }
            // Connection/protocol failures must still bubble up.
            Err(e) if self.broken => Err(e),
            // MySQL-compatible engines such as Apache Doris / StarRocks do
            // not support `SET SESSION TRANSACTION READ ONLY/WRITE`. The
            // gateway's own `lan_guard` already blocks writes on read-only LAN
            // connections, so treat only an explicit "unsupported statement"
            // error as a hint and keep the session usable. Anything else
            // (permission denied, killed session, ...) is a real failure and
            // must not be swallowed into running without upstream protection.
            Err(e) if is_unsupported_session_tx_error(&e) => {
                self.session_read_only = read_only;
                self.session_read_only_unsupported = true;
                tracing::warn!(
                    error = %e,
                    "upstream MySQL-compatible engine does not support SET SESSION TRANSACTION READ ONLY/WRITE; relying on gateway-side read-only guard"
                );
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    pub async fn query_simple(
        &mut self,
        sql: &str,
        max_rows: usize,
    ) -> Result<WireQueryData, String> {
        self.set_session_read_only(false).await?;
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(0x03);
        cmd.extend_from_slice(sql.as_bytes());
        if let Err(e) = write_mysql_packet(&mut self.stream, 0, &cmd).await {
            self.broken = true;
            return Err(e);
        }
        let (_seq, first) = match read_mysql_packet(&mut self.stream).await {
            Ok(p) => p,
            Err(e) => {
                self.broken = true;
                return Err(e);
            }
        };
        if first.is_empty() {
            return Err("MySQL 返回空响应".into());
        }
        match first[0] {
            0x00 => Ok(WireQueryData {
                columns: Vec::new(),
                rows: Vec::new(),
                truncated: false,
            }),
            0xff => Err(parse_err_packet(&first)),
            _ => {
                let (col_count, _) = read_lenenc_int(&first);
                let mut columns = Vec::with_capacity(col_count as usize);
                let mut col_types = Vec::with_capacity(col_count as usize);
                for _ in 0..col_count {
                    let (_seq, col_pkt) = match read_mysql_packet(&mut self.stream).await {
                        Ok(p) => p,
                        Err(e) => {
                            self.broken = true;
                            return Err(e);
                        }
                    };
                    let (name, col_type) = parse_column_def(&col_pkt);
                    columns.push(name);
                    col_types.push(col_type);
                }
                // EOF packet after column definitions.
                let (_seq, eof_cols) = match read_mysql_packet(&mut self.stream).await {
                    Ok(p) => p,
                    Err(e) => {
                        self.broken = true;
                        return Err(e);
                    }
                };
                if eof_cols.first() == Some(&0xff) {
                    return Err(parse_err_packet(&eof_cols));
                }

                let mut rows = Vec::new();
                let mut truncated = false;
                loop {
                    let (_seq, row_pkt) = match read_mysql_packet(&mut self.stream).await {
                        Ok(p) => p,
                        Err(e) => {
                            self.broken = true;
                            return Err(e);
                        }
                    };
                    if row_pkt.first() == Some(&0xfe) && row_pkt.len() < 9 {
                        break;
                    }
                    if row_pkt.first() == Some(&0xff) {
                        return Err(parse_err_packet(&row_pkt));
                    }
                    if rows.len() >= max_rows {
                        truncated = true;
                    } else {
                        rows.push(parse_text_row(&row_pkt, &col_types));
                    }
                }
                Ok(WireQueryData {
                    columns,
                    rows,
                    truncated,
                })
            }
        }
    }

    pub async fn execute_simple(&mut self, sql: &str) -> Result<WireExecData, String> {
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(0x03);
        cmd.extend_from_slice(sql.as_bytes());
        if let Err(e) = write_mysql_packet(&mut self.stream, 0, &cmd).await {
            self.broken = true;
            return Err(e);
        }
        let mut affected = 0u64;
        loop {
            let (_seq, pkt) = match read_mysql_packet(&mut self.stream).await {
                Ok(p) => p,
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            };
            if pkt.is_empty() {
                return Err("MySQL 返回空响应".into());
            }
            match pkt[0] {
                0x00 => {
                    let (aff, _) = read_lenenc_int(&pkt[1..]);
                    affected = affected.saturating_add(aff);
                    let status = ok_status_flags(&pkt);
                    if (status & SERVER_MORE_RESULTS_EXISTS) == 0 {
                        break;
                    }
                }
                0xff => return Err(parse_err_packet(&pkt)),
                _ => {
                    // Query returned a resultset; drain columns and rows.
                    let (col_count, _) = read_lenenc_int(&pkt);
                    for _ in 0..col_count {
                        let _ = read_mysql_packet(&mut self.stream)
                            .await
                            .map_err(|e| {
                                self.broken = true;
                                e
                            })?;
                    }
                    let _ = read_mysql_packet(&mut self.stream)
                        .await
                        .map_err(|e| {
                            self.broken = true;
                            e
                        })?;
                    let more;
                    loop {
                        let (_s, rp) = read_mysql_packet(&mut self.stream)
                            .await
                            .map_err(|e| {
                                self.broken = true;
                                e
                            })?;
                        if rp.first() == Some(&0xfe) && rp.len() < 9 {
                            let status = eof_status_flags(&rp);
                            more = (status & SERVER_MORE_RESULTS_EXISTS) != 0;
                            break;
                        }
                        if rp.first() == Some(&0xff) {
                            return Err(parse_err_packet(&rp));
                        }
                    }
                    if !more {
                        break;
                    }
                }
            }
        }
        Ok(WireExecData {
            affected_rows: affected,
        })
    }

    async fn forward_command(
        &mut self,
        cmd_payload: &[u8],
        client: &mut TcpStream,
    ) -> Result<ForwardOutcome, String> {
        let cmd_byte = cmd_payload.first().copied().unwrap_or(0);
        if cmd_byte == 0x19 && cmd_payload.len() >= 5 {
            let stmt_id = u32::from_le_bytes(cmd_payload[1..5].try_into().unwrap());
            self.prepared_stmts.remove(&stmt_id);
        }
        let prepared_ro_ok = cmd_byte == 0x16
            && check_lan_readonly_sql(
                &String::from_utf8_lossy(&cmd_payload[1..]),
                true,
            )
            .is_ok();
        if let Err(e) = write_mysql_packet(&mut self.stream, 0, cmd_payload).await {
            self.broken = true;
            return Err(e);
        }
        if cmd_byte == 0x19 {
            // COM_STMT_CLOSE has no response packet in MySQL protocol.
            return Ok(ForwardOutcome {
                in_trans: false,
                prepared_stmt_id: None,
            });
        }

        let mut in_trans = false;
        let mut prepared_stmt_id: Option<u32> = None;
        loop {
            let (seq, first) = match read_mysql_packet(&mut self.stream).await {
                Ok(p) => p,
                Err(e) => {
                    self.broken = true;
                    return Err(e);
                }
            };
            write_mysql_packet(client, seq, &first)
                .await
                .map_err(|e| format!("转发 MySQL 响应失败：{e}"))?;

            let mut more_results = false;
            match first.first().copied() {
                Some(0x00) => {
                    let parsed = if cmd_byte == 0x16 {
                        parse_prepare_ok(&first)
                    } else {
                        None
                    };
                    if let Some((stmt_id, num_cols, num_params)) = parsed {
                        // COM_STMT_PREPARE_OK: statement_id at [1..5],
                        // num_columns(2) at [5..7], num_params(2) at [7..9].
                        // Length/filler validation lives in `parse_prepare_ok`.
                        self.prepared_stmts.insert(stmt_id, prepared_ro_ok);
                        prepared_stmt_id = Some(stmt_id);
                        if num_params > 0 {
                            for _ in 0..num_params {
                                let (s, p) = read_mysql_packet(&mut self.stream).await.map_err(|e| {
                                    self.broken = true;
                                    e
                                })?;
                                write_mysql_packet(client, s, &p).await?;
                            }
                            let (s, eof) = read_mysql_packet(&mut self.stream).await.map_err(|e| {
                                self.broken = true;
                                e
                            })?;
                            write_mysql_packet(client, s, &eof).await?;
                        }
                        if num_cols > 0 {
                            for _ in 0..num_cols {
                                let (s, p) = read_mysql_packet(&mut self.stream).await.map_err(|e| {
                                    self.broken = true;
                                    e
                                })?;
                                write_mysql_packet(client, s, &p).await?;
                            }
                            let (s, eof) = read_mysql_packet(&mut self.stream).await.map_err(|e| {
                                self.broken = true;
                                e
                            })?;
                            write_mysql_packet(client, s, &eof).await?;
                        }
                    } else {
                        let status = ok_status_flags(&first);
                        in_trans = (status & SERVER_STATUS_IN_TRANS) != 0;
                        more_results = (status & SERVER_MORE_RESULTS_EXISTS) != 0;
                    }
                }
                Some(0xff) => {
                    // ERR ends the command.
                }
                Some(0xfe) if first.len() < 9 => {
                    let status = eof_status_flags(&first);
                    in_trans = (status & SERVER_STATUS_IN_TRANS) != 0;
                    more_results = (status & SERVER_MORE_RESULTS_EXISTS) != 0;
                }
                Some(_) => {
                    if cmd_byte == 0x04 {
                        // COM_FIELD_LIST: column definitions until EOF.
                        loop {
                            let (s, p) = read_mysql_packet(&mut self.stream).await.map_err(|e| {
                                self.broken = true;
                                e
                            })?;
                            write_mysql_packet(client, s, &p).await?;
                            if (p.first() == Some(&0xfe) && p.len() < 9) || p.first() == Some(&0xff)
                            {
                                break;
                            }
                        }
                    } else {
                        // Standard resultset (text or binary).
                        let (col_count, _) = read_lenenc_int(&first);
                        for _ in 0..col_count {
                            let (s, p) = read_mysql_packet(&mut self.stream).await.map_err(|e| {
                                self.broken = true;
                                e
                            })?;
                            write_mysql_packet(client, s, &p).await?;
                        }
                        let (s, eof) = read_mysql_packet(&mut self.stream).await.map_err(|e| {
                            self.broken = true;
                            e
                        })?;
                        write_mysql_packet(client, s, &eof).await?;
                        if eof.first() != Some(&0xff) {
                            loop {
                                let (s, rp) =
                                    read_mysql_packet(&mut self.stream).await.map_err(|e| {
                                        self.broken = true;
                                        e
                                    })?;
                                write_mysql_packet(client, s, &rp).await?;
                                if rp.first() == Some(&0xfe) && rp.len() < 9 {
                                    let status = eof_status_flags(&rp);
                                    in_trans = (status & SERVER_STATUS_IN_TRANS) != 0;
                                    more_results = (status & SERVER_MORE_RESULTS_EXISTS) != 0;
                                    break;
                                }
                                if rp.first() == Some(&0xff) {
                                    break;
                                }
                            }
                        }
                    }
                }
                None => {}
            }
            if !more_results {
                break;
            }
        }
        Ok(ForwardOutcome {
            in_trans,
            prepared_stmt_id,
        })
    }
}

// ---------------------------------------------------------------------------
// LAN Client Proxy for MySQL
// ---------------------------------------------------------------------------

pub struct MySqlLanAuthConfig {
    pub manager: std::sync::Arc<super::DbSourceManager>,
    pub row: DataSourceRow,
    pub lan_username: String,
    pub lan_password: String,
    pub wait_timeout: Duration,
}

pub async fn serve_mysql_client(
    mut client: TcpStream,
    cfg: MySqlLanAuthConfig,
    client_id: u64,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);

    // Fixed advertised version avoids opening an upstream session before the
    // LAN client has passed local authentication.
    let server_version = "8.0.36";

    // 1. Send Initial Handshake v10 (mysql_native_password, no TLS on LAN port).
    let mut scramble = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut scramble);
    let caps: u32 = CLIENT_LONG_PASSWORD
        | CLIENT_FOUND_ROWS
        | CLIENT_LONG_FLAG
        | CLIENT_CONNECT_WITH_DB
        | CLIENT_PROTOCOL_41
        | CLIENT_TRANSACTIONS
        | CLIENT_SECURE_CONNECTION
        | CLIENT_MULTI_STATEMENTS
        | CLIENT_MULTI_RESULTS
        | CLIENT_PS_MULTI_RESULTS
        | CLIENT_PLUGIN_AUTH
        | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;
    let greeting = build_handshake_v10(&server_version, client_id as u32, caps, &scramble);
    write_mysql_packet(&mut client, 0, &greeting).await?;

    // 2. Read client HandshakeResponse41.
    let (seq, auth_pkt) = read_mysql_packet(&mut client).await?;
    let parsed = parse_handshake_response41(&auth_pkt)?;
    let mut auth_resp = parsed.auth_response;
    let mut next_seq = seq.wrapping_add(1);
    if parsed.plugin != "mysql_native_password" && !cfg.lan_password.is_empty() {
        let mut sw = Vec::new();
        sw.push(0xfe);
        sw.extend_from_slice(b"mysql_native_password\0");
        sw.extend_from_slice(&scramble);
        sw.push(0);
        write_mysql_packet(&mut client, next_seq, &sw).await?;
        let (rseq, rbody) = read_mysql_packet(&mut client).await?;
        auth_resp = rbody;
        next_seq = rseq.wrapping_add(1);
    }

    let user_ok = cfg.lan_username.is_empty() || parsed.username == cfg.lan_username;
    let expected = mysql_native_scramble(&cfg.lan_password, &scramble);
    let pw_ok = !cfg.lan_password.is_empty()
        && auth_resp.len() == expected.len()
        && constant_time_bytes_eq(&auth_resp, &expected);
    if !user_ok || !pw_ok {
        let err = build_err_packet(
            1045,
            "28000",
            "Access denied: 局域网数据库网关用户名或连接密码错误",
        );
        let _ = write_mysql_packet(&mut client, next_seq, &err).await;
        let _ = client.shutdown().await;
        return Err(format!("auth_failed:user={}", parsed.username));
    }

    let requested_db = parsed.database.as_deref().filter(|s| !s.is_empty());
    if let Err(msg) = cfg.row.resolve_database(requested_db) {
        let err = build_err_packet(
            1044,
            "42000",
            &format!("数据库 {} 不允许访问：{msg}", requested_db.unwrap_or("")),
        );
        let _ = write_mysql_packet(&mut client, next_seq, &err).await;
        let _ = client.shutdown().await;
        return Err(format!("db_forbidden:{}", requested_db.unwrap_or("")));
    }
    let mut pool = match cfg
        .manager
        .wire_pool_for_database(&cfg.row, requested_db)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            let msg = e.message;
            let err = build_err_packet(2013, "HY000", &msg);
            let _ = write_mysql_packet(&mut client, next_seq, &err).await;
            let _ = client.shutdown().await;
            return Err(msg);
        }
    };

    write_mysql_packet(&mut client, next_seq, &build_ok_packet(0, 0, 2)).await?;

    // 3. Command multiplexing loop.
    let mut pinned: Option<PooledWire> = None;
    let mut in_trans = false;
    // Prepared statement ids are local to one upstream session, so the session
    // that answered COM_STMT_PREPARE must stay pinned until every statement
    // prepared by this client is closed (otherwise COM_STMT_EXECUTE lands on
    // another pooled session and fails with "Unknown prepared statement
    // handler").
    let mut open_stmts: std::collections::HashSet<u32> = std::collections::HashSet::new();

    loop {
        let (cseq, cmd_pkt) = match read_mysql_packet(&mut client).await {
            Ok(p) => p,
            Err(_) => break,
        };
        if cmd_pkt.is_empty() {
            break;
        }
        let cmd = cmd_pkt[0];
        if cmd == 0x01 {
            // COM_QUIT
            break;
        }
        let read_only = match cfg.manager.lan_effective_read_only(&cfg.row.id) {
            Ok(v) => v,
            Err(msg) => {
                let _ = write_mysql_packet(
                    &mut client,
                    cseq.wrapping_add(1),
                    &build_err_packet(2013, "HY000", &msg),
                )
                .await;
                break;
            }
        };
        if cmd == 0x0e {
            // COM_PING
            if write_mysql_packet(&mut client, cseq.wrapping_add(1), &build_ok_packet(0, 0, 2))
                .await
                .is_err()
            {
                break;
            }
            continue;
        }
        if cmd == 0x02 {
            // COM_INIT_DB: switch to the persistent upstream pool bound to the
            // target database instead of mutating a shared upstream session.
            let target_db = String::from_utf8_lossy(&cmd_pkt[1..]).trim().to_string();
            let requested = if target_db.is_empty() {
                None
            } else {
                Some(target_db.as_str())
            };
            let err_msg = if pinned.is_some() || in_trans {
                Some("事务或预编译语句未结束时不支持切换数据库".to_string())
            } else {
                cfg.row.resolve_database(requested).err()
            };
            if let Some(msg) = err_msg {
                let err = build_err_packet(1044, "42000", &msg);
                if write_mysql_packet(&mut client, cseq.wrapping_add(1), &err)
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            match cfg
                .manager
                .wire_pool_for_database(&cfg.row, requested)
                .await
            {
                Ok(next_pool) => {
                    pool = next_pool;
                    if write_mysql_packet(&mut client, cseq.wrapping_add(1), &build_ok_packet(0, 0, 2))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    let err = build_err_packet(2013, "HY000", &e.message);
                    if write_mysql_packet(&mut client, cseq.wrapping_add(1), &err)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            continue;
        }

        if read_only {
            match cmd {
                0x03 | 0x16 => {
                    // COM_QUERY / COM_STMT_PREPARE: enforce the read-only SQL policy.
                    let sql = String::from_utf8_lossy(&cmd_pkt[1..]);
                    if let Err(msg) = check_lan_readonly_sql(&sql, true) {
                        let err = build_err_packet(1792, "25006", &msg);
                        if write_mysql_packet(&mut client, cseq.wrapping_add(1), &err)
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                }
                0x17 | 0x19 | 0x1a | 0x1d | 0x04 => {}
                _ => {
                    let err = build_err_packet(
                        1792,
                        "25006",
                        "当前连接为只读模式，禁止执行该数据库命令",
                    );
                    if write_mysql_packet(&mut client, cseq.wrapping_add(1), &err)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
            }
        }

        let mut from_pinned = false;
        let mut guard = match pinned.take() {
            Some(g) => {
                from_pinned = true;
                g
            }
            None => match pool.acquire(cfg.wait_timeout).await {
                Ok(g) => g,
                Err(e) => {
                    let err = build_err_packet(2013, "HY000", &e);
                    if write_mysql_packet(&mut client, cseq.wrapping_add(1), &err)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
            },
        };

        if read_only && cmd == 0x17 {
            let stmt_id = if cmd_pkt.len() >= 5 {
                u32::from_le_bytes(cmd_pkt[1..5].try_into().unwrap())
            } else {
                0
            };
            let allowed = matches!(
                guard.as_ref(),
                WireSession::MySql(ms) if ms.prepared_stmt_readonly_safe(stmt_id) == Some(true)
            );
            if !allowed {
                if from_pinned {
                    pinned = Some(guard);
                } else {
                    guard.return_clean().await;
                }
                let err = build_err_packet(
                    1792,
                    "25006",
                    "当前连接为只读模式，禁止执行写操作（预编译语句）",
                );
                if write_mysql_packet(&mut client, cseq.wrapping_add(1), &err)
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
        }

        let in_trans_snapshot = in_trans;
        let res = async {
            let WireSession::MySql(ms) = guard.as_mut() else {
                return Err("内部错误：连接类型不匹配".to_string());
            };
            if !in_trans_snapshot && ms.is_session_read_only() != read_only {
                ms.set_session_read_only(read_only).await?;
            }
            let outcome = ms.forward_command(&cmd_pkt, &mut client).await?;
            Ok::<ForwardOutcome, String>(outcome)
        }
        .await;

        match res {
            Ok(outcome) => {
                // COM_STMT_CLOSE carries no response, so it has no status flags
                // to report; keep the previous transaction state instead of
                // clearing `in_trans` (which would unpin an active transaction
                // whenever a client closes a statement inside it).
                if cmd != 0x19 {
                    in_trans = outcome.in_trans;
                }
                if let Some(id) = outcome.prepared_stmt_id {
                    open_stmts.insert(id);
                }
                match cmd {
                    0x19 if cmd_pkt.len() >= 5 => {
                        let id = u32::from_le_bytes(cmd_pkt[1..5].try_into().unwrap());
                        open_stmts.remove(&id);
                    }
                    // COM_RESET_CONNECTION drops every prepared statement.
                    0x1f => open_stmts.clear(),
                    _ => {}
                }
                if in_trans || !open_stmts.is_empty() {
                    pinned = Some(guard);
                } else {
                    guard.return_clean().await;
                }
            }
            Err(e) => {
                let broken = matches!(guard.as_ref(), WireSession::MySql(ms) if ms.is_broken());
                if broken || !open_stmts.is_empty() {
                    guard.discard();
                } else {
                    guard.return_clean().await;
                }
                let _ = write_mysql_packet(
                    &mut client,
                    cseq.wrapping_add(1),
                    &build_err_packet(2013, "HY000", &e),
                )
                .await;
                break;
            }
        }
    }

    if let Some(mut guard) = pinned.take() {
        let mut ok = true;
        if let WireSession::MySql(ms) = guard.as_mut() {
            if in_trans && ms.execute_simple("ROLLBACK").await.is_err() {
                ok = false;
            }
            // Close statements this client left open so the session can go
            // back to the pool without leaking server-side statement handles
            // or growing `prepared_stmts` across clients.
            while ok {
                let Some(id) = open_stmts.iter().next().copied() else {
                    break;
                };
                if ms.close_prepared_statement(id).await.is_err() {
                    ok = false;
                    break;
                }
                open_stmts.remove(&id);
            }
        }
        if ok {
            guard.return_clean().await;
        } else {
            guard.discard();
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// MySQL Packet & Auth Helpers
// ---------------------------------------------------------------------------

struct ServerHandshake {
    server_caps: u32,
    scramble: Vec<u8>,
    auth_plugin: String,
}

fn parse_handshake_v10(pkt: &[u8]) -> Result<ServerHandshake, String> {
    if pkt.is_empty() {
        return Err("MySQL 握手报文为空".into());
    }
    if pkt[0] == 0xff {
        return Err(parse_err_packet(pkt));
    }
    if pkt[0] != 0x0a {
        return Err(format!("不支持的 MySQL 握手协议版本：{}", pkt[0]));
    }
    let rest = &pkt[1..];
    let z = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| "MySQL 握手报文缺少版本号".to_string())?;
    let mut pos = 1 + z + 1 + 4; // skip version + NUL + connection_id
    if pos + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10 > pkt.len() {
        return Err("MySQL 握手报文过短".into());
    }
    let mut scramble = pkt[pos..pos + 8].to_vec();
    pos += 8 + 1; // + filler
    let caps_low = u16::from_le_bytes([pkt[pos], pkt[pos + 1]]) as u32;
    pos += 2 + 1 + 2; // + charset + status
    let caps_high = u16::from_le_bytes([pkt[pos], pkt[pos + 1]]) as u32;
    pos += 2;
    let server_caps = caps_low | (caps_high << 16);
    let auth_len = pkt[pos] as usize;
    pos += 1 + 10; // reserved

    let part2_len = auth_len.saturating_sub(8).max(13);
    if pos < pkt.len() {
        let avail = (pkt.len() - pos).min(part2_len);
        let slice = &pkt[pos..pos + avail];
        let trimmed = slice.strip_suffix(&[0]).unwrap_or(slice);
        scramble.extend_from_slice(trimmed);
        pos += avail;
    }
    let auth_plugin = if (server_caps & CLIENT_PLUGIN_AUTH) != 0 && pos < pkt.len() {
        let rest = &pkt[pos..];
        let pz = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        String::from_utf8_lossy(&rest[..pz]).into_owned()
    } else {
        "mysql_native_password".to_string()
    };

    Ok(ServerHandshake {
        server_caps,
        scramble,
        auth_plugin,
    })
}

fn build_handshake_v10(version: &str, conn_id: u32, caps: u32, scramble: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x0a);
    out.extend_from_slice(version.as_bytes());
    out.push(0);
    out.extend_from_slice(&conn_id.to_le_bytes());
    out.extend_from_slice(&scramble[..8]);
    out.push(0);
    out.extend_from_slice(&(caps as u16).to_le_bytes());
    out.push(45); // utf8mb4
    out.extend_from_slice(&2u16.to_le_bytes()); // SERVER_STATUS_AUTOCOMMIT
    out.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
    out.push(21); // auth_plugin_data_len
    out.extend_from_slice(&[0u8; 10]);
    out.extend_from_slice(&scramble[8..20]);
    out.push(0);
    out.extend_from_slice(b"mysql_native_password\0");
    out
}

struct ClientHandshake {
    username: String,
    auth_response: Vec<u8>,
    database: Option<String>,
    plugin: String,
}

fn parse_handshake_response41(pkt: &[u8]) -> Result<ClientHandshake, String> {
    if pkt.len() < 32 {
        return Err("MySQL 客户端握手报文过短".into());
    }
    let caps = u32::from_le_bytes(pkt[0..4].try_into().unwrap());
    let mut pos = 32;
    let z = pkt[pos..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| "MySQL 握手缺少用户名".to_string())?;
    let username = String::from_utf8_lossy(&pkt[pos..pos + z]).into_owned();
    pos += z + 1;

    let auth_response = if (caps & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) != 0 {
        let (len, used) = read_lenenc_int(&pkt[pos..]);
        pos += used;
        let len = (len as usize).min(pkt.len().saturating_sub(pos));
        let slice = pkt[pos..pos + len].to_vec();
        pos += len;
        slice
    } else if (caps & CLIENT_SECURE_CONNECTION) != 0 {
        let len = pkt.get(pos).copied().unwrap_or(0) as usize;
        pos += 1;
        let len = len.min(pkt.len().saturating_sub(pos));
        let slice = pkt[pos..pos + len].to_vec();
        pos += len;
        slice
    } else {
        let z = pkt[pos..].iter().position(|&b| b == 0).unwrap_or(0);
        let slice = pkt[pos..pos + z].to_vec();
        pos += z + 1;
        slice
    };

    let database = if (caps & CLIENT_CONNECT_WITH_DB) != 0 && pos < pkt.len() {
        let z = pkt[pos..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(pkt.len() - pos);
        let db = String::from_utf8_lossy(&pkt[pos..pos + z]).into_owned();
        pos += (z + 1).min(pkt.len() - pos);
        if db.is_empty() {
            None
        } else {
            Some(db)
        }
    } else {
        None
    };

    let plugin = if (caps & CLIENT_PLUGIN_AUTH) != 0 && pos < pkt.len() {
        let z = pkt[pos..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(pkt.len() - pos);
        String::from_utf8_lossy(&pkt[pos..pos + z]).into_owned()
    } else {
        "mysql_native_password".to_string()
    };

    Ok(ClientHandshake {
        username,
        auth_response,
        database,
        plugin,
    })
}

fn mysql_native_scramble(password: &str, seed: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = Sha1::digest(password.as_bytes());
    let stage2 = Sha1::digest(stage1);
    let mut hasher = Sha1::new();
    hasher.update(seed);
    hasher.update(stage2);
    let mask = hasher.finalize();
    stage1.iter().zip(mask.iter()).map(|(a, b)| a ^ b).collect()
}

fn caching_sha2_scramble(password: &str, seed: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = Sha256::digest(password.as_bytes());
    let stage2 = Sha256::digest(stage1);
    let mut hasher = Sha256::new();
    hasher.update(stage2);
    hasher.update(seed);
    let mask = hasher.finalize();
    stage1.iter().zip(mask.iter()).map(|(a, b)| a ^ b).collect()
}

fn compute_mysql_auth(plugin: &str, password: &str, seed: &[u8]) -> Vec<u8> {
    match plugin {
        "caching_sha2_password" => caching_sha2_scramble(password, seed),
        "mysql_clear_password" => {
            let mut v = password.as_bytes().to_vec();
            v.push(0);
            v
        }
        _ => mysql_native_scramble(password, seed),
    }
}

fn constant_time_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let a_hex = hex::encode(a);
    let b_hex = hex::encode(b);
    constant_time_eq(&a_hex, &b_hex)
}

async fn read_mysql_packet<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<(u8, Vec<u8>), String> {
    let mut full = Vec::new();
    let mut last_seq;
    loop {
        let mut hdr = [0u8; 4];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|e| format!("读取 MySQL 报文头失败：{e}"))?;
        let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
        last_seq = hdr[3];
        if len > 0 {
            let start = full.len();
            full.resize(start + len, 0);
            stream
                .read_exact(&mut full[start..start + len])
                .await
                .map_err(|e| format!("读取 MySQL 报文体失败：{e}"))?;
        }
        if len < 0x00ff_ffff {
            break;
        }
    }
    Ok((last_seq, full))
}

async fn write_mysql_packet<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    mut seq: u8,
    payload: &[u8],
) -> Result<(), String> {
    let mut offset = 0usize;
    loop {
        let chunk_len = (payload.len() - offset).min(0x00ff_ffff);
        let hdr = [
            (chunk_len & 0xff) as u8,
            ((chunk_len >> 8) & 0xff) as u8,
            ((chunk_len >> 16) & 0xff) as u8,
            seq,
        ];
        stream
            .write_all(&hdr)
            .await
            .map_err(|e| format!("写入 MySQL 报文头失败：{e}"))?;
        if chunk_len > 0 {
            stream
                .write_all(&payload[offset..offset + chunk_len])
                .await
                .map_err(|e| format!("写入 MySQL 报文体失败：{e}"))?;
        }
        offset += chunk_len;
        seq = seq.wrapping_add(1);
        if chunk_len < 0x00ff_ffff {
            break;
        }
    }
    stream
        .flush()
        .await
        .map_err(|e| format!("刷新 MySQL 报文失败：{e}"))
}

fn build_ok_packet(affected: u64, last_insert_id: u64, status: u16) -> Vec<u8> {
    let mut out = vec![0x00];
    write_lenenc_int(&mut out, affected);
    write_lenenc_int(&mut out, last_insert_id);
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_err_packet(code: u16, sql_state: &str, message: &str) -> Vec<u8> {
    let mut out = vec![0xff];
    out.extend_from_slice(&code.to_le_bytes());
    out.push(b'#');
    let mut state = sql_state.as_bytes().to_vec();
    state.resize(5, b'0');
    out.extend_from_slice(&state[..5]);
    out.extend_from_slice(message.as_bytes());
    out
}

/// Parse a `COM_STMT_PREPARE_OK` packet body.
///
/// Standard MySQL sends 12 bytes (status + statement_id(4) + num_columns(2) +
/// num_params(2) + filler(1) + warning_count(2)); engines such as Apache
/// Doris send 10 bytes (omitting warning_count). Only status through filler
/// are needed here; requiring the filler byte to be 0x00 keeps a plain OK
/// packet from being misread as a PREPARE_OK response.
fn parse_prepare_ok(first: &[u8]) -> Option<(u32, u16, u16)> {
    if first.len() < 10 || first[0] != 0x00 || first[9] != 0x00 {
        return None;
    }
    let stmt_id = u32::from_le_bytes(first[1..5].try_into().ok()?);
    let num_cols = u16::from_le_bytes([first[5], first[6]]);
    let num_params = u16::from_le_bytes([first[7], first[8]]);
    Some((stmt_id, num_cols, num_params))
}

/// Whether an error returned for `SET SESSION TRANSACTION READ ONLY/WRITE`
/// means the upstream engine does not understand the statement at all.
/// Doris / StarRocks answer with a syntax error, unknown system variable,
/// or a generic ERROR 1105 carrying "not supported" in the message.
fn is_unsupported_session_tx_error(err: &str) -> bool {
    let code = err
        .strip_prefix("ERROR ")
        .and_then(|rest| rest.split(':').next())
        .and_then(|c| c.trim().parse::<u16>().ok());
    if matches!(code, Some(1064 | 1193 | 1235 | 1295)) {
        return true;
    }
    let lower = err.to_ascii_lowercase();
    lower.contains("not support")
        || lower.contains("unsupported")
        || lower.contains("does't support")
        || lower.contains("doesn't support")
}

fn parse_err_packet(pkt: &[u8]) -> String {
    if pkt.len() < 3 {
        return "MySQL 返回错误".into();
    }
    let code = u16::from_le_bytes([pkt[1], pkt[2]]);
    let msg_start = if pkt.get(3) == Some(&b'#') && pkt.len() >= 9 {
        9
    } else {
        3
    };
    let msg = String::from_utf8_lossy(&pkt[msg_start..]);
    format!("ERROR {code}: {msg}")
}

fn ok_status_flags(pkt: &[u8]) -> u16 {
    if pkt.is_empty() || pkt[0] != 0x00 {
        return 0;
    }
    let (_, u1) = read_lenenc_int(&pkt[1..]);
    let (_, u2) = read_lenenc_int(&pkt[1 + u1..]);
    let pos = 1 + u1 + u2;
    if pos + 2 <= pkt.len() {
        u16::from_le_bytes([pkt[pos], pkt[pos + 1]])
    } else {
        0
    }
}

fn eof_status_flags(pkt: &[u8]) -> u16 {
    if pkt.len() >= 5 && pkt[0] == 0xfe {
        u16::from_le_bytes([pkt[3], pkt[4]])
    } else {
        0
    }
}

fn write_lenenc_int(buf: &mut Vec<u8>, n: u64) {
    if n < 251 {
        buf.push(n as u8);
    } else if n < 65536 {
        buf.push(0xfc);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n < 16_777_216 {
        buf.push(0xfd);
        buf.push((n & 0xff) as u8);
        buf.push(((n >> 8) & 0xff) as u8);
        buf.push(((n >> 16) & 0xff) as u8);
    } else {
        buf.push(0xfe);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

fn read_lenenc_int(data: &[u8]) -> (u64, usize) {
    if data.is_empty() {
        return (0, 0);
    }
    match data[0] {
        v @ 0..=250 => (v as u64, 1),
        0xfc if data.len() >= 3 => (u16::from_le_bytes([data[1], data[2]]) as u64, 3),
        0xfd if data.len() >= 4 => (
            (data[1] as u64) | ((data[2] as u64) << 8) | ((data[3] as u64) << 16),
            4,
        ),
        0xfe if data.len() >= 9 => (u64::from_le_bytes(data[1..9].try_into().unwrap()), 9),
        _ => (0, 1),
    }
}

fn skip_lenenc_str(data: &[u8], pos: &mut usize) -> String {
    if *pos >= data.len() {
        return String::new();
    }
    if data[*pos] == 0xfb {
        *pos += 1;
        return String::new();
    }
    let (len, used) = read_lenenc_int(&data[*pos..]);
    *pos += used;
    let end = (*pos + len as usize).min(data.len());
    let s = String::from_utf8_lossy(&data[*pos..end]).into_owned();
    *pos = end;
    s
}

fn parse_column_def(pkt: &[u8]) -> (String, u8) {
    let mut pos = 0;
    let _catalog = skip_lenenc_str(pkt, &mut pos);
    let _schema = skip_lenenc_str(pkt, &mut pos);
    let _table = skip_lenenc_str(pkt, &mut pos);
    let _org_table = skip_lenenc_str(pkt, &mut pos);
    let name = skip_lenenc_str(pkt, &mut pos);
    let _org_name = skip_lenenc_str(pkt, &mut pos);
    // fixed-length fields: 0x0c (1) + charset (2) + col_len (4) + col_type (1)
    let col_type = pkt.get(pos + 7).copied().unwrap_or(0xfd);
    (name, col_type)
}

fn parse_text_row(pkt: &[u8], col_types: &[u8]) -> Vec<Value> {
    let mut pos = 0;
    let mut out = Vec::with_capacity(col_types.len());
    for &ctype in col_types {
        if pos >= pkt.len() {
            break;
        }
        if pkt[pos] == 0xfb {
            pos += 1;
            out.push(Value::Null);
            continue;
        }
        let raw = skip_lenenc_str(pkt, &mut pos);
        let val = match ctype {
            0x01 | 0x02 | 0x03 | 0x08 | 0x09 => raw
                .parse::<i64>()
                .map(|n| json!(n))
                .unwrap_or_else(|_| Value::String(raw)),
            0x04 | 0x05 => raw
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(|f| json!(f))
                .unwrap_or_else(|| Value::String(raw)),
            0xf5 => serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| Value::String(raw)),
            _ => Value::String(raw),
        };
        out.push(val);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_ok_accepts_mysql_and_doris_lengths_but_rejects_short_packets() {
        let mut mysql = vec![0u8; 12];
        mysql[1..5].copy_from_slice(&7u32.to_le_bytes());
        mysql[5..7].copy_from_slice(&2u16.to_le_bytes());
        mysql[7..9].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(parse_prepare_ok(&mysql), Some((7, 2, 1)));
        // Doris omits warning_count: 10 bytes total.
        assert_eq!(parse_prepare_ok(&mysql[..10]), Some((7, 2, 1)));
        // 9 bytes lacks the filler byte and must not be parsed.
        assert_eq!(parse_prepare_ok(&mysql[..9]), None);
        // Non-zero filler is not a PREPARE_OK.
        let mut bad = mysql.clone();
        bad[9] = 0x01;
        assert_eq!(parse_prepare_ok(&bad), None);
        // A plain OK packet (7 bytes) is never treated as PREPARE_OK.
        assert_eq!(parse_prepare_ok(&[0x00, 0, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn session_tx_error_classification_is_narrow() {
        assert!(is_unsupported_session_tx_error(
            "ERROR 1064: You have an error in your SQL syntax"
        ));
        assert!(is_unsupported_session_tx_error(
            "ERROR 1193: Unknown system variable 'transaction_read_only'"
        ));
        assert!(is_unsupported_session_tx_error(
            "ERROR 1105: errCode = 2, detailMessage = SET TRANSACTION is not supported"
        ));
        assert!(is_unsupported_session_tx_error(
            "ERROR 1105: Set statement does't support non-constant expr"
        ));
        // Real failures must surface instead of silently degrading.
        assert!(!is_unsupported_session_tx_error(
            "ERROR 1044: Access denied for user 'svc'@'%' to database 'appdb'"
        ));
        assert!(!is_unsupported_session_tx_error(
            "ERROR 1227: Access denied; you need (at least one of) the SUPER privilege(s)"
        ));
        assert!(!is_unsupported_session_tx_error(
            "ERROR 1317: Query execution was interrupted"
        ));
    }
}

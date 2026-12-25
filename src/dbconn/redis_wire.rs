//! Redis RESP2/RESP3 wire-protocol client, persistent session and LAN proxy.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::crypto::constant_time_eq;
use crate::models::DataSourceRow;

use super::wire::{PooledWire, WirePool, WireSession};

pub struct RedisWireSession {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
    broken: bool,
}

impl RedisWireSession {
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
        let addr = format!("{}:{}", row.host, row.port);
        let tcp = timeout(t, TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("连接 Redis 超时（{connect_secs} 秒）"))?
            .map_err(|e| format!("连接 Redis 失败：{e}"))?;
        let _ = tcp.set_nodelay(true);

        let (r, w) = tcp.into_split();
        let mut sess = Self {
            reader: BufReader::new(r),
            writer: w,
            broken: false,
        };

        if let Some(pw) = password {
            let args: Vec<&[u8]> = if row.username.is_empty() {
                vec![b"AUTH", pw.as_bytes()]
            } else {
                vec![b"AUTH", row.username.as_bytes(), pw.as_bytes()]
            };
            let raw = encode_resp_array(&args);
            let reply = timeout(t, sess.roundtrip(&raw))
                .await
                .map_err(|_| "Redis 认证超时".to_string())??;
            if reply.starts_with(b"-") {
                return Err(format!("连接 Redis 失败：{}", resp_err_text(&reply)));
            }
        }

        let db_name = database_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| row.database_name.trim());
        if let Ok(db_idx) = db_name.parse::<u32>() {
            if db_idx > 0 {
                let idx_s = db_idx.to_string();
                let raw = encode_resp_array(&[b"SELECT", idx_s.as_bytes()]);
                let reply = timeout(t, sess.roundtrip(&raw))
                    .await
                    .map_err(|_| "Redis SELECT 超时".to_string())??;
                if reply.starts_with(b"-") {
                    return Err(format!("Redis SELECT 失败：{}", resp_err_text(&reply)));
                }
            }
        }

        timeout(t, sess.ping())
            .await
            .map_err(|_| "Redis 探测超时".to_string())??;
        Ok(sess)
    }

    pub async fn ping(&mut self) -> Result<(), String> {
        let raw = encode_resp_array(&[b"PING"]);
        let reply = self.roundtrip(&raw).await?;
        if reply.starts_with(b"-") {
            return Err(resp_err_text(&reply));
        }
        Ok(())
    }

    async fn roundtrip(&mut self, cmd_bytes: &[u8]) -> Result<Vec<u8>, String> {
        if let Err(e) = self.writer.write_all(cmd_bytes).await {
            self.broken = true;
            return Err(format!("写入 Redis 失败：{e}"));
        }
        if let Err(e) = self.writer.flush().await {
            self.broken = true;
            return Err(format!("刷新 Redis 失败：{e}"));
        }
        match read_resp_frame(&mut self.reader).await {
            Ok(bytes) => Ok(bytes),
            Err(e) => {
                self.broken = true;
                Err(e)
            }
        }
    }
}

pub struct RedisLanAuthConfig {
    pub manager: Arc<super::DbSourceManager>,
    pub row: DataSourceRow,
    pub lan_username: String,
    pub lan_password: String,
    pub wait_timeout: Duration,
}

/// Commands that never mutate Redis data and may run in read-only mode.
fn redis_read_command_allowed(args: &[Vec<u8>]) -> bool {
    let Some(first) = args.first() else {
        return false;
    };
    let op = first.to_ascii_uppercase();
    if op == b"CONFIG" {
        return args
            .get(1)
            .map(|a| a.eq_ignore_ascii_case(b"GET"))
            .unwrap_or(false);
    }
    matches!(
        op.as_slice(),
        b"GET"
            | b"MGET"
            | b"STRLEN"
            | b"EXISTS"
            | b"TYPE"
            | b"TTL"
            | b"PTTL"
            | b"KEYS"
            | b"SCAN"
            | b"RANDOMKEY"
            | b"HGET"
            | b"HMGET"
            | b"HGETALL"
            | b"HKEYS"
            | b"HVALS"
            | b"HLEN"
            | b"HEXISTS"
            | b"HSCAN"
            | b"HRANDFIELD"
            | b"LRANGE"
            | b"LLEN"
            | b"LINDEX"
            | b"LPOS"
            | b"SMEMBERS"
            | b"SCARD"
            | b"SISMEMBER"
            | b"SMISMEMBER"
            | b"SRANDMEMBER"
            | b"SSCAN"
            | b"ZRANGE"
            | b"ZRANGEBYSCORE"
            | b"ZREVRANGE"
            | b"ZREVRANGEBYSCORE"
            | b"ZRANGEBYLEX"
            | b"ZREVRANGEBYLEX"
            | b"ZCARD"
            | b"ZCOUNT"
            | b"ZLEXCOUNT"
            | b"ZSCORE"
            | b"ZMSCORE"
            | b"ZRANK"
            | b"ZREVRANK"
            | b"ZSCAN"
            | b"ZRANDMEMBER"
            | b"XRANGE"
            | b"XREVRANGE"
            | b"XLEN"
            | b"XREAD"
            | b"XPENDING"
            | b"XINFO"
            | b"PFCOUNT"
            | b"GEODIST"
            | b"GEOPOS"
            | b"GEOHASH"
            | b"GEOSEARCH"
            | b"DBSIZE"
            | b"INFO"
            | b"TIME"
            | b"LASTSAVE"
            | b"COMMAND"
            | b"CLIENT"
            | b"MEMORY"
            | b"LATENCY"
            | b"SLOWLOG"
            | b"ROLE"
    )
}

pub async fn serve_redis_client(
    client: TcpStream,
    cfg: RedisLanAuthConfig,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    let (cr, mut cw) = client.into_split();
    let mut reader = BufReader::new(cr);

    let mut authenticated = false;
    let mut pool: Option<Arc<WirePool>> = None;
    let mut pinned: Option<PooledWire> = None;
    let mut in_multi = false;

    loop {
        let cmd = match read_client_command(&mut reader).await {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(e) => {
                let _ = cw
                    .write_all(format!("-ERR protocol error: {e}\r\n").as_bytes())
                    .await;
                break;
            }
        };
        if cmd.args.is_empty() {
            continue;
        }
        let op = cmd.args[0].to_ascii_uppercase();

        if op == b"QUIT" {
            let _ = cw.write_all(b"+OK\r\n").await;
            let _ = cw.flush().await;
            break;
        }

        if op == b"AUTH" {
            let ok = match cmd.args.len() {
                2 => {
                    let pw = std::str::from_utf8(&cmd.args[1]).unwrap_or("");
                    cfg.lan_username.is_empty()
                        && !cfg.lan_password.is_empty()
                        && constant_time_eq(pw, &cfg.lan_password)
                }
                3 => {
                    let user = std::str::from_utf8(&cmd.args[1]).unwrap_or("");
                    let pw = std::str::from_utf8(&cmd.args[2]).unwrap_or("");
                    let user_ok = cfg.lan_username.is_empty() || user == cfg.lan_username;
                    user_ok
                        && !cfg.lan_password.is_empty()
                        && constant_time_eq(pw, &cfg.lan_password)
                }
                _ => false,
            };
            if ok {
                authenticated = true;
                if cw.write_all(b"+OK\r\n").await.is_err() {
                    break;
                }
            } else {
                if cw
                    .write_all(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
                    .await
                    .is_err()
                {
                    break;
                }
                let _ = cw.flush().await;
                let _ = cw.shutdown().await;
                return Err("auth_failed:redis".into());
            }
            let _ = cw.flush().await;
            continue;
        }

        if op == b"HELLO" {
            // Handle HELLO [protover [AUTH username password] [SETNAME clientname]] locally.
            let mut idx = 1usize;
            if idx < cmd.args.len() && cmd.args[idx].iter().all(|b| b.is_ascii_digit()) {
                idx += 1;
            }
            let mut auth_failed = false;
            while idx < cmd.args.len() {
                let sub = cmd.args[idx].to_ascii_uppercase();
                if sub == b"AUTH" && idx + 2 < cmd.args.len() {
                    let user = std::str::from_utf8(&cmd.args[idx + 1]).unwrap_or("");
                    let pw = std::str::from_utf8(&cmd.args[idx + 2]).unwrap_or("");
                    let user_ok = cfg.lan_username.is_empty() || user == cfg.lan_username;
                    let pw_ok = !cfg.lan_password.is_empty()
                        && constant_time_eq(pw, &cfg.lan_password);
                    if user_ok && pw_ok {
                        authenticated = true;
                    } else {
                        auth_failed = true;
                    }
                    idx += 3;
                } else if sub == b"SETNAME" && idx + 1 < cmd.args.len() {
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            if auth_failed {
                let _ = cw
                    .write_all(b"-WRONGPASS invalid username-password pair\r\n")
                    .await;
                let _ = cw.flush().await;
                let _ = cw.shutdown().await;
                return Err("auth_failed:redis_hello".into());
            }
            if !authenticated {
                if cw
                    .write_all(b"-NOAUTH Authentication required.\r\n")
                    .await
                    .is_err()
                {
                    break;
                }
                let _ = cw.flush().await;
                continue;
            }
            let reply = encode_resp_array(&[
                b"server",
                b"redis",
                b"version",
                b"7.0.0",
                b"mode",
                b"standalone",
                b"role",
                b"master",
            ]);
            if cw.write_all(&reply).await.is_err() {
                break;
            }
            let _ = cw.flush().await;
            continue;
        }

        if !authenticated {
            if cw
                .write_all(b"-NOAUTH Authentication required.\r\n")
                .await
                .is_err()
            {
                break;
            }
            let _ = cw.flush().await;
            continue;
        }

        if matches!(
            op.as_slice(),
            b"SUBSCRIBE" | b"PSUBSCRIBE" | b"SSUBSCRIBE" | b"MONITOR"
        ) {
            if cw
                .write_all(
                    b"-ERR pubsub/monitor commands are not supported on shared LAN gateway\r\n",
                )
                .await
                .is_err()
            {
                break;
            }
            let _ = cw.flush().await;
            continue;
        }

        if op == b"PING" && cmd.args.len() == 1 && !in_multi {
            if cw.write_all(b"+PONG\r\n").await.is_err() {
                break;
            }
            let _ = cw.flush().await;
            continue;
        }

        if op == b"SELECT" && cmd.args.len() == 2 && !in_multi {
            let target = String::from_utf8_lossy(&cmd.args[1]).trim().to_string();
            let requested = if target.is_empty() {
                None
            } else {
                Some(target.as_str())
            };
            let err_msg = if pinned.is_some() {
                Some("SELECT not allowed inside a transaction".to_string())
            } else {
                cfg.row.resolve_database(requested).err()
            };
            if let Some(msg) = err_msg {
                if cw
                    .write_all(format!("-ERR {msg}\r\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                let _ = cw.flush().await;
                continue;
            }
            match cfg
                .manager
                .wire_pool_for_database(&cfg.row, requested)
                .await
            {
                Ok(next_pool) => {
                    pool = Some(next_pool);
                    if cw.write_all(b"+OK\r\n").await.is_err() {
                        break;
                    }
                    let _ = cw.flush().await;
                }
                Err(e) => {
                    if cw
                        .write_all(format!("-ERR {}\r\n", e.message).as_bytes())
                        .await
                        .is_err()
                    {
                        break;
                    }
                    let _ = cw.flush().await;
                }
            }
            continue;
        }

        let read_only = match cfg.manager.lan_effective_read_only(&cfg.row.id) {
            Ok(v) => v,
            Err(msg) => {
                if cw
                    .write_all(format!("-ERR {msg}\r\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                let _ = cw.flush().await;
                break;
            }
        };
        if read_only && !redis_read_command_allowed(&cmd.args) {
            let msg = "-ERR 当前连接为只读模式，禁止执行写命令\r\n";
            if cw.write_all(msg.as_bytes()).await.is_err() {
                break;
            }
            let _ = cw.flush().await;
            continue;
        }

        if pool.is_none() {
            match cfg.manager.wire_pool_for_database(&cfg.row, None).await {
                Ok(p) => pool = Some(p),
                Err(e) => {
                    let _ = cw
                        .write_all(format!("-ERR {}\r\n", e.message).as_bytes())
                        .await;
                    let _ = cw.flush().await;
                    continue;
                }
            }
        }
        let pool = pool.as_ref().expect("pool resolved");
        let mut guard = match pinned.take() {
            Some(g) => g,
            None => match pool.acquire(cfg.wait_timeout).await {
                Ok(g) => g,
                Err(e) => {
                    let _ = cw.write_all(format!("-ERR {e}\r\n").as_bytes()).await;
                    let _ = cw.flush().await;
                    continue;
                }
            },
        };

        let reply_res = {
            let WireSession::Redis(rs) = guard.as_mut() else {
                return Err("内部错误：连接类型不匹配".into());
            };
            rs.roundtrip(&cmd.raw_resp).await
        };

        match reply_res {
            Ok(reply) => {
                if op == b"MULTI" && reply.starts_with(b"+") {
                    in_multi = true;
                } else if (op == b"EXEC" || op == b"DISCARD") && in_multi {
                    in_multi = false;
                }
                if cw.write_all(&reply).await.is_err() {
                    guard.return_clean().await;
                    break;
                }
                let _ = cw.flush().await;
                if in_multi {
                    pinned = Some(guard);
                } else {
                    guard.return_clean().await;
                }
            }
            Err(e) => {
                let broken = matches!(guard.as_ref(), WireSession::Redis(rs) if rs.is_broken());
                if broken {
                    guard.discard();
                } else {
                    guard.return_clean().await;
                }
                let _ = cw.write_all(format!("-ERR {e}\r\n").as_bytes()).await;
                let _ = cw.flush().await;
                break;
            }
        }
    }

    if let Some(mut guard) = pinned.take() {
        let ok = match guard.as_mut() {
            WireSession::Redis(rs) => {
                if in_multi {
                    rs.roundtrip(&encode_resp_array(&[b"DISCARD"]))
                        .await
                        .is_ok()
                } else {
                    true
                }
            }
            _ => true,
        };
        if ok {
            guard.return_clean().await;
        } else {
            guard.discard();
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// RESP Framing Helpers
// ---------------------------------------------------------------------------

struct ClientCmd {
    args: Vec<Vec<u8>>,
    raw_resp: Vec<u8>,
}

async fn read_crlf_line<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>, String> {
    let mut line = Vec::new();
    let n = reader
        .read_until(b'\n', &mut line)
        .await
        .map_err(|e| format!("读取 Redis 行失败：{e}"))?;
    if n == 0 {
        return Ok(None);
    }
    if line.ends_with(b"\r\n") {
        line.truncate(line.len() - 2);
    } else if line.ends_with(b"\n") {
        line.truncate(line.len() - 1);
    }
    Ok(Some(line))
}

async fn read_client_command<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> Result<Option<ClientCmd>, String> {
    let Some(first) = read_crlf_line(reader).await? else {
        return Ok(None);
    };
    if first.is_empty() {
        return Ok(Some(ClientCmd {
            args: Vec::new(),
            raw_resp: Vec::new(),
        }));
    }
    if first[0] == b'*' {
        let count: isize = std::str::from_utf8(&first[1..])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| "无效的 RESP 数组长度".to_string())?;
        if count <= 0 {
            return Ok(Some(ClientCmd {
                args: Vec::new(),
                raw_resp: b"*0\r\n".to_vec(),
            }));
        }
        let count = count as usize;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let hdr = read_crlf_line(reader)
                .await?
                .ok_or_else(|| "RESP 报文意外结束".to_string())?;
            if !hdr.starts_with(b"$") {
                return Err("期望 RESP BulkString ($)".into());
            }
            let len: isize = std::str::from_utf8(&hdr[1..])
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| "无效的 BulkString 长度".to_string())?;
            if len < 0 {
                args.push(Vec::new());
            } else {
                let len = len as usize;
                let mut data = vec![0u8; len];
                reader
                    .read_exact(&mut data)
                    .await
                    .map_err(|e| format!("读取 BulkString 失败：{e}"))?;
                let mut crlf = [0u8; 2];
                reader
                    .read_exact(&mut crlf)
                    .await
                    .map_err(|e| format!("读取 BulkString 结尾失败：{e}"))?;
                args.push(data);
            }
        }
        let refs: Vec<&[u8]> = args.iter().map(|v| v.as_slice()).collect();
        let raw_resp = encode_resp_array(&refs);
        Ok(Some(ClientCmd { args, raw_resp }))
    } else {
        // Inline command (e.g. `PING\r\n` or `AUTH mypass\r\n`).
        let s = String::from_utf8_lossy(&first);
        let args: Vec<Vec<u8>> = s
            .split_whitespace()
            .map(|p| p.as_bytes().to_vec())
            .collect();
        let refs: Vec<&[u8]> = args.iter().map(|v| v.as_slice()).collect();
        let raw_resp = encode_resp_array(&refs);
        Ok(Some(ClientCmd { args, raw_resp }))
    }
}

fn read_resp_frame<'a, R: AsyncBufReadExt + Unpin + Send>(
    reader: &'a mut R,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
    Box::pin(async move {
        let line = read_crlf_line(reader)
            .await?
            .ok_or_else(|| "Redis 连接已关闭".to_string())?;
        if line.is_empty() {
            return Err("Redis 返回空行".into());
        }
        let mut out = Vec::with_capacity(line.len() + 2);
        out.extend_from_slice(&line);
        out.extend_from_slice(b"\r\n");

        match line[0] {
            b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' => Ok(out),
            b'$' | b'!' | b'=' => {
                let len: isize = std::str::from_utf8(&line[1..])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "无效的 Redis Bulk 长度".to_string())?;
                if len >= 0 {
                    let mut buf = vec![0u8; len as usize + 2];
                    reader
                        .read_exact(&mut buf)
                        .await
                        .map_err(|e| format!("读取 Redis Bulk 失败：{e}"))?;
                    out.extend_from_slice(&buf);
                }
                Ok(out)
            }
            b'*' | b'~' | b'>' => {
                let count: isize = std::str::from_utf8(&line[1..])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "无效的 Redis 集合长度".to_string())?;
                if count > 0 {
                    for _ in 0..count {
                        let child = read_resp_frame(reader).await?;
                        out.extend_from_slice(&child);
                    }
                }
                Ok(out)
            }
            b'%' => {
                let pairs: isize = std::str::from_utf8(&line[1..])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "无效的 Redis Map 长度".to_string())?;
                if pairs > 0 {
                    for _ in 0..(pairs * 2) {
                        let child = read_resp_frame(reader).await?;
                        out.extend_from_slice(&child);
                    }
                }
                Ok(out)
            }
            other => Err(format!("不支持的 Redis 响应前缀：0x{other:02x}")),
        }
    })
}

fn encode_resp_array(args: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn resp_err_text(reply: &[u8]) -> String {
    let s = String::from_utf8_lossy(reply);
    s.trim().trim_start_matches('-').to_string()
}

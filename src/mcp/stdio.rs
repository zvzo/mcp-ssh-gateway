//! stdio <-> Streamable HTTP bridge (`ssh-mcp-gateway mcp`).

use crate::audit::truncate_chars;
use serde_json::Value;
use std::time::Duration;

use super::protocol::{rpc_error_body, PARSE_ERROR};

// ---------------------------------------------------------------------------
// stdio <-> Streamable HTTP bridge (`ssh-mcp-gateway mcp`)
// ---------------------------------------------------------------------------

/// Parsed `http://host[:port][/path]` endpoint for the stdio bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpEndpoint {
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub path: String,
}

pub fn parse_http_endpoint(endpoint: &str) -> Result<HttpEndpoint, String> {
    let trimmed = endpoint.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Err(
            "stdio 代理仅支持 http:// 端点（用于连接本机网关）。如需通过 HTTPS 访问远程网关，请让 MCP 客户端直接使用 Streamable HTTP 连接"
                .into(),
        );
    }
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("MCP 端点格式无效（需要 http://host:port/mcp）：{endpoint}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/mcp"),
    };
    if authority.is_empty() {
        return Err("MCP 端点缺少主机名".into());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal: [::1]:8787
        let end = stripped
            .find(']')
            .ok_or_else(|| "IPv6 地址格式无效".to_string())?;
        let host = &stripped[..end];
        let rest = &stripped[end + 1..];
        let port = match rest.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "端口无效".to_string())?,
            None => 80,
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| format!("端口无效：{p}"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err("MCP 端点缺少主机名".into());
    }
    Ok(HttpEndpoint {
        host,
        port,
        authority: authority.to_string(),
        path: path.to_string(),
    })
}

/// Read a file's lines and POST each JSON-RPC message to the gateway, writing
/// responses to stdout. Used by `ssh-mcp-gateway mcp`.
pub async fn run_stdio_proxy(endpoint: &str, token: &str) -> anyhow::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let ep = parse_http_endpoint(endpoint).map_err(|e| anyhow::anyhow!(e))?;
    if token.trim().is_empty() {
        anyhow::bail!("缺少 MCP 令牌：请通过 --token 或环境变量 SSH_MCP_TOKEN 提供");
    }
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin).lines();
    let mut out = tokio::io::stdout();

    while let Some(line) = reader.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                let err = rpc_error_body(Value::Null, PARSE_ERROR, format!("Parse error: {e}"));
                out.write_all(format!("{}\n", serde_json::to_string(&err)?).as_bytes())
                    .await?;
                out.flush().await?;
                continue;
            }
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let body = serde_json::to_string(&request)?;
        match http_post_json(&ep, token, &body).await {
            Ok((status, resp_body)) => {
                if status == 202 || resp_body.trim().is_empty() {
                    continue;
                }
                if (200..300).contains(&status) {
                    out.write_all(format!("{}\n", resp_body.trim()).as_bytes())
                        .await?;
                } else {
                    let err = rpc_error_body(
                        id,
                        -32000,
                        format!(
                            "gateway returned HTTP {status}: {}",
                            truncate_chars(resp_body.trim(), 1000)
                        ),
                    );
                    out.write_all(format!("{}\n", serde_json::to_string(&err)?).as_bytes())
                        .await?;
                }
            }
            Err(e) => {
                let err = rpc_error_body(id, -32000, format!("无法连接网关 {endpoint}：{e}"));
                out.write_all(format!("{}\n", serde_json::to_string(&err)?).as_bytes())
                    .await?;
            }
        }
        out.flush().await?;
    }
    Ok(())
}

async fn http_post_json(
    ep: &HttpEndpoint,
    token: &str,
    body: &str,
) -> anyhow::Result<(u16, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((ep.host.as_str(), ep.port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("连接超时"))??;

    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ep.path,
        ep.authority,
        token,
        body.len(),
        body
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(660), stream.read_to_end(&mut raw))
        .await
        .map_err(|_| anyhow::anyhow!("等待网关响应超时"))??;
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("网关响应格式无效"))?;
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let body_raw = &raw[header_end + 4..];
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("无法解析 HTTP 状态行：{status_line}"))?;

    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if k == "content-length" {
                content_length = v.parse::<usize>().ok();
            }
        }
    }

    let body_out: Vec<u8> = if chunked {
        decode_chunked(body_raw)?
    } else if let Some(len) = content_length {
        body_raw[..len.min(body_raw.len())].to_vec()
    } else {
        body_raw.to_vec()
    };
    Ok((status, String::from_utf8_lossy(&body_out).into_owned()))
}

fn decode_chunked(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while let Some(rel_end) = find_crlf(bytes, pos) {
        let size_line = std::str::from_utf8(&bytes[pos..rel_end]).unwrap_or("");
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| anyhow::anyhow!("无效的 chunk 长度：{size_hex}"))?;
        pos = rel_end + 2;
        if size == 0 {
            break;
        }
        let end = (pos + size).min(bytes.len());
        out.extend_from_slice(&bytes[pos..end]);
        pos = (end + 2).min(bytes.len());
    }
    Ok(out)
}

fn find_crlf(bytes: &[u8], from: usize) -> Option<usize> {
    bytes
        .get(from..)?
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| p + from)
}

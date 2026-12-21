# SSH MCP Gateway

一个用 Rust 实现的安全、可审计的 **SSH MCP 网关**：把多环境、多主机的 SSH 访问收敛为一个带持久连接池、保活、危险指令拦截、人工审批与完整审计的 MCP 服务，并内置中文管理控制台。

- **MCP 服务端**：Streamable HTTP（无状态 JSON-RPC 2.0，`POST /mcp`），同时提供 `mcp` 子命令把 stdio 桥接到 HTTP，兼容只支持 stdio 的 MCP 客户端。
- **多环境 / 多主机连接池**：每台主机由独立后台 supervisor 维护一条持久 SSH 连接；应用层心跳保活，连续失败自动判定失效并指数退避重连。
- **凭据加密存储**：SSH 密码、私钥、私钥口令使用 XChaCha20-Poly1305 加密后入库；管理密码使用 Argon2 哈希；MCP 令牌加密存储且支持轮换。
- **危险指令拦截**：14 条内置规则 + 自定义关键字 / 正则规则；命中后可按规则要求**人工审批**，或直接**阻止**。
- **人工审批工作流**：命中审批规则的命令不会立即执行，而是生成审批单；管理员在界面确认后由网关执行原命令并回填结果；**超时无人处理自动拒绝**（命令不执行）。
- **审计日志**：连接、保活、命令执行、审批、策略、配置、认证、未授权访问等全部落库，可筛选、查看详情、导出 CSV、按保留天数自动清理。
- **内置管理 UI**：登录、总览、主机、环境、审批中心、拦截规则、审计日志、设置；可用 `--no-ui` 完全关闭，仅保留 MCP 端点与 REST API。

---

## 目录

- [快速开始](#快速开始)
- [命令行参数](#命令行参数)
- [首次启动与凭据](#首次启动与凭据)
- [接入 MCP 客户端](#接入-mcp-客户端)
- [MCP 工具](#mcp-工具)
- [危险指令规则](#危险指令规则)
- [审批工作流](#审批工作流)
- [审计日志](#审计日志)
- [管理界面](#管理界面)
- [REST API 概览](#rest-api-概览)
- [安全说明](#安全说明)
- [数据目录结构](#数据目录结构)
- [开发与测试](#开发与测试)

---

## 快速开始

环境要求：Rust 1.75+（edition 2021，开发环境使用 rustc 1.100），Linux / macOS；也可交叉编译为 Windows 可执行文件（见下文）。

```bash
# 构建 release 二进制
cargo build --release
# 产物：target/release/ssh-mcp-gateway

# 启动（默认监听 127.0.0.1:8787，带内嵌管理 UI）
./target/release/ssh-mcp-gateway

# 自定义数据目录与监听地址
./target/release/ssh-mcp-gateway --bind 0.0.0.0:8787 --data-dir /var/lib/ssh-mcp-gateway

# 不启动管理 UI（只保留 MCP 端点、/healthz 与 REST API）
./target/release/ssh-mcp-gateway --no-ui --admin-password 'YourStrongPass#1' --mcp-token 'your-mcp-token-123'
```

### 交叉编译 Windows（x86_64-pc-windows-gnu）

在 macOS / Linux 上交叉编译到 Windows 64 位，需要 `mingw-w64`（提供 `x86_64-w64-mingw32-gcc`，用于编译 bundled SQLite）：

```bash
# macOS: brew install mingw-w64
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
# 产物：target/x86_64-pc-windows-gnu/release/ssh-mcp-gateway.exe
```

> 注意：若 `which rustc` 指向 Homebrew 安装的 rustc（如 `/usr/local/bin/rustc`），它不包含 rustup 的 target，请确保 `~/.cargo/bin` 在 `PATH` 前面再执行 `cargo build`。Windows 下默认数据目录为 `%APPDATA%\ssh-mcp-gateway`。

### GitHub Actions 自动构建（macOS / Windows）

仓库内置 [`.github/workflows/build.yml`](.github/workflows/build.yml)，在 push 到 `main`、提交 PR、推送 `v*` 标签或手动触发（Actions → Build → Run workflow）时自动编译四个平台的原生二进制：

| 平台 | Runner | Rust Target | 产物 |
| --- | --- | --- | --- |
| macOS Intel | `macos-15-intel` | `x86_64-apple-darwin` | `ssh-mcp-gateway-x86_64-apple-darwin.tar.gz` |
| macOS Apple Silicon | `macos-15` | `aarch64-apple-darwin` | `ssh-mcp-gateway-aarch64-apple-darwin.tar.gz` |
| Windows x64 | `windows-latest` | `x86_64-pc-windows-msvc` | `ssh-mcp-gateway-x86_64-pc-windows-msvc.zip` |
| Windows ARM64 | `windows-11-arm` | `aarch64-pc-windows-msvc` | `ssh-mcp-gateway-aarch64-pc-windows-msvc.zip` |

- 每个压缩包内含可执行文件与 `README.md`，同时生成同名 `.sha256` 校验文件（校验：`shasum -a 256 -c *.sha256` 或 `sha256sum -c *.sha256`）。
- 每次构建的产物在对应 Actions 运行的 **Artifacts** 区域保留 14 天，可直接下载，无需等发版。
- 打标签即可发版：`git tag v0.1.0 && git push origin v0.1.0`，工作流会等四个平台全部构建成功后自动创建 GitHub Release 并上传全部压缩包与校验文件（Release 说明由 GitHub 自动生成）。
- Windows ARM64 构建依赖 `clang-cl`（`aws-lc-sys` 的要求），`windows-11-arm` 镜像已预装 LLVM / Visual Studio；Windows x64 上的 NASM 需求通过 `AWS_LC_SYS_PREBUILT_NASM=1` 回退到预编译对象。

启动后终端会打印管理界面地址、MCP 端点以及首次生成的凭据：

```
  管理界面 : http://127.0.0.1:8787/
  MCP 端点 : http://127.0.0.1:8787/mcp
  管理员密码 : xxxxxxxxxxxxxxxxxxxxxxxx
  MCP 令牌   : smg_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
  凭据已写入 : <data_dir>/credentials.txt（权限 0600）
```

随后打开管理界面：添加环境 → 添加主机（地址、端口、用户、密码或私钥、保活参数）→ 通过 MCP 客户端调用 `ssh_exec`。

---

## 命令行参数

```
ssh-mcp-gateway [OPTIONS] [COMMAND]

Commands:
  serve   启动网关（默认命令）
  mcp     以 stdio 方式运行 MCP 桥接，把 JSON-RPC 转发到运行中的网关 HTTP 端点
```

| 参数 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--bind <ADDR>` | `SSH_MCP_BIND` | `127.0.0.1:8787` | HTTP 监听地址（MCP 端点 + REST API + 管理 UI） |
| `--data-dir <DIR>` | `SSH_MCP_DATA_DIR` | 系统数据目录下 `ssh-mcp-gateway` | SQLite 数据库、主密钥、凭据文件所在目录 |
| `--no-ui` | `SSH_MCP_NO_UI` | 关闭 | 不提供内嵌管理界面静态资源（`/`、`/assets/*` 返回 404 `ui_disabled`） |
| `--public-url <URL>` | `SSH_MCP_PUBLIC_URL` | 依据 `--bind` 推导 | 对外访问地址，用于界面与 `credentials.txt` 中展示的 MCP 端点 |
| `--cookie-secure` | `SSH_MCP_COOKIE_SECURE` | 关闭 | 会话 Cookie 加 `Secure` 标记（HTTPS 反向代理后建议开启） |
| `--admin-password <PW>` | `SSH_MCP_ADMIN_PASSWORD` | 首次启动自动生成 | 指定管理员密码（至少 8 个字符）；每次启动传入即以该密码覆盖 |
| `--mcp-token <TOKEN>` | `SSH_MCP_TOKEN` | 首次启动自动生成 | 指定 MCP 令牌（至少 8 个字符）；覆盖模式下禁止在界面轮换 |
| `--log <FILTER>` | `RUST_LOG` | `info` | 日志级别过滤，例如 `debug`、`ssh_mcp_gateway=debug` |

stdio 桥接子命令：

```bash
ssh-mcp-gateway mcp --endpoint http://127.0.0.1:8787/mcp --token "$SSH_MCP_TOKEN"
# 也支持环境变量 SSH_MCP_ENDPOINT / SSH_MCP_TOKEN
```

`mcp` 子命令从标准输入逐行读取 JSON-RPC 消息、POST 到网关并逐行输出响应；诊断日志写到 stderr，不会污染协议帧。

主密钥也可以通过环境变量 `SSH_MCP_MASTER_KEY` 提供（32 字节的 hex 或 base64），此时不会在数据目录生成 `master.key`。

---

## 首次启动与凭据

- **首次启动**（数据库中还没有管理员密码哈希时）会自动生成高强度管理员密码与 `smg_` 前缀的 MCP 令牌，打印到终端并写入 `<data_dir>/credentials.txt`（权限 0600）。
- 之后启动不会重复生成；若通过 `--admin-password` / `--mcp-token` 指定，则每次启动生效并覆盖对应凭据，同时更新 `credentials.txt`。
- 管理员密码可在界面「设置」中修改（修改后所有登录会话失效，需要用新密码重新登录）。
- MCP 令牌可在界面「设置」中轮换（旧令牌立即失效）；若启动时用了 `--mcp-token` / `SSH_MCP_TOKEN` 覆盖模式，则界面轮换会被拒绝（返回 409）。
- 数据库里只有 Argon2 密码哈希；SSH 凭据、MCP 令牌均为密文，接口与界面从不明文回显。

---

## 接入 MCP 客户端

### 1. 支持 Streamable HTTP 的客户端

```json
{
  "mcpServers": {
    "ssh-gateway": {
      "type": "http",
      "url": "http://127.0.0.1:8787/mcp",
      "headers": { "Authorization": "Bearer <MCP_TOKEN>" }
    }
  }
}
```

接口特性：

- `POST /mcp`：唯一入口，`Content-Type: application/json`，单条 JSON-RPC 2.0 消息（不支持批量数组）。
- `initialize` / `ping` / `tools/list` / `tools/call` 均可用；通知类消息（如 `notifications/initialized`，无 `id`）返回 `202` 且无响应体。
- 服务端无状态：`GET /mcp` 与 `DELETE /mcp` 返回 `405`，不提供独立 SSE 流；工具调用为同步请求-响应。
- 缺少或错误令牌返回 `401` 与 `WWW-Authenticate: Bearer`，并记录 `security / mcp.unauthorized` 审计。
- 错误码：`-32700` 解析失败、`-32600` 非法请求、`-32601` 方法不存在、`-32602` 参数错误、`-32603` 内部错误。

### 2. 仅支持 stdio 的客户端

```json
{
  "mcpServers": {
    "ssh-gateway": {
      "command": "ssh-mcp-gateway",
      "args": ["mcp", "--endpoint", "http://127.0.0.1:8787/mcp", "--token", "<MCP_TOKEN>"]
    }
  }
}
```

---

## MCP 工具

| 工具 | 说明 | 关键参数 |
| --- | --- | --- |
| `list_environments` | 列出所有环境及其主机数量、在线概况 | 无 |
| `list_hosts` | 列出已配置主机（不含任何凭据）与运行状态 | `environment`（可选） |
| `host_status` | 查询单台主机连接状态、最近保活时间、错误信息 | `host`（必填），`environment`（可选） |
| `ssh_exec` | 在目标主机执行命令；经过规则引擎与审批流 | `host`、`command`（必填）；`environment`、`timeout_secs`（1–600，默认 60）、`max_output_bytes`（64–4194304，默认 262144）、`justification`（审批说明） |
| `get_approval` | 查询审批单状态；批准并执行完成后可拿到 stdout/stderr/exit_code | `approval_id`（必填） |
| `reconnect_host` | 强制断开并重新建立指定主机的连接 | `host`（必填），`environment`（可选） |
| `list_audit_logs` | 查询审计日志（支持分页与过滤） | `q`、`category`、`status`、`level`、`environment`、`host`、`limit`、`offset` 等 |

主机定位规则：`host` 可传主机名、主机 ID 或 `"环境/主机"`；跨环境重名时必须用 `environment` 或 `"环境/主机"` 消除歧义，否则返回歧义错误。

`ssh_exec` 的 `structuredContent.status` 取值：`executed`（已执行）、`approval_required`（命中审批规则，未执行）、`blocked`（命中直接阻止规则，未执行）、`error`（连接/配置/执行错误）。执行结果里包含 `exit_code`、`stdout`、`stderr`、`stdout_truncated`、`stderr_truncated`、`timed_out`、`signal`、`duration_ms`。

示例：

```json
{
  "jsonrpc": "2.0", "id": 1, "method": "tools/call",
  "params": { "name": "ssh_exec", "arguments": { "host": "prod/web-1", "command": "systemctl status nginx" } }
}
```

命中审批规则的返回示例：

```json
{
  "jsonrpc": "2.0", "id": 2, "result": {
    "isError": false,
    "content": [{ "type": "text", "text": "未执行：命令命中危险指令规则，已被拦截并创建人工审批单。\napproval_id: ..." }],
    "structuredContent": {
      "status": "approval_required", "executed": false, "approval_required": true,
      "approval_id": "…", "expires_at": "…", "matches": [{ "rule_id": "builtin.rm_rf_system_root", "action": "approval", "…": "…" }]
    }
  }
}
```

MCP 客户端随后调用 `get_approval(approval_id=…)` 轮询，直到状态变为 `approved`（含执行结果）、`failed`、`rejected` 或 `expired`。

---

## 危险指令规则

命令发送到主机**之前**先经过规则引擎（内置 14 条 + 自定义规则）。规则动作：

- `approval`：不执行命令，创建人工审批单（内置规则默认动作）。
- `block`：直接阻止并返回 `blocked`（自定义规则可选）。

同时命中多条时按严重程度与动作排序，**只要命中任意 `block` 规则就整体阻止**，不会创建审批单。规则是原始命令文本上的纵深防御，而不是沙箱；匹配大小写不敏感（内置与自定义关键字）。

### 内置规则（均可单独停用 / 启用）

| 规则 ID | 名称 | 触发示例 |
| --- | --- | --- |
| `builtin.rm_rf_system_root` | 递归删除关键系统目录 | `rm -rf /`、`rm -rf /etc/nginx`、`rm -rf /home/*` |
| `builtin.mkfs` | 格式化文件系统 | `mkfs.ext4 /dev/sdb1`、`wipefs -a /dev/sda` |
| `builtin.dd_disk` | dd 写入块设备 | `dd if=/dev/zero of=/dev/sda` |
| `builtin.redirect_block_device` | 重定向写入块设备 | `echo x > /dev/sda` |
| `builtin.power` | 关机或重启 | `shutdown -h now`、`reboot`、`systemctl poweroff`、`init 0` |
| `builtin.fork_bomb` | Fork 炸弹 | `:(){ :|:& };:` |
| `builtin.kill_all` | 杀死全部进程 | `kill -9 -1` |
| `builtin.pipe_shell` | 下载后直接交给 Shell 执行 | `curl … \| bash`、`wget -qO- … \| sudo sh` |
| `builtin.chmod_chown_root` | 放宽或改写根目录权限 | `chmod -R 777 /`、`chown -R root:root /` |
| `builtin.firewall_flush` | 清空或关闭防火墙 | `iptables -F`、`nft flush ruleset`、`ufw disable` |
| `builtin.account_privilege` | 账号与提权变更 | `userdel alice`、`passwd root`、`usermod -aG sudo alice` |
| `builtin.critical_service_stop` | 停止关键基础服务 | `systemctl stop sshd` 等 |
| `builtin.log_tamper` | 清除命令历史或系统日志 | `history -c`、`truncate -s 0 /var/log/auth.log` |
| `builtin.crontab_wipe` | 清空计划任务 | `crontab -r`、`rm -rf /var/spool/cron` |

内置规则在「拦截规则」页可一键启停；停用列表以 JSON 保存在设置项 `disabled_builtin_rules` 中。内置规则不匹配明显良性的命令（如 `rm -rf /tmp/build`、`rm -rf /var/tmp/app/cache`、`systemctl restart nginx`、`chown -R www-data:www-data /var/www/app`）。

### 自定义规则

- 匹配方式：
  - `keyword`：按行填写关键字，任意一处出现即命中（大小写不敏感）。
  - `regex`：Rust `regex` 语法（不支持环视/反向引用），自动开启 `case_insensitive` 与 `dot_matches_new_line`，带大小限制；保存前会校验能否编译。
- 动作：`approval`（生成审批单）或 `block`（直接阻止）。
- 严重级别：`low` / `medium` / `high` / `critical`。
- 可在界面或 `POST /api/rules/custom` 增删改；`POST /api/rules/test` 可用任意命令做命中测试，不影响执行。

---

## 审批工作流

1. 客户端调用 `ssh_exec`，命中 `approval` 规则 → **命令不执行**，创建 `pending` 审批单（默认超时 300 秒，可在设置中配置 30–3600 秒），审计记录 `approval / requested`。
2. 返回 `status=approval_required` 与 `approval_id`、命中规则、过期时间；客户端用 `get_approval` 轮询。
3. 管理员在管理界面「审批中心」（或 `POST /api/approvals/{id}/approve`、`/reject`）处理：
   - **批准**：原子地把审批单从 `pending` 置为 `approving`，随后由网关在原主机执行**原始命令**，结果写回审批单并置为 `approved`（执行失败为 `failed`）；客户端轮询即可拿到 `stdout/stderr/exit_code`。
   - **拒绝**：`rejected`，命令不执行。
4. **超时自动拒绝**：后台任务每 2 秒扫描过期审批单，把超时的 `pending` 置为 `expired`（`decided_by=system`，备注「超时未处理，系统自动拒绝」）；命令不会执行任何部分。查询接口也会对过期单做惰性过期处理。对已过期 / 已处理的审批单再次批准会返回 `409`（`approval_expired` / `approval_conflict`）。
5. 状态机：`pending → approving → approved | failed`，以及 `pending → rejected | expired`。`approving` 是短暂的执行中过渡态，避免并发重复批准。
6. 管理界面主机页的「快速执行」与管理端 `POST /api/hosts/{id}/exec` 走同一套规则与审批流（`requester=admin`，直接在审批中心处理）。

审批单完整保留命令、命中规则与片段、请求方、来源 IP、申请说明、处理人、备注、执行结果与错误信息；审批相关动作全部写入审计日志（`requested / approved / rejected / expired / blocked`）。

---

## 审计日志

- 存储：SQLite `audit_logs` 表（WAL 模式）。
- 分类：`ssh`、`approval`、`policy`、`mcp`、`config`、`auth`、`security`、`system`。
- 级别：`info` / `warn` / `error`；状态：`success` / `denied` / `error` / `pending` 等。
- 典型动作：`exec`（含 stdout/stderr 前 2000 字符预览、截断标记、退出码、耗时）、`connect` / `disconnect` / `disconnected` / `keepalive` / `test` / `reconnect`、`host_key`、`tools/call`（包含被拒绝的未授权调用 `mcp.unauthorized`）、`requested` / `approved` / `rejected` / `expired` / `blocked`、`host.*` / `environment.*` / `rule.*` / `settings.updated` / `mcp_token.rotated` / `password.change` / `audit.pruned` / `audit.exported` 等。
- 一次命令执行只记一条 `ssh / exec`（无论来源是 MCP 的 `ssh_exec` 还是界面 / REST 执行，来源写入 `detail.via`），不会再额外写一条通用的 `mcp / tools/call`，避免同一条命令在列表里出现两次；命中拦截规则时记 `policy / blocked`，需要审批时记 `approval / requested`（批准的后续执行再记一条 `ssh / exec`）。
- `mcp / tools/call` 仅用于没有专用事件的工具调用（`list_hosts`、`host_status`、`get_approval`、`reconnect_host`、`list_audit_logs` 等读操作或参数错误）：记录 `detail.tool`、`detail.arguments`（敏感字段打码）、`detail.summary`，并解析出目标环境 / 主机，列表直接显示「工具名 + 操作摘要」，如 `tools/call · host_status` → `host=app-1`。
- 命令字段最大保存 16384 字符，超长截断。
- 查询：`GET /api/audit?q=&category=&status=&level=&environment_id=&host_id=&since=&limit=&offset=`；MCP 工具 `list_audit_logs`。
- 导出：`GET /api/audit/export`（同样过滤条件），返回带 BOM 的 UTF-8 CSV。
- 清理：设置中配置保留天数（默认 90 天，0 表示永久保留）；后台每 6 小时清理一次，也可在界面或 `POST /api/audit/prune {"days": N}` 手动清理早于 N 天的日志。

---

## 管理界面

内嵌在二进制中（`include_str!` 打包的 HTML/CSS/JS/SVG，无外部 CDN 依赖），中文界面，桌面与移动端自适应：

- **登录页**：管理员密码登录（Argon2 校验 + 按来源 IP 限速：10 分钟内失败 8 次锁定）。
- **总览**：环境/主机/在线数/待审批/今日执行统计、待审批横幅、按环境分组的主机连接矩阵（状态、保活间隔、上次保活、重连次数、重连/快速执行入口）、最近审计、运行信息与 MCP 接入信息。
- **主机**：搜索与按环境/状态筛选；测试连接（临时连接，不影响连接池）、重连、连接/断开、快速执行命令、编辑、删除、新增（密码或私钥、主机密钥策略、保活间隔、最大连续失败次数、连接超时、最大并发会话、自动连接、启停用）。
- **环境**：新增、重命名、描述、删除（仍有主机时拒绝删除）。
- **审批中心**：待审批/全部/已批准/已拒绝/超时自动拒绝/执行失败分页签、实时倒计时、批准/拒绝确认弹窗（展示完整命令、命中规则与申请说明）、批准后的终端输出。
- **拦截规则**：命令检测表单（输入任意命令查看命中规则）、内置规则开关、自定义规则增删改（关键字/正则、动作、严重级别、启用状态）。
- **审计日志**：关键字/分类/级别/状态/主机/时间筛选、分页、详情抽屉（含命令与输出预览）、CSV 导出、清理旧日志。
- **设置**：MCP 接入示例（HTTP / stdio 桥接）、令牌轮换、审计保留天数、审批超时时间、运行信息、修改管理员密码。

页面每 4 秒自动轮询刷新；`--no-ui` 时这些路由返回 404 JSON，其它功能不受影响。

---

## REST API 概览

管理 API 使用 Cookie 会话认证（`smg_session`，HttpOnly、SameSite=Strict，有效期 12 小时；`--cookie-secure` 时加 Secure）。除 `/healthz`、`/mcp`、`/api/auth/login` 外均需登录。错误统一返回 `{"error":{"code":"…","message":"…"}}`。

| 方法与路径 | 说明 |
| --- | --- |
| `GET /healthz` | 健康检查 |
| `POST /mcp` | MCP Streamable HTTP 端点（Bearer 令牌） |
| `POST /api/auth/login` / `logout` / `GET /api/auth/me` / `PUT /api/auth/password` | 登录、退出、当前会话、修改密码 |
| `GET /api/overview` | 总览数据 |
| `GET/POST /api/environments`、`PUT/DELETE /api/environments/{id}` | 环境管理 |
| `GET/POST /api/hosts`、`GET/PUT/DELETE /api/hosts/{id}` | 主机管理 |
| `POST /api/hosts/{id}/connect` `/disconnect` `/reconnect` `/test` `/exec` | 连接控制、临时测试、快速执行 |
| `GET /api/rules`、`PUT /api/rules/builtin/{id}`、`POST/PUT/DELETE /api/rules/custom[/{id}]`、`POST /api/rules/test` | 规则目录、内置启停、自定义规则 CRUD、命令检测 |
| `GET /api/approvals`、`GET /api/approvals/{id}`、`POST /api/approvals/{id}/approve` `/reject` | 审批中心 |
| `GET /api/audit`、`GET /api/audit/{id}`、`GET /api/audit/export`、`POST /api/audit/prune` | 审计查询、详情、导出、清理 |
| `GET/PUT /api/settings`、`POST /api/settings/rotate-mcp-token` | 设置读取/更新、令牌轮换 |

---

## 安全说明

- **传输**：默认只监听 `127.0.0.1`。对外提供服务时请放在 HTTPS 反向代理之后，并开启 `--cookie-secure` 与 `--public-url https://…`。
- **凭据加密**：SSH 密码 / 私钥 / 私钥口令、数据库中的 MCP 令牌使用 XChaCha20-Poly1305 加密（随机 24 字节 nonce，AAD `ssh-mcp-gateway:secret:v1`，存储格式 `v1:` + base64）。主密钥保存在 `<data_dir>/master.key`（0600）或由 `SSH_MCP_MASTER_KEY` 注入；更换/丢失主密钥后旧密文无法解密，需要重新录入主机凭据并重新生成 MCP 令牌。
- **主机密钥校验**：
  - `accept_new`（默认）：首次连接信任并固定指纹（TOFU），此后指纹变化将拒绝连接；
  - `strict`：必须与配置的 `SHA256:` 指纹一致；
  - `insecure`：不校验，仅供测试。
- **文件权限**：数据目录 0700，数据库、主密钥、`credentials.txt` 0600（SQLite WAL/SHM 附属文件也在启动时收紧为 0600）。
- **保活与重连**：每个主机独立 supervisor，按 `keepalive_interval_secs` 发送 SSH 心跳（`send_ping`），单次探测超时 `clamp(interval, 3..15)` 秒；连续失败达到 `keepalive_max_missed` 判定连接失效，记录 `disconnected` 审计后按 1s → 2s → … → 30s 指数退避自动重连（成功即重置）。同时检测 SSH 句柄被服务端关闭的情况。主机被停用/删除或网关关闭时停止保活并关闭连接。
- **并发控制**：每台主机有 `max_sessions` 信号量限制同时在途命令数；命令在独立 SSH channel 执行；仅在“命令尚未发送前”的连接类失败会重试一次，已开始执行的命令不会重放，避免重复副作用。超时会向远端发送 SIGINT 并结束等待。
- **HTTP 安全头**：`Content-Security-Policy`（仅允许 self）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer` 等。
- **限速**：登录失败按来源 IP 计数，10 分钟内超过 8 次临时锁定。
- **时间与比较**：令牌比较使用常量时间比较；会话与审批过期判断均以服务端时间为准。

---

## 数据目录结构

```
<data_dir>/
├── gateway.db          # SQLite：环境、主机（凭据密文）、规则、审批单、审计日志、设置
├── gateway.db-wal/shm  # SQLite WAL 附属文件（运行时）
├── master.key          # 32 字节主密钥（hex，0600）；使用 SSH_MCP_MASTER_KEY 时不生成
└── credentials.txt     # 启动凭据与接入地址（0600，仅在有凭据变更时更新）
```

---

## 开发与测试

```bash
cargo check --all-targets     # 类型检查
cargo test --lib              # 26 个单元测试：加密、数据库 CRUD、规则引擎、审批原子性、启动引导
cargo build                   # 构建二进制（内嵌 ui/ 静态资源）
cargo build --release         # 发布构建（thin LTO + strip）
```

代码结构：

| 文件 | 职责 |
| --- | --- |
| `src/main.rs` | CLI（clap）：`serve` / `mcp` 子命令、日志初始化、启动横幅 |
| `src/gateway.rs` | 启动引导、共享状态、会话、执行与审批编排、后台任务（审批过期扫描、审计清理） |
| `src/ssh.rs` | russh 客户端、每主机连接 supervisor、保活与重连、并发控制、命令执行 |
| `src/policy.rs` | 内置规则、自定义规则校验与匹配、命令检测 |
| `src/db.rs` | SQLite 表结构、迁移与全部数据访问 |
| `src/api.rs` | 管理 REST API 与认证提取器 |
| `src/mcp.rs` | MCP 工具定义与分发、`/mcp` HTTP 处理、stdio 桥接 |
| `src/server.rs` | Axum 路由、安全响应头、优雅关闭 |
| `src/ui.rs` + `ui/` | 内嵌管理界面（`index.html`、`styles.css`、`app.js`、`favicon.svg`） |
| `src/crypto.rs` / `src/audit.rs` / `src/models.rs` | 加解密与密码哈希、审计事件构建、数据模型与校验 |

网关也支持在单元测试之外进行端到端验证：用任意 sshd（本机或容器）添加主机后，即可从「拦截规则」页的命令检测或 MCP `ssh_exec` 验证拦截、审批、超时拒绝、保活与自动重连、审计导出等完整链路。

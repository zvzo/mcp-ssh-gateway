# SSH MCP Gateway

用 Rust 实现的安全、可审计的 **SSH MCP 网关**：把多环境、多主机的 SSH 访问收敛为一个带持久连接池、保活、危险指令拦截、人工审批与完整审计的 MCP 服务，并内置中文管理控制台。

- **MCP 服务端**：Streamable HTTP（`POST /mcp`），另提供 `mcp` 子命令把 stdio 桥接到 HTTP，兼容只支持 stdio 的客户端。
- **连接池与保活**：每台主机独立 supervisor 维护持久 SSH 连接，心跳保活，连续失败判定失效并指数退避自动重连。
- **数据库数据源（基础设施）**：支持 PostgreSQL、MySQL、SQL Server、SQLite、MongoDB、Redis 的接入配置、连接测试与保活（与 SSH 主机同样的 supervisor 模型）；当前阶段提供管理界面与 REST API，数据库查询类 MCP 工具将在后续阶段开放。
- **危险指令拦截**：14 条内置规则 + 自定义关键字 / 正则规则；可要求**人工审批**或直接**阻止**。
- **审批工作流**：命中审批规则的命令不执行，生成审批单；管理员在界面批准后由网关执行原命令并回填结果；超时无人处理自动拒绝（命令不执行）。
- **多 MCP 令牌**：按 AI 客户端分配命名令牌（如 `Cursor`、`Claude Desktop`），支持有效期、停用/启用、轮换与删除；审计操作者与审批申请人显示为 `mcp:<令牌名>`，一眼区分是哪个客户端在操作。
- **审计日志**：命令执行、连接/保活（SSH 与数据库）、审批、策略、MCP 调用、配置与认证全部落库，可筛选、查看详情、导出 CSV、按保留天数自动清理。
- **内置管理 UI**：总览、主机、数据库、环境、审批中心（含审批准入策略）、拦截规则、审计日志、MCP 接入、设置；`--no-ui` 可完全关闭。

预编译二进制（macOS Intel / Apple Silicon、Windows x64 / ARM64）见 Releases 页面。

---

## 快速开始

```bash
# 启动（默认监听 127.0.0.1:8787，带内嵌管理 UI）
./ssh-mcp-gateway

# 自定义监听地址与数据目录
./ssh-mcp-gateway --bind 0.0.0.0:8787 --data-dir /var/lib/ssh-mcp-gateway

# 指定管理员密码与 MCP 令牌（也可用环境变量 SSH_MCP_ADMIN_PASSWORD / SSH_MCP_TOKEN）
./ssh-mcp-gateway --admin-password 'YourStrongPass#1' --mcp-token 'your-mcp-token-123'

# 不启动管理 UI，只保留 MCP 端点与 API
./ssh-mcp-gateway --no-ui
```

首次启动会自动生成管理员密码与 `smg_` 前缀的默认 MCP 令牌，打印到终端并写入 `<数据目录>/credentials.txt`（权限 0600）。默认数据目录：macOS `~/Library/Application Support/ssh-mcp-gateway`、Linux `~/.local/share/ssh-mcp-gateway`、Windows `%APPDATA%\ssh-mcp-gateway`。

| 参数 | 说明 |
| --- | --- |
| `--bind <ADDR>` | 监听地址，默认 `127.0.0.1:8787` |
| `--data-dir <DIR>` | 数据目录（SQLite、主密钥、凭据文件） |
| `--no-ui` | 关闭管理界面，仅保留 MCP 端点与 REST API |
| `--public-url <URL>` | 对外访问地址（反代 / HTTPS 场景） |
| `--cookie-secure` | 会话 Cookie 加 `Secure`（HTTPS 反代后建议开启） |
| `--admin-password <PW>` | 管理员密码（≥8 字符），每次启动传入都会覆盖当前密码 |
| `--mcp-token <TOKEN>` | MCP 令牌（≥8 字符）；覆盖模式下仅该令牌有效，界面令牌不生效且不可管理 |
| `--log <FILTER>` | 日志级别，默认 `info` |

---

## 使用流程

### 1. 打开管理界面

访问 `http://127.0.0.1:8787/`，用管理员密码登录 → **环境** 页新建环境（如 `prod`、`uat`）→ **主机** 页添加主机（地址、端口、用户名、密码或私钥、指纹策略、保活参数），可按需「测试连接」「连接」。

数据库数据源在 **数据库** 页管理（见第 7 节），与主机一样归属某个环境；环境下仍有主机或数据源时不能删除。

### 2. 接入 MCP 客户端

在 **MCP 接入** 页可以查看 MCP / REST 端点、复制客户端配置，并管理多 MCP 令牌。

支持 Streamable HTTP 的客户端：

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

只支持 stdio 的客户端，用内置桥接命令：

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

### 3. 调用工具

| 工具 | 说明 | 关键参数 |
| --- | --- | --- |
| `list_environments` | 列出环境及主机概况 | 无 |
| `list_hosts` | 列出主机与运行状态（不含凭据） | `environment` |
| `host_status` | 查询单台主机连接状态与错误 | `host`、`environment` |
| `ssh_exec` | 在目标主机执行命令（经规则与审批流） | `host`、`command`；可选 `environment`、`timeout_secs`、`max_output_bytes`、`justification` |
| `get_approval` | 查询审批单状态与执行结果 | `approval_id` |
| `reconnect_host` | 强制重连指定主机 | `host`、`environment` |
| `list_audit_logs` | 查询审计日志 | `category`、`status`、`host`、`environment`、`limit`、`offset` 等 |

`host` 可传主机名、主机 ID 或 `环境/主机`；跨环境重名时需用 `environment` 或 `环境/主机` 指定。

`ssh_exec` 返回的 `status`：`executed`（已执行）、`approval_required`（命中审批规则，未执行）、`blocked`（命中阻止规则，未执行）、`error`。执行结果包含 `exit_code`、`stdout`、`stderr`、截断标记、`timed_out`、`duration_ms`。

### 4. 危险指令拦截与人工审批

命令发送到主机前先经规则引擎（内置 14 条 + 自定义规则）：

- **内置规则**（可在「拦截规则」页单独启停）：递归删除关键系统目录、格式化文件系统、dd 写块设备、重定向写块设备、关机/重启、fork 炸弹、`kill -9 -1`、下载后管道执行、放宽根目录权限、清空防火墙、账号与提权变更、停关键服务、清历史/日志、清空计划任务。
- **自定义规则**：关键字（大小写不敏感）或正则，动作可选 `approval`（生成审批单）或 `block`（直接阻止）；命中任意 `block` 规则即整体阻止。
- **审批流程**：命中 `approval` 规则 → 命令不执行，创建待审批单（默认 300 秒超时）→ 客户端用 `get_approval` 轮询 → 管理员在「审批中心」**批准**后网关执行原命令并回填输出，或**拒绝** → 超时未处理则自动置为 `expired`（拒绝），命令不会执行。
- 审批超时与审计日志保留天数在 **审批中心** 顶部的「审批与审计策略」卡片中调整；拦截/审批规则本身仍在 **拦截规则** 页维护。

### 5. 审计日志

所有命令执行、连接/保活、审批流转、规则命中、MCP 调用、配置与认证事件都会落库：

- 管理界面 **审计日志** 页支持按关键字/类型/级别/状态/环境/时间筛选、分页、查看详情抽屉（命令、输出预览、完整 JSON）、导出 CSV、清理旧日志。
- 一次命令执行只记一条 `ssh / exec` 记录（来源写入 `detail.via`）；需要审批时另有 `approval / requested`（及 `approved`/`rejected`/`expired`）记录；只读类 MCP 工具调用记 `mcp / tools/call`，带工具名、参数摘要与目标主机。
- 数据库数据源的操作与保活事件记为 `db` 类别（`connect` / `reconnect` / `disconnect` / `keepalive` / `test`），带数据源 ID 与名称；数据源配置变更记为 `config` 类别（`datasource.created` / `updated` / `deleted`）。导出 CSV 含 `datasource` 列。

### 6. 设置、接入与策略页面

- **MCP 接入** 页：查看 MCP / REST 端点与客户端配置示例；管理多 MCP 令牌——按 AI 客户端新建命名令牌（可设备注与有效期），明文只显示一次，之后仅保留前缀指纹；支持轮换（旧令牌立即失效）、停用/启用、删除，至少保留一个启用的令牌。接入时将对应令牌填入客户端的 `Authorization: Bearer <令牌>`，审计日志「操作者」与审批单申请人会显示 `mcp:<令牌名>`。
- 若启动时用 `--mcp-token` / `SSH_MCP_TOKEN` 覆盖，则仅该令牌有效（操作者记为 `mcp:启动参数`），界面中的令牌暂不生效且只读。
- **审批中心** 顶部的「审批与审计策略」卡片：审批超时、审计保留天数（默认 90 天，0 为永久保留）。
- **设置** 页：版本检查与升级、运行信息（监听地址、数据目录、MCP 端点、保活状态等）、修改管理员密码（所有登录会话失效）。忘记密码时停服后以 `--admin-password '新密码'` 启动即可重置。

### 7. 数据库数据源与保活（阶段一：基础设施）

在 **数据库** 页添加数据源，每条数据源归属一个环境，支持以下类型：

| 类型 | 默认端口 | 接入方式 |
| --- | --- | --- |
| PostgreSQL | 5432 | `sqlx`（rustls） |
| MySQL | 3306 | `sqlx`（rustls） |
| SQL Server | 1433 | `tiberius`（rustls） |
| SQLite | — | 本地文件路径，只读探测 |
| MongoDB | 27017 | `mongodb` 驱动（rustls） |
| Redis | 6379 | `redis` 驱动 |

- **访问模式**：`readonly`（默认）或 `readwrite`；可配置允许的库/集合（`allowed_databases`）、脱敏列（`masked_columns`）、最大返回行数（默认 100）、查询超时（默认 15 秒）。
- **连接与保活**：每个数据源由独立 supervisor 维护连接，状态包括 `disabled`、`disconnected`、`connecting`、`online`、`degraded`、`reconnecting`、`offline`。保活间隔默认 30 秒（5–600 秒可调），连续失败达到「最大失败次数」（默认 3，1–10 可调）后判定失效并丢弃连接、按 1s→2s→…→60s 指数退避重连；失败期间状态为 `degraded` 并写入 `db / keepalive` 审计。关闭保活时仅在手动操作或配置更新时建立/断开连接，不发送周期探测。
- **操作**：列表支持按名称、环境、类型、状态筛选；每行提供「测试连接」「连接」「断开」「重连」「编辑」「删除」。弹窗内可勾选「保存前测试连接」先验证草稿配置（复用已存密码，不落审计）；保存修改会按新配置重置连接，启用保活且未停用的数据源会自动重连。
- **启动行为**：网关启动时自动连接所有启用且开启保活的数据源；禁用（`enabled=false`）的数据源保持 `disabled` 且不参与保活。
- **当前范围**：本阶段只提供数据源管理界面、REST API 与保活基础设施；数据库查询/写入类 MCP 工具、令牌 scope 与 SQL 危险操作审批联动将在后续阶段接入，在此之前数据库连接不会暴露给 MCP 客户端。

### 8. 版本检查与升级（GitHub Releases）

- **设置 → 版本与更新** 可随时手动「检查更新」；开启「自动检查更新」后，首次启动及之后每 24 小时在后台检查一次（仅查询 GitHub Releases API，只提示、不自动下载）。
- 发现新版本后显示更新说明与发布页链接；点击「下载并升级」需二次确认，随后实时显示下载进度、校验与安装阶段。
- 下载的发布包必须带 `.sha256` 校验文件，校验通过才会解压并替换当前可执行文件（无写权限时新文件保存在 `<数据目录>/updates/` 并提示手动替换）。
- 安装完成后可选择「立即重启并更新」（Unix 原地 `exec` 重启，Windows 拉起新进程后退出旧进程），或「下次启动时更新」（不中断当前服务，新版本在下次启动时自动生效）。
- 环境变量：`SSH_MCP_UPDATE_REPO` 可覆盖仓库（默认取 `Cargo.toml` 的 `repository`），`SSH_MCP_GITHUB_TOKEN` 用于提高 API 配额或访问私有仓库，`SSH_MCP_UPDATE_FORCE_WEB=1` 跳过 API 直接走网页查询。
- **API 限流（HTTP 403）**：GitHub REST API 匿名调用每 IP 每小时仅 60 次，共享出口 IP 很容易耗尽。此时会自动回退到不占用 API 配额的网页查询（`/releases/latest` 重定向取版本标签 + 探测发布包与 `.sha256` + `/releases.atom` 取更新说明），界面「上次检查」会标注「网页回退查询」，功能不受影响。

---

## 安全要点

- 默认只监听 `127.0.0.1`；对外提供服务请置于 HTTPS 反向代理之后，并开启 `--cookie-secure` 与 `--public-url`。
- SSH 密码 / 私钥 / 私钥口令使用 XChaCha20-Poly1305 加密存储，管理密码使用 Argon2 哈希；主密钥位于 `<数据目录>/master.key`（0600）或由 `SSH_MCP_MASTER_KEY` 注入，丢失后需重新录入主机凭据。MCP 令牌仅保存 SHA-256 哈希与前缀指纹（旧版单令牌会自动迁移为「默认令牌」）。
- 主机密钥策略：`accept_new`（默认，首次信任并固定指纹）、`strict`（必须匹配配置指纹）、`insecure`（不校验，仅测试）。
- 数据库密码与 SSH 凭据同样使用 XChaCha20-Poly1305 加密存储，任何接口与审计日志都不会回传明文；SQLite 数据源以只读方式打开探测。PostgreSQL / MySQL 优先协商 TLS（`prefer`）；SQLite 路径由管理员显式配置，可指向本机任意可读文件，请仅填写可信路径。SQL Server 当前连接握手会跳过服务器证书校验（`trust_cert`），仅建议在可信内网使用。
- 数据库数据源当前仅用于管理、测试与保活，尚未通过 MCP 工具暴露查询/写入能力；后续阶段接入时默认对写操作与危险 SQL 走人工审批。
- 登录失败按来源 IP 限速（10 分钟内 8 次锁定）；数据目录 0700，数据库、主密钥与凭据文件 0600。

---

## 开发

```bash
cargo build --release   # 发布构建，内嵌 ui/ 静态资源
cargo test --lib        # 运行单元测试
```

# SSH MCP Gateway

用 Rust 实现的安全、可审计的 **SSH MCP 网关**：把多环境、多主机的 SSH 访问收敛为一个带持久连接池、保活、危险指令拦截、人工审批与完整审计的 MCP 服务，并内置中文管理控制台。

- **MCP 服务端**：Streamable HTTP（`POST /mcp`），并按能力拆分 `/mcp/ssh`（仅 SSH）与 `/mcp/db`（仅数据库）端点；另提供 `mcp` 子命令把 stdio 桥接到 HTTP，兼容只支持 stdio 的客户端。
- **连接池与保活**：每台主机独立 supervisor 维护持久 SSH 连接，心跳保活，连续失败判定失效并指数退避自动重连。
- **数据库数据源与 MCP 工具**：支持 PostgreSQL、MySQL、SQL Server、SQLite 的数据源配置、连接测试、保活，以及 `list_datasources / list_databases / list_tables / describe_table / query_readonly / execute_write` 六个 MCP 工具；MongoDB、Redis 当前支持接入配置、连接测试与保活（MCP 工具暂未开放）。
- **SQL 护栏与审批**：只读查询受限只读语句与数据源脱敏/行数/超时配置；危险写入（DDL、权限变更、无有效 WHERE 的 UPDATE/DELETE、WHERE 恒真、MERGE/CALL/COPY 等）默认不执行，生成审批单由管理员在审批中心批准后执行。13 条 SQL 审批规则可在「拦截规则 → SQL 规则」查看并单独启停，停用后对应语句不再审批而直接写入（只读/单语句等硬性护栏始终生效）。
- **危险指令拦截**：14 条内置指令规则 + 13 条可启停 SQL 审批规则 + 自定义关键字 / 正则规则；可要求**人工审批**或直接**阻止**。
- **审批工作流**：命中审批规则的 SSH 命令与危险 SQL 不执行，生成审批单；管理员在界面批准后由网关执行原命令 / SQL 并回填结果；超时无人处理自动拒绝（不执行）。
- **多 MCP 令牌与权限范围**：按 AI 客户端分配命名令牌（如 `Cursor`、`Claude Desktop`），可为每个令牌勾选权限范围（`ssh` / `db:read` / `db:write`），支持有效期、停用/启用、轮换与删除；审计操作者与审批申请人显示为 `mcp:<令牌名>`。
- **审计日志**：命令执行、连接/保活（SSH 与数据库）、审批、策略、MCP 调用、配置与认证全部落库，可筛选、查看详情、导出 CSV、按保留天数自动清理。
- **内置管理 UI**：总览、主机、数据库、环境、审批中心（含审批准入策略）、拦截规则、审计日志、MCP 接入、设置；`--no-ui` 可完全关闭。

预编译二进制（macOS Intel、Windows x64 / ARM64）见 Releases 页面（macOS Apple Silicon 请从源码构建：`cargo build --release`）。每次推送 `main` 还会滚动发布 `preview` 预发布版本，可在「设置 → 版本与更新」开启「接收预览版更新」提前升级。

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

**MCP 接入** 页默认显示「接入信息」标签：包括端点、客户端配置示例与 stdio 桥接命令；「令牌管理」标签单独管理所有令牌；「局域网访问」标签控制局域网 MCP 访问开关、IP 访问策略与本机局域网地址。

局域网访问默认关闭；开启后除本机 `127.0.0.1:8787` 外，还会在同一端口监听 `0.0.0.0`（仅暴露 `/mcp`、`/mcp/ssh`、`/mcp/db` 与 `/healthz`，管理控制台仍仅限本机回环访问）。页面会列出本机各网卡的局域网 IPv4 地址及对应的三个端点，便于复制给局域网内客户端（这些地址仅作展示，开关与访问控制通过「编辑设置」弹窗修改）。IP 访问控制支持三种模式：`all`（允许全部，黑名单除外）、`whitelist`（仅允许白名单，需至少一条规则）、`blacklist`（仅禁止黑名单）；规则每行一条，支持单个 IP、CIDR（`192.168.1.0/24`）、通配（`192.168.1.*`）、区间（`192.168.1.10-192.168.1.100`）与 IPv6，`#` 开头为注释。黑名单优先于白名单，本机回环来源始终放行；被 IP 规则拒绝的请求返回 HTTP 403（JSON-RPC `-32003`）并记录 `security / mcp.ip_blocked` 审计。局域网请求同样必须携带有效的 MCP 令牌。

三个 Streamable HTTP 端点：

| 端点 | 暴露的工具 | 令牌要求 |
| --- | --- | --- |
| `/mcp` | 按令牌权限范围过滤后的全部工具（SSH + 数据库） | 具备任一 scope |
| `/mcp/ssh` | 仅 SSH 工具 | 需要 `ssh` scope |
| `/mcp/db` | 仅数据库工具 | 需要 `db:read` 或 `db:write` |

令牌缺少端点所需权限时返回 HTTP 403（JSON-RPC 错误码 `-32003`）并记录 `security / mcp.forbidden` 审计；未携带或携带无效令牌返回 HTTP 401（`security / mcp.unauthorized`）。`tools/list` 只返回当前令牌权限允许的工具，调用越权工具会返回 `status: forbidden`。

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

数据库工具（`datasource` 支持数据源名称、ID 或 `环境/数据源`，重名时用 `environment` 消歧）：

| 工具 | 所需 scope | 说明 | 关键参数 |
| --- | --- | --- | --- |
| `list_datasources` | `db:read` | 列出数据源（不含密码），含环境、类型、访问模式、状态、允许库、脱敏列与限制 | `environment` |
| `list_databases` | `db:read` | 列出指定数据源可访问的数据库（按 `allowed_databases` 过滤） | `datasource`、`environment` |
| `list_tables` | `db:read` | 列出表与视图（含 schema、类型），默认最多 500 条 | `datasource`、`database`、`schema`、`environment`、`limit` |
| `describe_table` | `db:read` | 查看表的列定义与索引 | `datasource`、`table`、`database`、`schema`、`environment` |
| `query_readonly` | `db:read` | 执行单条只读 SQL（SELECT / SHOW / DESCRIBE / EXPLAIN），返回列、行、截断标记、耗时、脱敏列 | `datasource`、`sql`；可选 `database`、`environment`、`max_rows`(1–10000，受数据源上限约束)、`timeout_secs`(1–300，受数据源超时约束)、`justification` |
| `execute_write` | `db:write` | 在 `readwrite` 数据源执行单条写入 SQL；危险 SQL 返回 `status: approval_required` 与 `approval_id`，批准后执行 | `datasource`、`sql`；可选 `database`、`environment`、`justification` |

- 数据源须为 `readwrite` 模式才允许 `execute_write`，`readonly` 数据源一律拒绝。
- `query_readonly` 拒绝写语句、多语句、`EXPLAIN ANALYZE` 与锁/过程调用；结果按 `masked_columns` 脱敏，文本最多展示前 50 行（结构化结果含完整 `rows` 与 `row_count`）。
- `execute_write` 返回的 `status`：`executed`（已执行）、`approval_required`（危险写入，待审批，未执行）、`error`；`get_approval` 同时兼容 SSH 与数据库审批单（`kind: "db"`，含 `sql`、目标数据源/数据库与 `db_result`）。
- 令牌权限范围：`ssh`（主机查看、命令执行与重连）、`db:read`（数据源、库表结构、只读查询）、`db:write`（`execute_write`）。新建/修改令牌时可勾选，至少保留一项。

### 4. 危险指令拦截与人工审批

命令发送到主机前先经规则引擎（内置 14 条 + 自定义规则）：

- **内置规则**（可在「拦截规则」页单独启停）：递归删除关键系统目录、格式化文件系统、dd 写块设备、重定向写块设备、关机/重启、fork 炸弹、`kill -9 -1`、下载后管道执行、放宽根目录权限、清空防火墙、账号与提权变更、停关键服务、清历史/日志、清空计划任务。
- **自定义规则**：关键字（大小写不敏感）或正则，动作可选 `approval`（生成审批单）或 `block`（直接阻止）；命中任意 `block` 规则即整体阻止。
- **SQL 规则**（可在「拦截规则 → SQL 规则」页逐条启停，状态持久化保存）：共 13 条，覆盖 `UPDATE / DELETE` 缺少 WHERE 或 WHERE 恒真、`MERGE`、`CREATE / ALTER / DROP / TRUNCATE`、`GRANT / REVOKE`、`CALL / EXEC / DO`、`COPY`，默认全部启用并要求人工审批。停用某条规则后，命中该规则的写入不再生成审批单而直接执行（仍受数据源读写模式以及只读/单语句等不可关闭的硬性护栏约束）。
- **审批流程**：命中 `approval` 规则 → 命令不执行，创建待审批单（默认 300 秒超时）→ 客户端用 `get_approval` 轮询 → 管理员在「审批中心」**批准**后网关执行原命令并回填输出，或**拒绝** → 超时未处理则自动置为 `expired`（拒绝），命令不会执行。
- **数据库写入审批**：`execute_write` 的 SQL 先经保守词法分析（`sqlguard`）：单语句 `INSERT / UPDATE / DELETE` 且带有效 WHERE 时直接执行并记 `db / exec`；DDL（CREATE/ALTER/DROP/TRUNCATE）、`GRANT/REVOKE`、无 WHERE 或 WHERE 恒真的 UPDATE/DELETE、`MERGE/CALL/COPY` 等危险 SQL 默认生成 `kind=db` 审批单（`status: approval_required` + `approval_id`）。管理员在审批中心卡片上看到「数据库写入」标识、完整 SQL、目标环境/数据源与申请说明，**批准并执行 SQL** 后由网关在目标数据源执行，结果写入 `db_result`；`get_approval` 可查询执行状态与影响行数。
- 审批超时与审计日志保留天数在 **审批中心** 顶部的「审计与审批策略」卡片中调整（默认收起，点击卡片标题展开/收起）；拦截/审批规则本身仍在 **拦截规则** 页维护。

### 5. 审计日志

所有命令执行、连接/保活、审批流转、规则命中、MCP 调用、配置与认证事件都会落库：

- 管理界面各列表页统一使用单行紧凑筛选栏（参考审计日志）：主机为搜索 + 环境 + 状态 + 重置；数据库为搜索 + 环境 + 「更多筛选」（类型 / 状态）；审计日志为搜索 + 类型 + 状态 + 「更多筛选」（级别 / 环境 / 时间范围），已设置高级条件时自动展开并显示数量徽标。
- 页面标题旁以 `?` 帮助图标承载说明，点击查看、点击外部或按 Esc 关闭；页面不再常驻大段提示文案，保持简洁。
- 弹窗 / 抽屉遮罩使用纯半透明背景，不使用 `backdrop-filter`，状态点等装饰不使用常驻循环动画，避免在部分 macOS / Chrome GPU 合成环境下（尤其在弹窗内交互时）触发 WindowServer 无响应甚至黑屏退出。
- **审计日志** 支持分页、查看详情抽屉（命令、输出预览、完整 JSON）、导出 CSV、清理旧日志。
- 一次命令执行只记一条 `ssh / exec` 记录（来源写入 `detail.via`）；需要审批时另有 `approval / requested`（及 `approved`/`rejected`/`expired`）记录；只读类 MCP 工具调用记 `mcp / tools/call`，带工具名、参数摘要与目标主机。
- 数据库操作：只读查询记 `db / query`（含 SQL、statement_kind、行数、脱敏列、耗时），立即执行的写入与批准后的数据库写入记 `db / exec`（含影响行数、耗时、审批关联）；数据库审批单的 `approval / requested`、`approval / approved` 记录带 `kind=db`、数据源与 SQL；越权端点/工具调用记 `security / mcp.forbidden`。
- 数据库数据源的操作与保活事件记为 `db` 类别（`connect` / `reconnect` / `disconnect` / `keepalive` / `test`），带数据源 ID 与名称；数据源配置变更记为 `config` 类别（`datasource.created` / `updated` / `deleted`）。规则启停同样记为 `config` 类别（`rule.builtin_toggled` / `rule.sql_toggled`），导出 CSV 含 `datasource` 列。

### 6. 设置、接入与策略页面

- **总览** 页精简为「待审批 / 今日执行」两个快捷入口、环境快捷筛选，以及 SSH 主机与数据库连接列表：主机展示在线状态、数据源展示连接是否正常；点击待审批卡片跳到审批中心待审批标签，点击今日执行跳到审计日志并筛选今天；点击环境标签只显示该环境的主机与数据源；点击具体主机或数据源会跳到对应列表页并自动按该目标过滤（列表页搜索框会填入对应名称）。
- **MCP 接入** 页分「接入信息」「令牌管理」「局域网访问」三个标签：默认进入「接入信息」，展示三个端点（`/mcp`、`/mcp/ssh`、`/mcp/db`）、客户端配置示例与 stdio 桥接命令；切到「令牌管理」可按 AI 客户端新建命名令牌（备注、有效期与权限范围 `ssh` / `db:read` / `db:write`），明文只显示一次，之后仅保留前缀指纹；支持轮换（旧令牌立即失效）、停用/启用、删除，至少保留一个启用的令牌。接入时将对应令牌填入客户端的 `Authorization: Bearer <令牌>`，审计日志「操作者」与审批单申请人会显示 `mcp:<令牌名>`。切到「局域网访问」可查看当前生效配置（开关状态、管理界面监听、局域网 MCP 监听、访问控制模式、白/黑名单规则）与本机局域网 IP 及端点；点击「编辑设置」在弹窗中修改开关、IP 访问控制模式与白/黑名单，保存后立即生效并记录 `config / lan.updated` 审计（监听失败时会回滚开关并返回错误），取消编辑不会影响已保存配置。
- 若启动时用 `--mcp-token` / `SSH_MCP_TOKEN` 覆盖，则仅该令牌有效（操作者记为 `mcp:启动参数`），界面中的令牌暂不生效且只读。
- **审批中心** 顶部的「审计与审批策略」卡片默认收起，点击展开后可调整审批超时、审计保留天数（默认 90 天，0 为永久保留）；审批状态用标签切换；数据库审批单带「数据库写入」标识、SQL 内容与「批准并执行 SQL」按钮，批准弹窗同样区分 SSH 与 SQL。
- **拦截规则** 页的「新增规则」按钮位于页面顶部；分为「内置规则」「SQL 规则」「自定义规则」「规则检测」四个标签，规则列表每页 8 条并支持翻页；SQL 规则展示名称、严重级别、分类、说明与触发示例并可逐条启停，列表底部可展开查看始终生效的硬性护栏（不可关闭）；「规则检测」支持 SSH 命令与 SQL 语句两种模式；新建自定义规则后自动切到自定义标签并定位到新规则。
- 主机、数据库数据源与审批中心列表均提供分页（主机与数据源每页 10 条，审批每页 30 条）。
- **设置** 页：版本检查与升级、运行信息（监听地址、数据目录、MCP 端点、保活状态等）、修改管理员密码（所有登录会话失效）。忘记密码时停服后以 `--admin-password '新密码'` 启动即可重置。

### 7. 数据库数据源与 MCP 查询 / 写入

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
- **操作**：列表使用统一单行筛选栏（搜索 + 环境 + 更多筛选中的类型 / 状态）；主机与数据源列表统一使用同一种图标操作按钮（测试连接、连接 / 断开、重连、编辑、删除，主机额外提供快速执行）。主机「测试连接」会在现有 SSH 连接上执行一条无害测试命令（`echo ok`）并按退出码判定，不新建临时连接也不重置连接池；主机未连接时直接提示失败。弹窗内可勾选「保存前测试连接」先验证草稿配置（复用已存密码，不落审计）；新增 / 编辑主机与数据源弹窗将非关键或较少修改的参数（主机密钥校验、连接池与保活、查询限制、启用开关等）折叠在「高级设置」中，默认只展开关键连接参数；保存修改时仅当连接相关字段（数据库类型、主机、端口、库名、用户名、密码、SQLite 路径等）变化，或启停用 / 保活开关变化时才会重置并重连，仅修改名称、描述、读写模式、行数/超时上限、脱敏列、允许库等基本信息时现有连接保持不变（恢复为占位提示且内容未变的密码 / 私钥同样不视为修改）。主机保存同理：仅修改别名、环境、描述、保活参数、最大会话数或自动连接等非连接字段时不会断开已有 SSH 连接，也不会重新触发一次性凭据验证；审计 `connection_pool_reset` 与前端提示会如实区分是否重置。
- **启动行为**：网关启动时自动连接所有启用且开启保活的数据源；禁用（`enabled=false`）的数据源保持 `disabled` 且不参与保活。
- **MCP 数据库工具**：已开放 `list_datasources / list_databases / list_tables / describe_table / query_readonly / execute_write`，支持 PostgreSQL、MySQL、SQL Server、SQLite；MongoDB、Redis 目前仅支持连接测试与保活，调用数据库工具会返回「暂不支持」类错误。只读查询拒绝写语句与多语句并受 `max_rows`、超时、`allowed_databases`、`masked_columns` 约束；`execute_write` 仅允许 `readwrite` 数据源，危险 SQL 默认生成审批单（`kind=db`）并在审批中心批准后执行；SQL 审批规则可在「拦截规则 → SQL 规则」逐条启停，停用后对应写入直接执行。数据源配置变更或删除会立即作用于 MCP 工具与连接池。

### 8. 版本检查与升级（GitHub Releases）

- **设置 → 版本与更新** 可随时手动「检查更新」；开启「自动检查更新」后，首次启动及之后每 24 小时在后台检查一次（仅查询 GitHub Releases，只提示、不自动下载）。
- **预览版更新（main 最新构建）**：开启「接收预览版更新」后，之后的检查会同时读取滚动预发布版本 `preview`（推送 `main` 即自动覆盖构建，无需打 tag），并在正式版与预览版中取版本较新的一个作为候选；切换开关本身只保存偏好，不会立即触发检查。预览版版本形如 `0.0.12-preview.42`（下一补丁版本 + `-preview.<run_number>`，编译时通过 `SSH_MCP_BUILD_VERSION` 写入二进制），同时二进制与 `preview` 发布清单都记录构建提交（`SSH_MCP_BUILD_COMMIT` / `commit`）：若预览版的提交与当前运行版本相同，即使版本号更大也不会提示升级（例如正式 tag 与 `main` 指向同一提交时）。预览版同样附带 `.sha256` 校验，可一键升级；关闭后只检查带 `v*` 标签的正式 Release。正式 Release 显式设为仓库的 Latest release，`preview` 为 prerelease，GitHub 不会将其选为 Latest，也不会出现在 `/releases/latest`。
- 发现新版本后显示更新说明与发布页链接；点击「下载并升级」需二次确认，随后实时显示下载进度、校验与安装阶段。
- 下载的发布包必须带 `.sha256` 校验文件，校验通过才会解压并替换当前可执行文件（无写权限时新文件保存在 `<数据目录>/updates/` 并提示手动替换）。
- 安装完成后可选择「立即重启并更新」（Unix 原地 `exec` 重启，Windows 拉起新进程后退出旧进程），或「下次启动时更新」（不中断当前服务，新版本在下次启动时自动生效）。
- 环境变量：`SSH_MCP_UPDATE_REPO` 可覆盖仓库（默认取 `Cargo.toml` 的 `repository`），`SSH_MCP_GITHUB_TOKEN` 用于访问私有仓库或提高 API 配额，`SSH_MCP_UPDATE_FORCE_WEB=1` 仅使用网页查询、不尝试 API 兜底。
- **查询方式**：默认优先使用不占用 API 配额的网页方式（`/releases/latest` 重定向取版本标签 + 探测发布包与 `.sha256` + `/releases.atom` 取更新说明），避免匿名 API 每 IP 每小时 60 次的限流；网页方式失败时才回退 GitHub REST API。检查/升级失败只提示简要原因，详细错误仅记录在服务端日志与审计中。

---

## 安全要点

- 默认只监听 `127.0.0.1`；对外提供服务请置于 HTTPS 反向代理之后，并开启 `--cookie-secure` 与 `--public-url`。局域网 MCP 访问默认关闭，开启后仅将 MCP 端点（`/mcp`、`/mcp/ssh`、`/mcp/db`）与 `/healthz` 暴露到 `0.0.0.0`，管理 API 与控制台不暴露；仍须携带有效令牌，建议按需配置白名单或黑名单限制来源 IP。
- SSH 密码 / 私钥 / 私钥口令使用 XChaCha20-Poly1305 加密存储，管理密码使用 Argon2 哈希；主密钥位于 `<数据目录>/master.key`（0600）或由 `SSH_MCP_MASTER_KEY` 注入，丢失后需重新录入主机凭据。MCP 令牌仅保存 SHA-256 哈希与前缀指纹（旧版单令牌会自动迁移为「默认令牌」）。
- 主机密钥策略：`accept_new`（默认，首次信任并固定指纹）、`strict`（必须匹配配置指纹）、`insecure`（不校验，仅测试）。
- 数据库密码与 SSH 凭据同样使用 XChaCha20-Poly1305 加密存储，任何接口与审计日志都不会回传明文；SQLite 数据源以只读方式打开探测。PostgreSQL / MySQL 优先协商 TLS（`prefer`）；SQLite 路径由管理员显式配置，可指向本机任意可读文件，请仅填写可信路径。SQL Server 当前连接握手会跳过服务器证书校验（`trust_cert`），仅建议在可信内网使用。
- 数据库访问通过 MCP 工具与令牌 scope 控制：`readonly` 数据源拒绝一切写入，`execute_write` 仅对 `readwrite` 数据源且具备 `db:write` scope 的令牌开放；危险 SQL（DDL、权限变更、无有效 WHERE 的 UPDATE/DELETE 等）默认不执行，须管理员在审批中心批准后由网关执行。SQL 护栏采用保守词法分析（拒绝多语句、注释混淆等），但生产环境仍建议优先使用只读数据源，并将 `db:write` 令牌仅授予确需写入的客户端。
- 登录失败按来源 IP 限速（10 分钟内 8 次锁定）；数据目录 0700，数据库、主密钥与凭据文件 0600。

---

## 开发

```bash
cargo build --release   # 发布构建，内嵌 ui/ 静态资源
cargo test --lib        # 运行单元测试
```

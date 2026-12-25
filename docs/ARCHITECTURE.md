# 架构说明

## 分层与依赖方向

```
接口层  api/  mcp/  ui.rs  server.rs  lan.rs  http.rs
            │      │
            └──────┴──────────┐
                               ▼
服务层  gateway/  ssh.rs  dbconn/
                               │
                               ▼
领域与持久化  models/  db/  policy.rs  sqlguard.rs  audit.rs  crypto.rs  netaccess.rs
```

- 依赖只能自上而下：领域/持久化层不依赖 HTTP、MCP 或界面；服务层不依赖路由、页面与静态资源。
- `gateway::updater` 只是网关对通用 `app-updater` crate 的适配层（应用标识、SQLite 设置键、审计事件、优雅关闭钩子）；依赖方向是单向的 `gateway -> app_updater`，升级引擎本身不引用网关任何类型。
- `ui.rs` 只提供内嵌静态资源，是 REST API 的一个客户端；`api/` 是客户端契约，后续迁移到原生客户端只需实现同一套 `/api/*` 接口。
- 子模块通过各自的 `use` 显式声明依赖，不再依赖父模块的私有导入；`mod.rs` 只保留自身使用或对外重导出的项。

## 目录导航

| 路径 | 职责 |
| --- | --- |
| `src/models/` | 领域模型：`host`、`execution`、`rules`、`approval`、`token`、`datasource`，由 `models/mod.rs` 统一导出 |
| `src/db/` | SQLite 持久化：`settings`、`tokens`、`hosts`、`datasources`、`audit`、`rules`、`approvals` |
| `src/gateway/` | 应用服务与共享状态：`mod.rs` 状态定义、`bootstrap`、`tokens`、`session`、`views`、`execution`、`approval`、`updater`（自更新适配层） |
| `src/dbconn/` | 数据库数据源：`mod.rs` 连接探测与保活，`sql.rs` MCP SQL 工具执行层，`wire.rs` 持久化线协议会话与按库分池 `WirePoolSet`/`WirePool`/`PooledWire`，`lan_proxy.rs` 每数据源 LAN 监听与 IP/审计分发，`pg_wire.rs` / `mysql_wire.rs` / `redis_wire.rs` 上游线协议客户端与 LAN 协议代理 |
| `src/api/` | 管理端 REST 处理器，按资源拆分，`api/mod.rs` 提供 `router()` |
| `src/mcp/` | MCP：`protocol`（与传输无关的 JSON-RPC 分发）、`tools/`（工具注册、schema、SSH/DB/共享工具处理器）、`audit`、`http`、`stdio` |
| `src/http.rs` | 共享 HTTP 设施：`ClientIp` 提取器、`/healthz`、安全响应头 |
| `src/lan.rs` | 仅暴露 MCP 与 `/healthz` 的局域网监听 |
| `src/server.rs` | 合并 API/MCP/UI 路由并启动主 HTTP 服务 |
| `src/cli.rs` | 命令行参数与 `serve` / `mcp` 子命令（仅二进制，不进入库） |
| `crates/app-updater/` | 通用自更新 crate（GitHub Releases 查询、下载校验、替换与重启编排），可供其他 Rust 应用复用 |
| 其余领域文件 | `src/audit.rs`（审计事件与查询）、`src/policy.rs`（危险命令规则）、`src/sqlguard.rs`（SQL 规则与分类）、`src/crypto.rs`（密钥与口令加密）、`src/netaccess.rs`（局域网来源判定）、`src/ssh.rs`（SSH 连接池）、`src/ui.rs`（内嵌静态资源） |

## 数据库局域网直连网关

```
LAN 客户端 (psql / mysql / redis-cli / 应用驱动)
    │ 原生数据库协议 + 独立 LAN 凭据 + 来源 IP 校验
    ▼
dbconn::lan_proxy (每数据源独立 TCP 端口, 0.0.0.0:<lan_port>)
    │ 按 DbType 分发；单数据源最多 64 并发客户端
    ▼
pg_wire / mysql_wire / redis_wire 的 serve_*_client
    │ 本地认证 → 解析目标库并校验 allowed_databases → 借用对应 PooledWire → 转发协议帧
    ▼
wire::WirePoolSet (按 (数据源, database) 分池的持久化上游会话, 保活/自动重连共享)
    ▼
上游数据库（每个已访问库仅在首次访问或失效重连时登录一次）
```

- **生命周期**：`gateway::bootstrap` 启动时调用 `reconcile_all_lan_listeners()`；`/api/datasources` 的创建、编辑、删除调用 `reconcile_lan_listener()` 热更新；禁用或删除时先 `abort()` 并 `await` 监听任务，确保端口及时释放。
- **凭据隔离**：`lan_username` / `lan_password_enc` 与上游 `username` / `password_enc` 和 MCP 令牌完全独立，分别加密；开启 LAN 必须同时开启 `keepalive_enabled` 并设置独立 LAN 密码；编辑时空白 LAN 密码保留旧凭据。LAN 客户端通过本地认证前不会触发上游登录。
- **按库分池与切库**：`DbSourceManager::wire_pool_for_database()` 使用 `DataSourceRow::resolve_database()` 校验目标库与 `allowed_databases`，在 `SourceConn::pool_connect` 锁内按 `(数据源, database)` 懒建一条持久化上游会话；PostgreSQL startup `database`、MySQL `COM_INIT_DB`、Redis `SELECT` 均切换到对应库的池，MCP 非默认库查询也走同一路径，不再每次新建上游连接。supervisor 保活遍历所有库池，配置变更/断开/停用统一 `WirePoolSet::clear()`。
- **只读守卫（实时）**：`lan_proxy::lan_effective_read_only()` 每条语句前读取最新数据源行，有效只读 = `datasource.mode == readonly || lan_access_mode == readonly`（数据源或 LAN 停用则断连），模式变更对已打开连接立即生效；`lan_guard::check_lan_readonly_sql()` 在协议层拦截写语句、多语句与切换只读属性的语句（PG simple `Q` + extended `P/B/E` 并跟踪 `stmt_sql`/`portal_stmt`，MySQL `COM_QUERY`/`COM_STMT_PREPARE` 并按 `prepared_stmts` 校验 `COM_STMT_EXECUTE`，Redis 仅放行只读命令白名单），被拒语句返回协议错误且不转发上游；READ ONLY 状态的下发仅在非事务中且与上游当前状态不一致时执行。
- **绕过 MCP 护栏**：LAN 路径不进入 `sqlguard` 审批流与 `masked_columns` 脱敏，保留 LAN 认证、`netaccess` IP 策略、会话读写模式（网关层实时只读守卫）、端口冲突检查与并发上限；连接与拒绝事件记入 `db_gateway.*` / `security / db_gateway.*` 审计。
- **MCP 侧一致性**：`execute_write_audited` 在通过审批/规则检查后、实际执行前再次读取数据源，复验 `enabled` 与 `mode == readwrite`，避免审批与执行之间的模式变更竞态；只读查询仍由 `sqlguard` 与只读事务保障。
- **保活复用边界**：`PooledWire` 在协议回到 idle 边界时 `return_clean()`，损坏则 `discard()`；`WirePool::clear()` 提升 generation 并丢弃借出中的旧会话。上游未就绪时不发起新的重复登录，直接向 LAN 客户端返回对应协议的 FATAL/ERR 响应。

## 扩展 MCP 能力

1. 在 `src/mcp/tools/mod.rs` 的 `TOOL_SPECS` 登记工具名、端点分组（`Ssh` / `Db` / `Shared`）与所需权限范围。
2. 在 `src/mcp/tools/schema.rs` 补充 `tools_json()` 的输入 schema 与描述。
3. 在 `src/mcp/tools/ssh.rs`、`db.rs` 或 `shared.rs` 实现处理器，并在 `dispatch_tool` 中增加分发分支。
4. 业务逻辑若较复杂，放在 `gateway` / `dbconn` / `ssh` 等服务层，工具处理器只做参数解析与结果格式化。

工具清单文本由 `TOOL_SPECS` 生成。`mcp::tests` 中的 `tool_registry_and_schema_stay_in_sync` 校验注册表、`tools_json()` 与说明文本一致，`every_registered_tool_has_a_dispatch_branch` 校验每个已注册工具都有分发分支。

## 兼容性约束

本仓库的主产物是 `ssh-mcp-gateway` 二进制；`lib.rs` 仅服务于本仓库的二进制与测试，不承诺对外稳定的 Rust 库 API，模块拆分、`pub` 范围与内部类型可随实现调整。需要保持稳定的是对外行为契约：

- HTTP 路由、请求/响应 JSON 字段、错误码与状态码保持不变。
- SQLite 表结构与设置键（`update_*`、`lan_*` 等）保持不变（更新引擎的设置键由 `gateway::updater` 显式传入，不依赖 crate 默认值）。
- 审计 `category` / `action` / `detail` 字段保持不变。
- CLI 参数、环境变量与配置文件（`credentials.txt`）保持兼容；`serve` 子命令与默认启动等价；Windows 重启延时同时识别 `APP_UPDATER_RESTART_DELAY_MS` 与历史名 `SSH_MCP_RESTART_DELAY_MS`。
- `crates/app-updater` 的公共接口按独立库维护：宿主显式提供设置键与预览通道名称，库内不包含网关特有标识或默认文案。

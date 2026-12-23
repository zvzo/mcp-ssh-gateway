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
| `src/dbconn/` | 数据库数据源：`mod.rs` 连接探测与保活，`sql.rs` SQL 工具执行层 |
| `src/api/` | 管理端 REST 处理器，按资源拆分，`api/mod.rs` 提供 `router()` |
| `src/mcp/` | MCP：`protocol`（与传输无关的 JSON-RPC 分发）、`tools/`（工具注册、schema、SSH/DB/共享工具处理器）、`audit`、`http`、`stdio` |
| `src/http.rs` | 共享 HTTP 设施：`ClientIp` 提取器、`/healthz`、安全响应头 |
| `src/lan.rs` | 仅暴露 MCP 与 `/healthz` 的局域网监听 |
| `src/server.rs` | 合并 API/MCP/UI 路由并启动主 HTTP 服务 |
| `src/cli.rs` | 命令行参数与 `serve` / `mcp` 子命令（仅二进制，不进入库） |
| `crates/app-updater/` | 通用自更新 crate（GitHub Releases 查询、下载校验、替换与重启编排），可供其他 Rust 应用复用 |
| 其余领域文件 | `src/audit.rs`（审计事件与查询）、`src/policy.rs`（危险命令规则）、`src/sqlguard.rs`（SQL 规则与分类）、`src/crypto.rs`（密钥与口令加密）、`src/netaccess.rs`（局域网来源判定）、`src/ssh.rs`（SSH 连接池）、`src/ui.rs`（内嵌静态资源） |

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

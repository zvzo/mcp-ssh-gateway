# 架构说明

## 分层与依赖方向

```
接口层  api/  mcp/  ui.rs  server.rs  lan.rs  http.rs
            │      │
            └──────┴──────────┐
                               ▼
服务层  gateway/  ssh.rs  dbconn/  update.rs
                               │
                               ▼
领域与持久化  models/  db/  policy.rs  sqlguard.rs  audit.rs  crypto.rs  netaccess.rs
```

- 依赖只能自上而下：领域/持久化层不依赖 HTTP、MCP 或界面；服务层不依赖路由、页面与静态资源。
- `ui.rs` 只提供内嵌静态资源，是 REST API 的一个客户端；`api/` 是客户端契约，后续迁移到原生客户端只需实现同一套 `/api/*` 接口。
- `update.rs` 只是网关对通用 `app-updater` crate 的适配层（配置、SQLite 设置、审计事件、优雅关闭钩子），升级逻辑本身与应用无关。

## 目录导航

| 路径 | 职责 |
| --- | --- |
| `src/models/` | 领域模型：`host`、`execution`、`rules`、`approval`、`token`、`datasource`，由 `models/mod.rs` 统一导出 |
| `src/db/` | SQLite 持久化：`settings`、`tokens`、`hosts`、`datasources`、`audit`、`rules`、`approvals` |
| `src/gateway/` | 应用服务与共享状态：`mod.rs` 状态定义、`bootstrap`、`tokens`、`session`、`views`、`execution`、`approval` |
| `src/dbconn/` | 数据库数据源：`mod.rs` 连接探测与保活，`sql.rs` SQL 工具执行层 |
| `src/api/` | 管理端 REST 处理器，按资源拆分，`api/mod.rs` 提供 `router()` |
| `src/mcp/` | MCP：`protocol`（与传输无关的 JSON-RPC 分发）、`tools/`（工具注册、schema、SSH/DB/共享工具处理器）、`audit`、`http`、`stdio` |
| `src/http.rs` | 共享 HTTP 设施：`ClientIp` 提取器、`/healthz`、安全响应头 |
| `src/lan.rs` | 仅暴露 MCP 与 `/healthz` 的局域网监听 |
| `src/server.rs` | 合并 API/MCP/UI 路由并启动主 HTTP 服务 |
| `src/cli.rs` | 命令行参数与 `serve` / `mcp` 子命令（仅二进制，不进入库） |
| `crates/app-updater/` | 通用自更新 crate（GitHub Releases 查询、下载校验、替换与重启编排） |

## 扩展 MCP 能力

1. 在 `src/mcp/tools/mod.rs` 的 `TOOL_SPECS` 登记工具名、端点分组（`Ssh` / `Db` / `Shared`）与所需权限范围。
2. 在 `src/mcp/tools/schema.rs` 补充 `tools_json()` 的输入 schema 与描述。
3. 在 `src/mcp/tools/ssh.rs`、`db.rs` 或 `shared.rs` 实现处理器，并在 `dispatch_tool` 中增加分发分支。
4. 业务逻辑若较复杂，放在 `gateway` / `dbconn` / `ssh` 等服务层，工具处理器只做参数解析与结果格式化。

`mcp::tests::tool_registry_and_schema_stay_in_sync` 会校验注册表与 schema 保持一致。

## 兼容性约束

- HTTP 路由、请求/响应 JSON 字段、错误码与状态码保持不变。
- SQLite 表结构与设置键（`update_*`、`lan_*` 等）保持不变。
- 审计 `category` / `action` / `detail` 字段保持不变。
- CLI 参数、环境变量与配置文件（`credentials.txt`）保持兼容；`serve` 子命令与默认启动等价。
- 对外库入口保留：`models::*`、`gateway::*`、`db::*`、`mcp::{router, tools_json, dispatch_request, run_stdio_proxy, ...}` 等原有路径继续可用。

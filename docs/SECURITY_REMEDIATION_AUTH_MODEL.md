# 权限与安全模型修复方案（高优先级）

> 本文对应 6 项高优先级审计发现的**代码级修复设计**，不含代码改动。所有结论均已对照当前代码逐条核实。
> 适用范围：`mcp-ssh-gateway` 网关本体 + 远端主机执行侧（需运维配合部署）。

---

## 0. 总体判断与分层模型

当前实现的信任边界是"**持有 MCP 令牌 = 全系统 SSH/DB 自由执行**"，规则引擎是唯一的护栏，且这一护栏可被档位降级、可被 shell 语法绕过、可被审批通道绕过。修复的核心不是再加正则，而是把单一护栏拆成五层、并明确每层的责任：

| 层 | 职责 | 是否可绕过 | 当前状态 |
|---|---|---|---|
| L1 身份 | 区分令牌/用户 ID（不仅显示名） | 否 | 部分（有 token_hash，无 token_id 传入授权链） |
| L2 授权 | 对象级：环境/主机/数据源 + 命令模式 | 否 | **缺失** |
| L3 策略 | 正则规则 = 第一层信号 + 不可降级红线 | 是（仅作信号） | 有，但可被档位整体降级 |
| L4 执行边界 | 远端受限执行器（sudoers / wrapper / 容器） | 否 | **缺失** |
| L5 审计与治理 | 管理面隔离、审批重评估、角色分离、不可抵赖 | 否 | 部分（审计在，工具面泄露、单管理员） |

**关键原则**：L3 的正则永远不能作为允许执行的唯一依据；当 `command_mode=readonly|allowlist` 时，L2 的argv 级约束 + L4 的远端执行器共同构成硬边界。

---

## 1. 六项发现核实摘要

| # | 发现 | 核实位置 | 严重度 |
|---|---|---|---|
| F1 | 仅 3 个 scope，无对象级授权/只读模式/命令白名单 | `src/models/token.rs:20-23`、`src/mcp/tools/mod.rs:39-105`、`src/mcp/protocol.rs:155` | Critical |
| F2 | 正则评估原始 command，执行端 `channel.exec(true, command)` 交远端 shell；文件头自认 "not a sandbox" | `src/policy.rs:3,413-487`、`src/ssh.rs:1642`、`src/mcp/tools/ssh.rs:245-280` | Critical |
| F3 | `Observe` 全量降 Alert；`Relaxed` 仅 7 条红线，其余含凭据/外发/横向跳转全部放行 | `src/policy.rs:354-393`、`src/mcp/tools/ssh.rs:263-265` | High |
| F4 | `get_approval` scope=None 且无归属校验；`list_audit_logs`（ssh scope）返回 `page.items` 含 `detail.stdout_preview` | `src/mcp/tools/mod.rs:100-104`、`src/mcp/tools/shared.rs:121-136`、`src/mcp/tools/ssh.rs:604-612` | Critical |
| F5 | `approve_approval` 直接执行 `row.command`；不重评估规则/档位/哈希；审批单无 token_id 绑定 | `src/gateway/approval.rs:433-515`、`src/db/mod.rs:308-333` | Critical |
| F6 | 单共享密码；`--admin-password` 启动即覆盖；审批/规则/凭据/令牌同属 admin | `src/cli.rs:64`、`src/gateway/bootstrap.rs:82-95`、`src/api/auth.rs:116-118` | High |

---

## 2. 修复优先级与阶段

| 阶段 | 条目 | 目标 | 兼容性影响 |
|---|---|---|---|
| **P0 止血** | F4 + F5 | 堵住跨令牌读取与审批后状态利用 | 低：客户端仍需 `get_approval`，但只能查自己的单；`list_audit_logs` 从 MCP 移除 |
| **P1 最小权限** | F1 + F3 | 令牌对象级授权、档位不可降级红线 | 中：需新增授权配置；旧令牌默认收敛或标记 legacy |
| **P2 执行下沉** | F2 | 高危动作落到远端受限执行器 | 中高：需运维在目标主机部署 wrapper / sudoers |
| **P3 治理** | F6 | 多角色、职责分离、双人复核、不可抵赖 | 中：管理面 UI/API 变更，单用户可自动迁移 |

依赖关系：F5 的"申请令牌绑定"依赖 F4 的 `token_id` 字段；F3 的"档位降级双人确认"依赖 F6 的角色；F1 的 `readonly` 命令模式需要 F2 的远端 wrapper 才能真正生效。因此建议按 P0 → P1 → P2 → P3 推进，但 P0 可独立上线。

---

## 3. 逐项详细设计

### F4 跨令牌信息泄露与管理面隔离（P0）

**问题根因**
- `TOOL_SPECS` 中 `get_approval.scope = None`，任何已认证令牌可调用；`tool_get_approval` 只按 UUID 查 `approvals` 表，无任何归属判断，返回 `command`、`sql`、`result` 全文（含 stdout/stderr）。
- `list_audit_logs` 只需要 `ssh` scope，直接把 `page.items` 放入 `structuredContent.logs`，其中 `detail` 含 `stdout_preview`（见 `src/gateway/execution.rs:91`）。

**修复设计**

1. **身份进入授权链**
   - `McpAuth`（`src/gateway/tokens.rs:26`）新增 `token_id: String`：Stored 模式取 `row.id`；Override 模式取固定值 `"startup-override"` 并附 `is_bootstrap: bool = true`。
   - `dispatch_tool` 签名由 `(state, actor, source_ip, name, args)` 扩展为接收 `auth: &McpAuth`；`src/mcp/protocol.rs:171` 透传。`actor` 仅用于审计展示，不再作为授权判据。

2. **审批单绑定申请者**
   - `approvals` 表通过 `Db::ensure_column`（`src/db/mod.rs:407`）增量添加：
     - `requester_token_id TEXT`（旧数据为 NULL）
     - `request_session_id TEXT`（F6 后填充）
   - `create_approval` / `create_db_approval` 增加 `requester_token_id: &str` 参数，写入两列；`ApprovalRow` / `ApprovalView` 同步。
   - **旧单策略（fail-closed）**：`requester_token_id IS NULL` 的历史审批单不允许经 MCP `get_approval` 读取，仅管理面 `/api/approvals/{id}` 可见。

3. **归属校验**
   - `tool_get_approval(state, auth, args)`：查得行后校验 `row.requester_token_id.as_deref() == Some(auth.token_id.as_str())`（Override 模式走相同规则，不豁免）。
   - 不匹配时返回 `status: "not_found"`（与不存在的 UUID 完全同构，避免存在性枚举），并写 `security.mcp.forbidden` 审计记录 `approval_id` 与两个 token_id。
   - `approval_structured` 归属校验通过后才包含 `command`/`sql`/`result`；对申请者本人可保留完整结果。

4. **管理面隔离**
   - 从 `TOOL_SPECS` 与 `dispatch_tool` 移除 `list_audit_logs`；审计查询统一收口到 `/api/audit`、`/api/audit/export`（已有 admin 会话保护，`src/api/mod.rs:301-305`）。
   - `get_approval` 的长期目标也移出 MCP 工具面：客户端轮询改为管理面回调/Webhook，或由管理面签发一次性短时效轮询凭据。过渡期保留 token-bound `get_approval`，由设置开关 `mcp_approval_poll_enabled`（默认开启，建议生产关闭）控制；关闭时 `TOOL_SPECS` 也不再列出该工具。
   - 禁止 MCP 工具面返回任何 `detail` 原始字段、`stdout_preview`、其他令牌的审批或审计数据。

5. **验收标准**
   - 令牌 A 创建审批单，令牌 B 用同一 UUID 调 `get_approval` → `not_found`，且审计出现 `mcp.forbidden`。
   - 任意 `ssh` 令牌调用 `list_audit_logs` → 未知工具/禁用；`/api/audit` 需 admin 会话。
   - 数据库审批单（`kind="db"`）同样只对申请令牌可见。

---

### F5 审批绑定不严密与 TOCTOU（P0）

**问题根因**
- `approve_approval`（`src/gateway/approval.rs:433-515`）在 `claim_approval` 后直接拿 `row.command` 调 `execute_and_audit`，不重新评估规则、不检查当前环境档位、不校验命令完整性与申请者状态，也不禁止自审。

**修复设计**

1. **申请时固化快照**（`create_approval` / `create_db_approval`）
   - 新增列：`command_hash TEXT NOT NULL`、`policy_tier_at_request TEXT NOT NULL`、`policy_epoch_at_request INTEGER NOT NULL`、`target_fingerprint TEXT`（主机/数据源 + 环境绑定摘要）。
   - `command_hash = SHA-256(command.as_bytes())` 使用 `src/crypto.rs` 已有哈希能力；`policy_epoch` 复用 `policy.rs` 的缓存 epoch（`src/policy.rs:349` 附近），规则/设置/环境变更时递增。

2. **批准时重评估流水线**（放在 `claim_approval` 成功之后、`execute_and_audit` 之前；任一步失败即 `finalize_approval` 为 `rejected` 并写 `approval.revalidated` 审计）
   1. `expire_approval_if_due` 已做；再校验当前时间 < `expires_at`。
   2. **禁止自审**：`approver_actor != row.requester`（F6 后比较 `approver_user_id != row.requester_user_id`）。
   3. **命令完整性**：`SHA-256(row.command) == row.command_hash`，否则拒绝（`approval.invalidated: hash_mismatch`）。
   4. **目标与策略快照**：
      - SSH：`db.get_host_row(&row.host_id)` 存在且 `enabled`，`host.environment_id == row.environment_id`；
      - `policy::tier_for_environment(db, Some(&host.environment_id))` 不得比 `policy_tier_at_request` 更宽松（例如请求时 `strict`，批准时已变 `relaxed` → 拒绝）；`policy::snapshot_epoch(db)` 与 `policy_epoch_at_request` 不一致时需重新评估并在更严格时拒绝。
   5. **规则重评估**：`policy::evaluate_for_env(db, Some(&host.environment_id), &row.command)`；若出现 `RuleAction::Block` → **硬拒绝**（"看到什么就执行什么"被截断）；若原先导致审批的 `Approval` 规则已不存在且策略 epoch 变化 → 拒绝并要求重新申请；仅当重评估结果仍为 `Approval` 或更严格且无 `Block` 时放行。
   6. **申请者有效性**：按 `requester_token_id` 查令牌，若已禁用/删除/过期则拒绝（避免吊销令牌的挂起审批仍被批准执行）。
   7. 数据库审批单同样重跑 `sqlguard` 校验、`datasource.mode == "readwrite"`、`allowed_databases` 与 `SHA-256(sql)`。
   8. **执行不可变载荷**：把重评估通过的 `row.command` 作为不可变 `ExecRequest` 传给 L4 受限执行器，审批之后不再经过任何字符串拼接；`approve_approval` 不允许接受客户端传入的命令参数。

3. **原子性保留**：`claim_approval` 的原子认领（`src/db/approvals.rs:169`）继续作为防重复执行的第一关；重评估放在 claim 之后，保证并发下只有一个请求进入重评估和执行路径。

4. **审计**：`approval.revalidated` 记录 `approval_id`、`command_hash`、`policy_tier_at_request`、`policy_tier_now`、`policy_epoch`、`matches`、`decided_by`、`session_id`；拒绝时记录具体失效原因。

5. **验收标准**
   - 申请后禁用该内置规则或把环境档位降为 `relaxed` → 批准被拒，命令不执行。
   - 申请后把目标主机 `enabled=false` / 删除 → 批准被拒。
   - 申请后手动篡改 `approvals.command` → 哈希校验失败，命令不执行。
   - 同一令牌自审 → 拒绝；两个并发 approve 仅一个进入执行。

---

### F1 权限粒度：对象级授权 + 只读命令模式 + 命令白名单（P1）

**问题根因**
- `ALL_TOKEN_SCOPES` 只有 `ssh` / `db:read` / `db:write`；`tool_access_denied`（`src/mcp/tools/mod.rs:136`）只做工具级 scope 判断；`tool_ssh_exec` 解析出 host 后直接评估规则并执行，没有"这个令牌能否访问这台主机"的检查。

**修复设计**

1. **授权数据模型**（新增表 `token_grants`，通过 `migrate()` 建表；旧库自动建表，无需改 `mcp_tokens` 主表）
   ```sql
   CREATE TABLE IF NOT EXISTS token_grants (
       token_id TEXT NOT NULL REFERENCES mcp_tokens(id) ON DELETE CASCADE,
       resource_type TEXT NOT NULL,   -- 'environment' | 'host' | 'datasource'
       resource_id TEXT NOT NULL,
       access TEXT NOT NULL,          -- 'read' | 'exec' | 'write'
       command_mode TEXT NOT NULL DEFAULT 'readonly',  -- 'readonly' | 'allowlist' | 'unrestricted'
       command_allowlist TEXT NOT NULL DEFAULT '[]',   -- JSON: argv 模板数组
       created_at TEXT NOT NULL,
       PRIMARY KEY (token_id, resource_type, resource_id)
   );
   ```
   - 语义：`environment` 授权覆盖其下全部主机/数据源；`host`/`datasource` 为精确资源授权。
   - `command_mode` 仅对 `resource_type IN ('environment','host')` 且 `access='exec'` 有意义；同一令牌对不同主机可有不同模式（例如生产只读、测试白名单）。
   - `command_allowlist` 存 argv 模板（如 `["systemctl","status","*"]`、`["tail","-n","[0-9]+","/var/log/app.log"]`），不是正则匹配整条命令字符串。

2. **令牌签发默认值（fail-closed）**
   - 新建令牌必须显式选择授权环境/主机；**默认 `command_mode=readonly`**，无授权资源时不能执行任何 SSH 命令。
   - 旧令牌迁移：建立 `token_grants` 后，若 `mcp_tokens` 中存在旧行且无 grants，不自动全量放开；提供一次性迁移脚本/向导，由管理员为每个旧令牌显式选择授权范围，并打 `legacy_unrestricted` 标记仅在显式确认后赋予 `unrestricted`。
   - `--mcp-token` Override 模式：同样构造 `McpAuth.grants`，默认 `unrestricted` 但仅用于本地引导，UI 显示告警。

3. **工具层授权检查**
   - `McpAuth` 增加 `grants: TokenGrants` 与 `can_access(resource_type, resource_id, access) -> bool`、`command_mode_for(host_id) -> CommandMode`。
   - `list_environments` / `list_hosts` / `list_databases` / `list_datasources`：按 grants 过滤结果，只返回授权对象。
   - `host_status` / `reconnect_host` / `ssh_exec`：解析 host 后先做 `can_access("host", &host.id, "exec")`；无权限时返回与"主机不存在"同构的错误文案，避免主机枚举。
   - `query_readonly`：`can_access(..., "read")`；`execute_write`：`can_access(..., "write")` + `db:write` scope。

4. **命令模式执行语义**
   - **`readonly`**：网关侧用 shell 词法解析器（不能是简单正则）把 command 拆为 argv；拒绝任何 shell 元字符与结构（`; & | > < $( ) \` \n \r`、heredoc `<<`、全局通配、反斜杠/八进制/十六进制/Unicode 转义、base64/xxd/printf 解码、环境变量赋值前缀、解释器内联 `bash -c`/`python -c`/`perl -e`/`node -e`/`sh -c`）；argv[0] 必须命中只读命令白名单（如 `ls`, `cat`, `head`, `tail`, `grep`, `df`, `free`, `uptime`, `ps`, `ss`, `systemctl status`, `journalctl -u`），且参数不得含路径穿越或敏感路径（`/etc/shadow`、`~/.ssh`、`.env`、云凭据）。通过后才交给 L4 以 `execve` 方式执行。
   - **`allowlist`**：argv 逐段匹配 `command_allowlist` 中的模板，未命中即拒绝，不做正则"包含"判断。
   - **`unrestricted`**：仅受 L3 策略 + L4 执行档案约束；在创建/修改令牌时需二次确认并记录审计 `token.grant_unrestricted`。
   - 注意：这三种模式都**不依赖** `policy::evaluate_for_env` 的放行结果决定可执行性；L3 命中 `Block`/`Approval` 时仍按原流程拦截。

5. **管理面**
   - `/api/tokens` 的创建/更新请求支持 `grants: Vec<TokenGrantInput>`；UI「MCP 接入」页增加按环境/主机勾选授权、命令模式选择、白名单编辑器、授权变更预览与审计。
   - 所有授权变更调用 `policy::invalidate_cache()`（或独立授权缓存失效）并写 `token.grants.updated` 审计。

6. **验收标准**
   - 令牌仅授权 env-A/host-1：列举不出 env-B/host-2，直接指定 host-2 调 `ssh_exec` 被拒。
   - `readonly` 令牌执行 `cat /var/log/app.log` 放行；执行 `cat /var/log/app.log; id`、`cat /etc/shadow`、`base64 -d | sh`、`python -c '...'`、`$(id)` 全部拒绝（且不经规则引擎放行）。
   - `allowlist` 令牌仅能执行白名单 argv 模板，参数变形即拒绝。

---

### F2 正则可绕过：网关降级为信号 + 远端受限执行（P2）

**问题根因**
- `policy.rs:3` 注释已明确 "not a sandbox"；`src/ssh.rs:1642` 执行 `channel.exec(true, req.command)`，远端 shell 对变量拼接、编码、heredoc、脚本文件、注释换行、解释器内联照单全收。纯网关侧无法彻底解决——**必须在远端建立执行边界**。

**修复设计（双层）**

#### A. 网关侧：只把正则当第一层信号，不做执行边界

1. 保留 `policy::evaluate_for_env` 现有 49 条规则用于拦截与审计；新增**混淆检测信号**（`policy::obfuscation_signals(command)`），识别变量拼接、编码管道、heredoc、注释换行、`$'...'`、Unicode 规范化差异、多行脚本等，默认动作 `Alert`，生产环境可设为 `Approval`；命中时把"规范化后的可疑片段"写进审计。
2. 明确语义：`evaluate_for_env` 返回空 **不等于** 命令安全；只有 L2 的 `readonly`/`allowlist` 模式 + L4 才构成硬边界。在 `tool_ssh_exec` 中，当 `command_mode == unrestricted` 且规则无命中时，写 `ssh.exec` 审计带 `boundary: "policy_signal_only"` 标记，便于事后识别风险面。
3. `ssh::execute_and_audit` 不再把任意原始字符串直接送远端 shell，而是根据主机的 `exec_profile` 构造受限调用（见 B）。

#### B. 远端侧：受限执行器（三选一，按主机安全等级）

`hosts` 表通过 `ensure_column` 增加 `exec_profile TEXT NOT NULL DEFAULT 'shell'`、`wrapper_path TEXT NOT NULL DEFAULT '/usr/local/sbin/smg-exec'`、`wrapper_secret_enc TEXT`（网关与远端共享 HMAC 派生密钥的加密存储，或用主机独立密钥）。注意 `HostRow` / `HostView` 不得序列化 `wrapper_secret_enc`。

- **Profile 1：`restricted_wrapper`（推荐默认落地方向）**
  - 网关构造：`/usr/local/sbin/smg-exec --hmac <HMAC(command, ts, nonce)> --ts <ts> --nonce <nonce> --profile <readonly|allowlist|audit> -- <argv...>`。
  - 远端 `smg-exec` 由 root 拥有、`0750`，仅允许 `smg-runner` 用户调用；校验 HMAC 与时间戳防重放；**用 `execve` 直接执行 argv，绝不经过 `sh -c`**；只允许 `/etc/smg/allowlist.d/*.json` 中声明的二进制与参数形态；拒绝解释器、网络客户端、包管理器、提权工具。
  - `sudoers` 精确授权示例（写进部署文档 `docs/DEPLOY_REMOTE_EXEC.md`）：
    ```
    Cmnd_Alias SMG_EXEC = /usr/local/sbin/smg-exec --hmac * --ts * --nonce * --profile * -- *
    smg-runner ALL=(root) NOPASSWD: SMG_EXEC
    Defaults!SMG_EXEC !requiretty, noexec, env_reset, secure_path=/usr/local/sbin:/usr/sbin:/usr/bin:/bin
    ```
    SSH 登录用户为低权限 `smg-runner`，禁止 `sudo -s`、`su`、`bash` 等任何自由 shell 命令。
  - 特别说明：即使网关正则被绕过，攻击载荷到达远端也只能落入 `smg-exec` 的 argv 校验，`execve` 无法解释 shell 元字符；变量拼接/编码/heredoc 在 argv 层面只是普通字符串，不会被执行。
- **Profile 2：`container`（高隔离）**
  - `smg-runner` 仅允许运行 `docker run --rm --network=none --read-only --cap-drop=ALL --pids-limit=64 --memory=256m --user 10001:10001 <img> <argv...>`，命令在一次性隔离容器内执行，需要写文件时只挂载限定目录。
- **Profile 3：`shell`（过渡兼容）**
  - 保留现状 `channel.exec(true, command)`，但对 `production`/`strict` 环境在 UI 与启动日志中告警，并禁止 `readonly`/`allowlist` 模式在此 profile 下生效（避免给用户"已经受限"的错觉）。

#### C. 迁移策略
1. 先在测试/预发主机部署 `smg-exec` + `smg-runner` + sudoers，网关配置 `exec_profile=restricted_wrapper`，以 `allowlist` 模式跑回归。
2. 再逐台切换生产主机；`shell` profile 设为需要显式确认的遗留项，并给出剩余主机清单。
3. 高危动作（如必须执行的运维脚本、特权变更）通过审批 + 远端预先登记的签名脚本（hash 固定）执行，而非审批后自由 shell。

**验收标准**
- 在 `restricted_wrapper` 主机上，通过网关发送 `id; uname -a`、`` `id` ``、`echo $(id)`、`eval "id"`、`bash -c id`、`printf '\x69\x64' | sh`、`cat <<EOF\n...` 等，全部在远端 argv 校验阶段被拒，不产生任何副作用。
- 同一主机上白名单内的 `systemctl status nginx` 正常执行并返回输出。
- `sudo -l` 以 `smg-runner` 身份只能看到 `SMG_EXEC`，无法获取自由 root shell。

---

### F3 环境档位不可大面积降级护栏（P1）

**问题根因**
- `effective_action`（`src/policy.rs:354-378`）：`Observe` 对全部内置规则返回 `RuleAction::Alert`；`Relaxed` 仅保留 7 条 `is_relaxed_red_line`（`src/policy.rs:382-393`）。凭据读取、外发上传、横向跳转等规则被降为 Alert 后，`tool_ssh_exec:263-265` 记录告警并照常执行。

**修复设计**

1. **不可降级规则集（hard floor）**
   - 给 `BuiltinDef`（`src/policy.rs:58`）增加 `non_downgradable: bool`，在 `def()` 构造时按 `category` / `id` 自动标记：
     - 所有 `RuleSeverity::Critical`；
     - `category` 属于 `credential`（`/etc/shadow`、`~/.ssh/id_*`、`.env`、云元数据/凭据）、`exfiltration`（外发上传、DNS/ICMP 隧道、reverse shell）、`lateral_movement`（横向 ssh/scp/ansible/kubectl、容器逃逸）、`anti_forensics`（日志清除/history）、`gateway_tamper`（篡改 gateway DB/规则/配置/审计）；
     - 现有 7 条 `is_relaxed_red_line` 并入该集合。
   - 修改 `effective_action`：
     ```rust
     fn effective_action(def: &BuiltinDef, tier: PolicyTier) -> RuleAction {
         if def.non_downgradable { return def.action; } // 恒为 Block/Approval
         match tier {
             Strict => def.action,
             Standard => /* 现有三条降为 Approval 的逻辑保留 */,
             Relaxed | Observe => match def.action {
                 RuleAction::Block => RuleAction::Approval, // Block 永不降为 Alert
                 RuleAction::Approval => RuleAction::Alert, // 仅非红线 Approval 可降
                 RuleAction::Alert => RuleAction::Alert,
             },
         }
     }
     ```
   - 关键不变量：**任何档位都不能把 `Block` 变成放行**，也不能把 `non_downgradable` 的 `Approval` 降为 `Alert`。
   - `disabled_builtin_rules` 设置项对 `non_downgradable` 规则无效：管理 API 禁用时返回 403，快照加载时也过滤掉对红线的禁用项（防止直接改 DB）。

2. **收紧 `Observe` 语义**
   - `Observe` 仅用于新接入环境的规则调优，且只允许对 `severity <= Medium` 且显式标注 `observable` 的规则降为 Alert；对生产类环境（`environments` 增加 `is_production` 标志或通过命名/标签判定）禁止设置 `Observe`/`Relaxed`，或要求 `confirm=true` + 理由 + 第二人复核（F6）。
   - 档位变更时预览"将放行的规则清单与数量"（复用 `/api/rules` 的 `tier_actions`），并在 `environment_policy.updated` 审计中记录 `downgraded_rule_ids`。

3. **告警不等于放行（高风险场景）**
   - `audit_policy_alert` 记录 `downgraded_from`、`policy_tier`、`boundary`；对 `credential`/`exfiltration`/`lateral_movement` 类规则即使被降为 Alert，也在管理面首页生成待处理告警，便于快速发现误配档位。

4. **验收标准**
   - 把环境设为 `Observe` 或 `Relaxed` 后，取凭据（`cat /etc/shadow`）、外发（`curl -X POST ...`）、横向跳转（`ssh other-host`）、以及 7 条红线仍被 Block/Approval，不执行。
   - 尝试禁用红线规则 → API 403；直接写 `settings.disabled_builtin_rules` → 快照仍生效。
   - 非红线 `Medium` 规则在 `Relaxed` 下降为 Alert 并产生 `policy / alert` 审计（`status=alerted`）。

---

### F6 单管理员、无职责分离与不可抵赖（P3）

**问题根因**
- 全系统只有一个 `admin_password_hash`（`src/db/mod.rs:24`），`--admin-password` 启动时直接覆盖（`src/gateway/bootstrap.rs:84-95`）；`AdminAuth` 只有 `session_id`，`/api/auth/me` 返回固定 `role: "admin"`；审批、规则、凭据、令牌签发全部同一身份。

**修复设计**

1. **多用户 + 角色模型**
   - 新增表：
     ```sql
     CREATE TABLE IF NOT EXISTS admin_users (
         id TEXT PRIMARY KEY,
         username TEXT NOT NULL UNIQUE COLLATE NOCASE,
         display_name TEXT NOT NULL,
         password_hash TEXT NOT NULL,   -- 复用 crypto::hash_password (Argon2id)
         enabled INTEGER NOT NULL DEFAULT 1,
         created_at TEXT NOT NULL,
         updated_at TEXT NOT NULL
     );
     CREATE TABLE IF NOT EXISTS admin_user_roles (
         user_id TEXT NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
         role TEXT NOT NULL,
         PRIMARY KEY (user_id, role)
     );
     CREATE TABLE IF NOT EXISTS admin_sessions (
         id TEXT PRIMARY KEY,
         user_id TEXT NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
         created_at TEXT NOT NULL,
         expires_at TEXT NOT NULL,
         source_ip TEXT
     );
     CREATE TABLE IF NOT EXISTS approval_votes (
         approval_id TEXT NOT NULL REFERENCES approvals(id) ON DELETE CASCADE,
         user_id TEXT NOT NULL,
         decision TEXT NOT NULL,        -- 'approve' | 'reject'
         note TEXT,
         created_at TEXT NOT NULL,
         PRIMARY KEY (approval_id, user_id)
     );
     ```
   - 角色：`approver`（审批/拒绝）、`policy_admin`（规则/档位/环境）、`credential_admin`（主机与数据源凭据）、`token_admin`（MCP 令牌签发/授权/轮换）、`auditor`（只读审计与导出）、`super_admin`（仅初始引导）。
   - `AdminAuth` 扩展 `user_id` 与 `roles: Vec<&'static str>`；`src/api/mod.rs` 的鉴权 extractor 按路由要求检查角色。
   - **迁移兼容**：首次升级时若只有 `admin_password_hash`，自动创建 `admin` 用户并赋予全部角色；UI 引导管理员拆分为多个账号并移除 `super_admin`。

2. **启动参数不再静默重置密码**
   - `--admin-password` 语义改为：**仅当 `admin_users` 表为空时**作为 bootstrap 密码；若已有用户则忽略并在启动日志打印告警。
   - 如需应急重置，必须显式传 `--admin-password` + `--reset-admin-password`（且从控制台/配置文件读取，不写回凭据文件），重置后清除全部会话并写 `auth.password.reset` 审计（含来源 IP、操作者标记为 `startup`）。
   - `write_credentials_file` 不再把明文密码写入 `credentials` 文件（当前 `src/gateway/session.rs:132` 会写入明文），改为只写访问地址与"请用初始化时设置的密码登录"；避免本地凭据文件成为单点泄露。

3. **职责分离与双人复核**
   - 审批人不能是申请人（F5 已校验 actor；F6 后校验 `user_id`）；审批人不能同时拥有 `token_admin` 或 `credential_admin` 角色（职责冲突检查在角色分配时拦截）。
   - 高危审批触发四人眼（four-eyes）：命中 `Critical` 规则、目标环境为生产、或包含 `non_downgradable` 规则时，需要 2 名不同 `approver` 依次批准；第一票把状态置为 `pending_second_approval`，第二票才进入 `claim_approval` + 重评估 + 执行。
   - `policy_tier` 降级、`non_downgradable` 规则禁用、令牌 `unrestricted` 授权变更同样需要 `policy_admin` 发起 + 第二人确认。

4. **不可抵赖审计**
   - `audit_logs` 增加 `user_id TEXT`、`session_id TEXT`、`actor_role TEXT`；既有 `actor` 保留兼容。
   - 增加 hash chain：`audit_logs` 增加 `prev_hash TEXT`、`row_hash TEXT`（对 `ts|category|action|actor|detail|prev_hash` 做 SHA-256）；`/api/audit/export` 附带完整性校验结果，便于发现删改。
   - 审批单记录 `decided_by`（user_id）、`decided_session_id`、`approval_votes`；`approval_audit_base` 写入完整身份链。

5. **验收标准**
   - 启动参数带 `--admin-password` 重启，已有管理员密码不被覆盖。
   - `approver` 角色无法调用 `/api/rules`、`/api/tokens`；`token_admin` 无法批准审批单。
   - 生产环境 Critical 审批单需 2 个不同账号批准后才执行；单账号二次批准被拒。
   - 篡改 `audit_logs` 任一行后，导出校验报完整性失败。

---

## 4. 变更清单（文件与接口）

### 数据库迁移（`src/db/mod.rs::migrate`）
- `approvals`：`requester_token_id`, `request_session_id`, `command_hash`, `policy_tier_at_request`, `policy_epoch_at_request`, `target_fingerprint`, `decided_session_id`, `requires_second_approval`
- `hosts`：`exec_profile`, `wrapper_path`, `wrapper_secret_enc`
- `environments`：`is_production`（可选，用于档位限制）
- `audit_logs`：`user_id`, `session_id`, `actor_role`, `prev_hash`, `row_hash`
- 新表：`token_grants`, `admin_users`, `admin_user_roles`, `admin_sessions`, `approval_votes`

### 核心代码
| 文件 | 改动 |
|---|---|
| `src/models/token.rs` | 增加 `TokenGrant` / `CommandMode` 模型与校验 |
| `src/gateway/tokens.rs` | `McpAuth` 增加 `token_id`, `is_bootstrap`, `grants`；令牌 CRUD 支持 grants |
| `src/db/tokens.rs` | `token_grants` 读写 |
| `src/mcp/tools/mod.rs` | `TOOL_SPECS` 移除 `list_audit_logs`、按开关控制 `get_approval`；`dispatch_tool` 接收 `auth` |
| `src/mcp/protocol.rs` | 透传 `auth` 到工具分发与审计 |
| `src/mcp/tools/ssh.rs` | 对象级授权、命令模式校验、移除 `tool_list_audit_logs` |
| `src/mcp/tools/db.rs` | 数据源对象级授权 |
| `src/mcp/tools/shared.rs` | `tool_get_approval` 归属校验 |
| `src/policy.rs` | `non_downgradable` 红线、`effective_action` 硬底线、`snapshot_epoch`、混淆信号、缓存失效 |
| `src/gateway/approval.rs` | 快照字段、批准时重评估流水线、禁止自审、四人眼 |
| `src/gateway/execution.rs` | 按 `exec_profile` 构造受限命令；审计加 `boundary` |
| `src/ssh.rs` | `execute_and_audit` 传递受限调用；`exec(true, ...)` 仅用于 wrapper 调用 |
| `src/api/auth.rs`, `src/api/mod.rs`, `src/cli.rs`, `src/gateway/bootstrap.rs`, `src/gateway/session.rs` | 多用户/角色、启动参数语义、凭据文件脱敏 |
| `ui/` | 令牌授权配置、档位降级预览、审批双人复核、角色管理 |

### 新增部署文档
- `docs/DEPLOY_REMOTE_EXEC.md`：`smg-exec` 源码/安装、`smg-runner` 用户、sudoers 白名单、容器 profile、白名单 JSON 格式、HMAC 密钥轮换与回滚步骤。

---

## 5. 测试计划

1. **单元测试**：`effective_action` 在 4 档位 × 49 条规则下的矩阵断言（红线恒不降级、Block 恒不降为 Alert）；`token_grants` 授权匹配；argv 解析与元字符拒绝；`command_hash` 校验；角色矩阵。
2. **集成测试**（沿用现有 `src/gateway/tests.rs`、`src/mcp/tests.rs` 模式）：
   - 跨令牌审批隔离（含 db 审批与旧单 NULL token_id）；
   - 审批后档位/规则/主机状态/命令哈希变化的拒绝路径；
   - `readonly` / `allowlist` 绕过载荷矩阵（变量拼接、编码、heredoc、注释换行、解释器内联、脚本文件、多行）；
   - 工具面不可见 `list_audit_logs` 与 `stdout_preview`；
   - 启动参数不覆盖已有管理员密码；四人眼与角色隔离。
3. **远端 E2E**（测试主机）：部署 `smg-exec` 后，通过真实 SSH 执行绕过载荷，核对远端无副作用、审计完整；`sudo -l` 仅见受限命令。
4. **回归与迁移测试**：从旧版 SQLite 文件启动升级，验证 `ensure_column`/新表创建、旧审批单 fail-closed、旧令牌需显式授权。

---

## 6. 残余风险与边界说明

- **网关自身是高价值目标**：SQLite 中保存主机凭据密文与全部审计；应确保数据目录权限、密钥管理（当前凭据文件含明文密码，F6 中一并整改）、以及网关进程隔离。
- **L4 依赖运维部署**：在目标主机完成 `smg-exec`/sudoers 之前，`exec_profile=shell` 的主机仍存在 F2 风险；应以清单方式持续暴露并推动收敛，不可因网关侧新增正则而视为已修复。
- **审批窗口的固有 TOCTOU**：重评估把窗口缩到"重评估完成 → 远端执行"，无法归零（目标主机状态可能在毫秒级变化）；对强一致性要求的场景应要求远端 wrapper 自身再校验一次目标资源/策略版本。
- **可用性取舍**：`readonly`/`allowlist` 和四人眼会增加运维成本；建议先对生产与含敏感数据的环境启用，测试环境可保留 `unrestricted` 但强制审计。

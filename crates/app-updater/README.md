# app-updater

面向 Rust 服务端与桌面原生客户端的通用自更新能力：基于 GitHub Releases 完成版本检查、下载、SHA-256 校验、解压、安装与重启编排。业务侧只需提供自身标识、状态存储与可选的回调钩子。

## 设计

```
┌──────────── 宿主应用（服务 / 桌面客户端 / 其他项目） ────────────┐
│  UpdaterConfig：应用名、版本、commit、仓库、目标平台、资产前缀      │
│  StateStore  ：设置与检查状态持久化（SQLite / JSON 文件 / 自定义）  │
│  Hooks       ：事件回调、安装器、重启前清理、自定义重启方式         │
└───────────────────────────────┬──────────────────────────────────┘
                                │
                     ┌──────────▼──────────┐
                     │      Updater        │
                     │  检查 / 状态 / 安装   │
                     │  后台 worker / 重启   │
                     └──────────┬──────────┘
               ┌────────────────┼─────────────────┐
        GitHub Releases   状态与存储       下载校验与安装
        （网页优先 + API   （StateStore）   （Installer / 内置
          兜底、预览通道）                  可执行文件替换）
```

关键点：

- **核心与宿主解耦**：crate 不依赖具体数据库、Web 框架或 UI；`Updater` 的克隆共享同一状态、互斥锁和安装任务进度。
- **存储可插拔**：实现 `StateStore::get / set` 即可接入现有配置表；桌面端可直接使用 `FileStore`（JSON 文件、原子写入）或 `MemoryStore`。
- **安装可插拔**：内置 `ExecutableInstaller` 会替换当前可执行文件（无权限时回退到 `fallback_dir`）；桌面端可实现 `Installer` 处理 app bundle、安装包或仅暂存文件。
- **重启可插拔**：`on_before_restart` 用于优雅关闭（服务关连接、桌面保存窗口状态），受 `restart_shutdown_timeout`（默认 10 秒）约束，超时会记录日志并继续重启；`on_restart` 自定义拉起方式；未提供时默认 Unix `exec` 自身、Windows 启动新进程后退出（通过 `APP_UPDATER_RESTART_DELAY_MS` 等待旧进程释放资源，宿主应在启动早期读取该环境变量并延时）。
- **并发语义**：检查与安装共用同一把互斥锁；已有检查或安装进行时，新的检查/安装调用立即返回 `BadRequest`（“已有更新操作正在进行中”），不会排队等待长时间下载；后台检查跳过该轮并在下一个 worker tick 重试。
- **事件可观测**：`on_event` 会收到 `update.checked / update.available / update.check_failed / update.installed / update.install_failed / update.restart_deferred / update.restart_scheduled / update.settings_updated`，可写入审计日志、发通知或打点。
- **发布约定**：资产命名 `{asset_prefix}-{target}.tar.gz|.zip` 及同名 `.sha256`；存在 SHA-256 才允许一键安装。可选预览通道读取固定 tag 的滚动预发布版本及清单文件（含 `version / commit / built_at / notes`），提交与运行版本相同的预览构建会被忽略。
- **网络代理**：所有 GitHub 请求（检查更新、API、网页回退、文件下载）默认自动使用系统代理——Windows 读取当前用户 `Internet Settings` 的 `ProxyEnable` / `ProxyServer` / `ProxyOverride`，macOS 读取系统代理配置；同时支持标准环境变量 `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`（环境变量优先，支持 `http://`、`socks5://`、`socks5h://` 等）。适用于设备无法直连 GitHub、但浏览器经代理可访问的场景。若仅使用 PAC 自动配置脚本，请将代理地址显式写入 `HTTPS_PROXY` 环境变量。

## 快速接入

### 桌面 / 命令行应用

```rust
use std::sync::Arc;
use std::time::Duration;
use app_updater::{FileStore, PreviewChannel, Updater, UpdaterConfig};

let config = UpdaterConfig::new("my-desktop-app", "1.2.3", "owner/repo")
    .binary_name("my-desktop-app")
    .fallback_dir(app_data_dir.join("updates"))
    .preview_channel(PreviewChannel::new("preview", "preview.json", "Preview builds"))
    .check_interval(Duration::from_secs(8 * 3600))
    .on_event(Arc::new(|event| {
        // 写入本地日志 / 通知中心
        println!("[update] {} {}: {}", event.action, event.status, event.detail);
    }))
    .on_before_restart(Arc::new(|| {
        Box::pin(async { /* 保存窗口状态、关闭托盘 */ })
    }))
    .on_restart(Arc::new(|| {
        // 重新拉起桌面进程（macOS 可 open -n / 重新 exec 当前可执行文件）
        relaunch();
        Ok(())
    }));

let updater = Updater::new(config, Arc::new(FileStore::new(state_file)));

// 启动时：清理上次安装留下的 restart_required 标记并开启后台检查
updater.reconcile_startup();
let _worker = updater.spawn_worker();

// 用户点击“检查更新”
let status = updater.check("user", None).await?;
if status.has_update {
    updater.start_install("user", None).await?;
}
// 轮询 updater.job() 展示下载/校验/解压/安装进度
// 安装完成后：updater.schedule_restart("user", None)? 或 updater.defer_restart("user", None)?
```

### 服务端应用（复用现有设置表）

```rust
struct DbStore { db: Db }

impl app_updater::StateStore for DbStore {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        self.db.get_setting(key).map_err(|e| e.to_string())
    }
    fn set(&self, key: &str, value: &str) -> Result<(), String> {
        self.db.set_setting(key, value).map_err(|e| e.to_string())
    }
}

let config = UpdaterConfig::new("my-service", env!("APP_VERSION"), "owner/repo")
    .binary_name("my-service")
    .current_commit(build_commit())
    .fallback_dir(data_dir.join("updates"))
    .on_event(Arc::new(move |event| write_audit(&audit_db, event)));
let updater = Updater::new(config, Arc::new(DbStore { db }));
```

网关项目本身即采用这种方式：`src/gateway/updater.rs` 只负责把应用配置、`DbStore`、审计事件和优雅关闭钩子接上 `app_updater`。

### 自定义安装器（可选）

```rust
use app_updater::{InstallContext, InstallRequest, InstallResult, Installer, UpdateError, extract_binary};

struct BundleInstaller;
impl Installer for BundleInstaller {
    fn install(&self, ctx: &InstallContext, req: &InstallRequest<'_>) -> Result<InstallResult, UpdateError> {
        // req.binary 为已校验并解压出的可执行文件；也可以自行使用 req.archive。
        // 例如写入 .app/Contents/MacOS/ 或运行 pkginstaller。
        apply_bundle(req.binary)?;
        Ok(InstallResult { restart_required: true, message: "已更新，重启应用后生效".into() })
    }
}
```

## 可配置项（`UpdaterConfig`）

| 项 | 默认 / 说明 |
| --- | --- |
| `app_name` / `binary_name` | 应用名与压缩包内可执行文件名（Windows 自动补 `.exe`） |
| `current_version` / `current_commit` | 运行中版本与构建提交，由宿主从编译期环境变量注入 |
| `repo` | `owner/repo`，可用 `normalize_repo` 规范化 URL / SSH 形式 |
| `asset_prefix` / `target` | 资产名前缀与目标三元组，默认 `app_name` 与 `platform_target()` |
| `preview` | 可选滚动预览通道（固定 tag、清单文件名、显示名） |
| `check_interval` / `startup_delay` / `worker_tick` | 后台检查间隔（默认 8 小时）、启动延迟、worker 轮询粒度 |
| `fallback_dir` | 无法原地替换时可执行文件存放目录 |
| `github_token` | 私有仓库或更高 API 配额 |
| `force_web_only` | 只使用不消耗 API 配额的网页查询接口 |
| `installer` | 自定义 `Installer`，默认 `ExecutableInstaller` |
| `on_event` / `on_before_restart` / `on_restart` | 事件与生命周期钩子 |
| `restart_shutdown_timeout` | `on_before_restart` 的超时上限，默认 10 秒（经验值，按宿主关闭耗时调整） |
| `keys` | `StateStore` 中使用的键名（`StorageKeys::new(auto_check, preview, state)`），默认 `app_updater_auto_check` / `app_updater_preview` / `app_updater_state`；沿用既有配置表的宿主应显式传入自己的键名 |

## 公共 API 约定

- 公开结构体与错误枚举均标注 `#[non_exhaustive]`，后续新增字段/变体不会破坏宿主；配置统一通过 `UpdaterConfig::new(...).builder()` 构造。
- 预览通道名称、设置键名由宿主显式提供，库只产出结构化状态与事件字段；错误与状态文案为中文，需要本地化的宿主可基于 `status` / `UpdateEvent` 的结构化字段自行渲染。
- 所有 `apply` 类阻塞工作（SHA-256、解压、可执行文件替换）在 `spawn_blocking` 中执行，不占用 async worker 线程；`Updater` 需要在 Tokio runtime 内调用。
- 依赖声明了 `rust-version = "1.88"`（edition 2024）。

## 测试

```bash
cargo test -p app-updater
```

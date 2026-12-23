//! Command line entry point for `ssh-mcp-gateway`.
//!
//! ```text
//! ssh-mcp-gateway [OPTIONS]            # run the gateway (HTTP MCP + optional admin UI)
//! ssh-mcp-gateway mcp --endpoint URL   # stdio <-> Streamable HTTP bridge for stdio-only MCP clients
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use ssh_mcp_gateway::gateway::{Gateway, InitOptions, RuntimeConfig, TokenMode};
use ssh_mcp_gateway::mcp::run_stdio_proxy;
use ssh_mcp_gateway::server;

#[derive(Debug, Parser)]
#[command(
    name = "ssh-mcp-gateway",
    version = env!("SSH_MCP_VERSION"),
    about = "安全、可审计的 SSH MCP 网关：多环境多主机连接池、保活、危险指令拦截与人工审批",
    long_about = None,
    args_conflicts_with_subcommands = false
)]
struct Cli {
    #[command(flatten)]
    serve: ServeArgs,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// HTTP 监听地址（同时提供 MCP 端点与内嵌管理界面）
    #[arg(long, env = "SSH_MCP_BIND", default_value = "127.0.0.1:8787")]
    bind: String,

    /// 数据目录（SQLite 数据库、主密钥、credentials.txt）
    #[arg(long, env = "SSH_MCP_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// 不启动内嵌管理界面：只保留 MCP 端点与 /healthz、/api（无 UI 静态资源）
    #[arg(long, env = "SSH_MCP_NO_UI", default_value_t = false)]
    no_ui: bool,

    /// 对外访问地址（用于界面与凭据文件里展示的 MCP 端点，例如 https://gw.example.com）
    #[arg(long, env = "SSH_MCP_PUBLIC_URL")]
    public_url: Option<String>,

    /// 管理员会话 Cookie 添加 Secure 标记（通过 HTTPS 反向代理访问时建议开启）
    #[arg(long, env = "SSH_MCP_COOKIE_SECURE", default_value_t = false)]
    cookie_secure: bool,

    /// 指定管理员密码（至少 8 个字符）。未指定时首次启动自动生成，可通过界面「设置」修改
    #[arg(
        long,
        env = "SSH_MCP_ADMIN_PASSWORD",
        hide_env_values = true,
        value_name = "PASSWORD"
    )]
    admin_password: Option<String>,

    /// 指定 MCP 访问令牌（至少 8 个字符）。指定后将覆盖数据库存储的令牌且禁止在界面轮换
    #[arg(
        long,
        env = "SSH_MCP_TOKEN",
        hide_env_values = true,
        value_name = "TOKEN"
    )]
    mcp_token: Option<String>,

    /// 日志级别过滤（等价于 RUST_LOG，例如 info、debug、ssh_mcp_gateway=debug）
    #[arg(long, env = "RUST_LOG", default_value = "info")]
    log: String,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// 启动网关（默认命令）
    Serve(ServeCommandArgs),
    /// 以 stdio 方式运行 MCP 桥接，把 JSON-RPC 转发到运行中的网关 HTTP 端点
    Mcp(McpProxyArgs),
}

#[derive(Debug, Args)]
struct ServeCommandArgs {
    #[arg(long, env = "SSH_MCP_BIND", default_value = "127.0.0.1:8787")]
    bind: String,
    #[arg(long, env = "SSH_MCP_DATA_DIR")]
    data_dir: Option<PathBuf>,
    #[arg(long, env = "SSH_MCP_NO_UI", default_value_t = false)]
    no_ui: bool,
    #[arg(long, env = "SSH_MCP_PUBLIC_URL")]
    public_url: Option<String>,
    #[arg(long, env = "SSH_MCP_COOKIE_SECURE", default_value_t = false)]
    cookie_secure: bool,
    #[arg(long, env = "SSH_MCP_ADMIN_PASSWORD", hide_env_values = true)]
    admin_password: Option<String>,
    #[arg(long, env = "SSH_MCP_TOKEN", hide_env_values = true)]
    mcp_token: Option<String>,
    #[arg(long, env = "RUST_LOG", default_value = "info")]
    log: String,
}

#[derive(Debug, Args)]
struct McpProxyArgs {
    /// 运行中网关的 MCP 端点地址，例如 http://127.0.0.1:8787/mcp
    #[arg(long, env = "SSH_MCP_ENDPOINT")]
    endpoint: String,

    /// MCP 访问令牌（管理员密码之外单独的 smg_ 前缀令牌）
    #[arg(long, env = "SSH_MCP_TOKEN", hide_env_values = true)]
    token: String,
}

fn default_data_dir() -> PathBuf {
    if let Some(dir) = dirs::data_dir() {
        dir.join("ssh-mcp-gateway")
    } else if let Some(home) = dirs::home_dir() {
        home.join(".ssh-mcp-gateway")
    } else {
        PathBuf::from("./ssh-mcp-gateway-data")
    }
}

fn init_tracing(filter: &str) {
    let env_filter = EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();
}

fn print_banner(report: &ssh_mcp_gateway::gateway::BootstrapReport, runtime: &RuntimeConfig) {
    println!();
    println!("  SSH MCP Gateway 已启动");
    println!("  ────────────────────────────────────────────────────────────");
    println!("  管理界面 : {}/", runtime.base_url());
    if runtime.ui_enabled {
        println!("             （内嵌管理 UI 已启用；使用 --no-ui 可关闭）");
    } else {
        println!("             （管理 UI 已关闭，仅提供 MCP 端点与 /healthz）");
    }
    println!("  MCP 端点 : {}", runtime.mcp_url());
    println!("  数据目录 : {}", runtime.data_dir.display());
    println!(
        "  令牌模式 : {}",
        match report.token_mode {
            TokenMode::Stored => "数据库加密存储（可在界面轮换）",
            TokenMode::Override => "启动参数 / 环境变量覆盖（界面不可轮换）",
        }
    );
    println!(
        "  主密钥   : {}",
        if report.master_key_source == "env" {
            "来自 SSH_MCP_MASTER_KEY 环境变量"
        } else {
            "数据目录下 master.key（0600）"
        }
    );
    if report.first_run {
        println!("  首次启动 : 管理员密码与 MCP 令牌已初始化");
    }
    println!("  ────────────────────────────────────────────────────────────");
    if let Some(pw) = &report.admin_password {
        println!("  管理员密码 : {pw}");
    }
    if let Some(token) = &report.mcp_token {
        println!("  MCP 令牌   : {token}");
    }
    if report.admin_password.is_some() || report.mcp_token.is_some() {
        println!(
            "  凭据已写入 : {}（权限 0600，请妥善保管）",
            report.credentials_path.display()
        );
    }
    println!();
}

async fn run_serve(args: ServeArgs) -> anyhow::Result<()> {
    init_tracing(&args.log);

    let runtime = RuntimeConfig {
        data_dir: args.data_dir.unwrap_or_else(default_data_dir),
        bind: args.bind.clone(),
        ui_enabled: !args.no_ui,
        public_url: args.public_url,
        cookie_secure: args.cookie_secure,
    };

    let listener = TcpListener::bind(&runtime.bind).await.map_err(|e| {
        anyhow::anyhow!("无法监听 {}：{e}（可通过 --bind 指定其他地址）", runtime.bind)
    })?;
    let local_addr: SocketAddr = listener.local_addr()?;

    // Keep the advertised base URL in sync with the actually bound address
    // (e.g. --bind 127.0.0.1:0) and remember the real port for LAN access.
    let display_runtime = {
        let mut rt = runtime.clone();
        rt.bind = local_addr.to_string();
        rt
    };

    let gateway = Gateway::init(InitOptions {
        runtime: display_runtime.clone(),
        startup_admin_password: args.admin_password,
        mcp_token_override: args.mcp_token,
    })
    .await?;

    print_banner(&gateway.report, &display_runtime);

    if gateway.state.db().lan_access_enabled() {
        match server::reconcile_lan_listener(&gateway.state).await {
            Ok(st) if st.active => {
                tracing::info!(
                    "LAN MCP access enabled on {} (MCP endpoints only)",
                    st.bind.unwrap_or_else(|| "0.0.0.0".into())
                );
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("LAN MCP listener failed to start: {e}"),
        }
    }

    if !display_runtime.ui_enabled {
        tracing::info!("admin UI is disabled (--no-ui)");
    }

    server::serve(gateway.state.clone(), listener).await
}

async fn run_mcp_proxy(args: McpProxyArgs) -> anyhow::Result<()> {
    // stdout is reserved for JSON-RPC frames; all diagnostics must go to stderr.
    let env_filter = EnvFilter::try_new("warn").unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
    run_stdio_proxy(&args.endpoint, &args.token).await
}

#[tokio::main]
async fn main() {
    // On Windows the restarted process is launched before the old one exits;
    // wait briefly so the listening port (and database files) are released.
    if let Ok(ms) = std::env::var(ssh_mcp_gateway::update::RESTART_DELAY_ENV) {
        std::env::remove_var(ssh_mcp_gateway::update::RESTART_DELAY_ENV);
        if let Ok(ms) = ms.trim().parse::<u64>() {
            std::thread::sleep(std::time::Duration::from_millis(ms.min(10_000)));
        }
    }
    let cli = Cli::parse();
    let result = match cli.command {
        None => run_serve(cli.serve).await,
        Some(Command::Serve(sub)) => {
            run_serve(ServeArgs {
                bind: sub.bind,
                data_dir: sub.data_dir,
                no_ui: sub.no_ui,
                public_url: sub.public_url,
                cookie_secure: sub.cookie_secure,
                admin_password: sub.admin_password,
                mcp_token: sub.mcp_token,
                log: sub.log,
            })
            .await
        }
        Some(Command::Mcp(args)) => run_mcp_proxy(args).await,
    };

    if let Err(err) = result {
        eprintln!("错误: {err:?}");
        std::process::exit(1);
    }
}

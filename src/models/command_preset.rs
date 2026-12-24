//! SSH command allowlist preset library (`command_presets`) and argv template
//! validation shared by token grants and preset authoring.
//!
//! Templates are matched segment-by-segment against a parsed argv: a literal
//! segment must match exactly, `*` matches any single argument, and any other
//! segment is treated as an anchored regular expression (for example `[0-9]+`
//! or `nginx|httpd`). The first segment must always be a literal binary so a
//! template can never turn into a wildcard grant for arbitrary commands.

use regex::Regex;
use serde::{Deserialize, Serialize};

pub const MAX_TEMPLATE_TOKENS: usize = 16;
pub const MAX_TEMPLATE_TOKEN_LEN: usize = 128;

/// Binaries that must never start an allowlist template: shells, interpreters,
/// network tunnel tools and privilege escalators can turn a single template
/// into arbitrary execution regardless of the argv guard.
const FORBIDDEN_TEMPLATE_BINARIES: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "ash", "busybox", "sudo", "su",
    "doas", "pkexec", "env", "xargs", "ssh", "scp", "sftp", "nc", "ncat", "netcat", "telnet",
    "socat", "python", "python3", "perl", "ruby", "node", "php", "lua", "awk", "gawk", "mawk",
    "sed", "find",
];

/// Preset categories shown in the UI (id, label).
pub const COMMAND_PRESET_CATEGORIES: &[(&str, &str)] = &[
    ("inspect", "只读查看"),
    ("logs", "日志排查"),
    ("service", "服务管理"),
    ("network", "网络诊断"),
    ("container", "容器 / K8s"),
    ("database", "数据库运维"),
    ("custom", "自定义"),
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommandPreset {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub template: String,
    pub builtin: bool,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl CommandPreset {
    /// Split the normalized template back into argv segments.
    pub fn argv(&self) -> Vec<String> {
        self.template
            .split_whitespace()
            .map(|s| s.to_string())
            .collect()
    }
}

/// Create / update payload for a command preset.
#[derive(Debug, Clone, Deserialize)]
pub struct CommandPresetInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    pub template: String,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct ValidatedCommandPreset {
    pub name: String,
    pub description: String,
    pub category: String,
    pub template: String,
    pub enabled: bool,
}

/// Validate and normalize an argv template from already split segments.
pub fn normalize_argv_template(tokens: &[String]) -> Result<Vec<String>, String> {
    if tokens.is_empty() {
        return Err("命令白名单模板不能为空".into());
    }
    if tokens.len() > MAX_TEMPLATE_TOKENS {
        return Err(format!(
            "命令白名单模板最多 {MAX_TEMPLATE_TOKENS} 段，请缩短命令或使用通配"
        ));
    }
    let mut out = Vec::with_capacity(tokens.len());
    for raw in tokens {
        let token = raw.trim();
        if token.is_empty() {
            return Err("命令白名单模板段不能为空".into());
        }
        if token.chars().count() > MAX_TEMPLATE_TOKEN_LEN {
            return Err(format!(
                "命令白名单模板单段不能超过 {MAX_TEMPLATE_TOKEN_LEN} 个字符"
            ));
        }
        if token
            .chars()
            .any(|c| matches!(c, ';' | '&' | '>' | '<' | '\\' | '$' | '`' | '(' | ')' | '{' | '}' | '\'' | '"' | '\n' | '\r' | '\0') || c.is_control())
        {
            return Err(format!("命令白名单模板段包含不安全的 shell 字符：{token}"));
        }
        if token.starts_with('|') || token.ends_with('|') {
            return Err(format!("命令白名单模板段不能以 | 开头或结尾：{token}"));
        }
        if token != "*" && Regex::new(&format!("^(?:{token})$")).is_err() {
            return Err(format!("命令白名单模板段不是合法的匹配模式：{token}"));
        }
        out.push(token.to_string());
    }
    let first = &out[0];
    if first == "*" || first.contains('|') || first.contains('[') || first.contains('(') {
        return Err(format!(
            "命令白名单模板第一段必须是具体的命令名，不能是通配或正则：{first}"
        ));
    }
    if !first
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-'))
    {
        return Err(format!(
            "命令白名单模板第一段只能包含命令名字符（字母、数字、_ . / -）：{first}"
        ));
    }
    let first_name = first.rsplit('/').next().unwrap_or(first);
    if FORBIDDEN_TEMPLATE_BINARIES.contains(&first_name) {
        return Err(format!(
            "命令白名单模板不允许以 shell、解释器、提权或隧道类命令开头：{first}"
        ));
    }
    Ok(out)
}

/// Validate a single-line template string (`systemctl status *`).
pub fn validate_template_line(template: &str) -> Result<String, String> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Err("命令白名单模板不能为空".into());
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("命令预设模板只能填写单条命令（单行）".into());
    }
    let tokens: Vec<String> = trimmed.split_whitespace().map(|s| s.to_string()).collect();
    let normalized = normalize_argv_template(&tokens)?;
    Ok(normalized.join(" "))
}

/// Validate a `CommandPresetInput` into normalized fields.
pub fn validate_command_preset(
    input: &CommandPresetInput,
) -> Result<ValidatedCommandPreset, String> {
    let name = input.name.trim();
    if name.is_empty() {
        return Err("预设名称不能为空".into());
    }
    if name.chars().count() > 48 {
        return Err("预设名称不能超过 48 个字符".into());
    }
    let description = input
        .description
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if description.chars().count() > 300 {
        return Err("预设说明不能超过 300 个字符".into());
    }
    let category = input
        .category
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .unwrap_or("custom")
        .to_string();
    if !COMMAND_PRESET_CATEGORIES
        .iter()
        .any(|(id, _)| *id == category)
    {
        return Err(format!("未知的预设分类：{category}"));
    }
    let template = validate_template_line(&input.template)?;
    let enabled = input.enabled.unwrap_or(true);
    Ok(ValidatedCommandPreset {
        name: name.to_string(),
        description,
        category,
        template,
        enabled,
    })
}

/// A built-in preset seeded into the database on first migration.
pub struct BuiltinCommandPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub category: &'static str,
    pub template: &'static str,
}

impl From<&BuiltinCommandPreset> for CommandPreset {
    fn from(p: &BuiltinCommandPreset) -> Self {
        let now = crate::db::now_iso();
        CommandPreset {
            id: p.id.to_string(),
            name: p.name.to_string(),
            description: p.description.to_string(),
            category: p.category.to_string(),
            template: p.template.to_string(),
            builtin: true,
            enabled: true,
            created_at: now.clone(),
            updated_at: now,
        }
    }
}

/// Built-in preset library. All templates pass `validate_template_line`;
/// presets only define the per-token allowlist boundary and never bypass the
/// interception rule engine or approval flow.
pub const BUILTIN_COMMAND_PRESETS: &[BuiltinCommandPreset] = &[
    // ---- inspect ----
    BuiltinCommandPreset {
        id: "preset-ls-la",
        name: "查看目录详情",
        description: "列出目录内容与隐藏文件",
        category: "inspect",
        template: "ls -la *",
    },
    BuiltinCommandPreset {
        id: "preset-du-sh",
        name: "查看目录占用",
        description: "查看指定路径的磁盘占用",
        category: "inspect",
        template: "du -sh *",
    },
    BuiltinCommandPreset {
        id: "preset-df-h",
        name: "查看磁盘空间",
        description: "查看文件系统挂载与剩余空间",
        category: "inspect",
        template: "df -h",
    },
    BuiltinCommandPreset {
        id: "preset-free-m",
        name: "查看内存使用",
        description: "以 MB 显示内存与交换分区使用",
        category: "inspect",
        template: "free -m",
    },
    BuiltinCommandPreset {
        id: "preset-ps-aux",
        name: "查看进程列表",
        description: "查看当前全部进程",
        category: "inspect",
        template: "ps aux",
    },
    BuiltinCommandPreset {
        id: "preset-systemctl-status",
        name: "查看服务状态",
        description: "查看 systemd 服务运行状态",
        category: "inspect",
        template: "systemctl status *",
    },
    BuiltinCommandPreset {
        id: "preset-systemctl-is-active",
        name: "检查服务是否活跃",
        description: "返回服务是否正在运行",
        category: "inspect",
        template: "systemctl is-active *",
    },
    // ---- logs ----
    BuiltinCommandPreset {
        id: "preset-tail-log",
        name: "查看日志末尾",
        description: "按行数查看 /var/log 下的日志文件",
        category: "logs",
        template: "tail -n [0-9]+ /var/log/.*",
    },
    BuiltinCommandPreset {
        id: "preset-tail-follow",
        name: "实时跟踪日志",
        description: "持续跟踪 /var/log 下的日志文件（会占用会话直到超时）",
        category: "logs",
        template: "tail -f /var/log/.*",
    },
    BuiltinCommandPreset {
        id: "preset-cat-log",
        name: "查看日志文件",
        description: "输出 /var/log 下的日志文件内容",
        category: "logs",
        template: "cat /var/log/.*",
    },
    BuiltinCommandPreset {
        id: "preset-grep-log",
        name: "搜索日志关键字",
        description: "忽略大小写搜索指定日志文件",
        category: "logs",
        template: "grep -i * /var/log/.*",
    },
    BuiltinCommandPreset {
        id: "preset-journalctl-unit",
        name: "查看服务日志",
        description: "查看指定 unit 最近的 journal 日志",
        category: "logs",
        template: "journalctl -u * -n [0-9]+",
    },
    BuiltinCommandPreset {
        id: "preset-journalctl-boot",
        name: "查看本次启动日志",
        description: "查看本次开机以来的最近 journal 日志",
        category: "logs",
        template: "journalctl -b -n [0-9]+",
    },
    // ---- service (state-changing) ----
    BuiltinCommandPreset {
        id: "preset-systemctl-restart",
        name: "重启服务",
        description: "重启指定 systemd 服务（变更服务状态，命中规则时仍需审批）",
        category: "service",
        template: "systemctl restart *",
    },
    BuiltinCommandPreset {
        id: "preset-systemctl-reload",
        name: "重载服务",
        description: "重载指定 systemd 服务配置（变更服务状态）",
        category: "service",
        template: "systemctl reload *",
    },
    BuiltinCommandPreset {
        id: "preset-systemctl-daemon-reload",
        name: "重载 systemd 配置",
        description: "重新加载 systemd unit 定义",
        category: "service",
        template: "systemctl daemon-reload",
    },
    BuiltinCommandPreset {
        id: "preset-nginx-reload",
        name: "Nginx 重载配置",
        description: "平滑重载 Nginx 配置",
        category: "service",
        template: "nginx -s reload",
    },
    // ---- network ----
    BuiltinCommandPreset {
        id: "preset-ss-tulnp",
        name: "查看监听端口",
        description: "查看 TCP/UDP 监听端口与进程",
        category: "network",
        template: "ss -tulnp",
    },
    BuiltinCommandPreset {
        id: "preset-netstat-tunlp",
        name: "查看网络连接",
        description: "查看网络监听与连接状态",
        category: "network",
        template: "netstat -tunlp",
    },
    BuiltinCommandPreset {
        id: "preset-ping-count",
        name: "连通性测试",
        description: "指定次数 ping 目标地址",
        category: "network",
        template: "ping -c [0-9]+ *",
    },
    // ---- container / k8s ----
    BuiltinCommandPreset {
        id: "preset-docker-ps",
        name: "列出容器",
        description: "查看运行中的 Docker 容器",
        category: "container",
        template: "docker ps",
    },
    BuiltinCommandPreset {
        id: "preset-docker-inspect",
        name: "查看容器详情",
        description: "查看 Docker 容器或镜像的详细信息",
        category: "container",
        template: "docker inspect *",
    },
    BuiltinCommandPreset {
        id: "preset-docker-logs",
        name: "查看容器日志",
        description: "按行数查看指定容器日志",
        category: "container",
        template: "docker logs --tail [0-9]+ *",
    },
    BuiltinCommandPreset {
        id: "preset-docker-restart",
        name: "重启容器",
        description: "重启指定 Docker 容器（变更容器状态）",
        category: "container",
        template: "docker restart *",
    },
    BuiltinCommandPreset {
        id: "preset-compose-restart",
        name: "重启 Compose 服务",
        description: "重启 docker compose 中的指定服务（变更容器状态）",
        category: "container",
        template: "docker compose restart *",
    },
    BuiltinCommandPreset {
        id: "preset-kubectl-get-pods",
        name: "列出命名空间 Pod",
        description: "查看指定命名空间的 Pod",
        category: "container",
        template: "kubectl get pods -n *",
    },
    BuiltinCommandPreset {
        id: "preset-kubectl-describe-pod",
        name: "查看 Pod 详情",
        description: "查看指定命名空间内 Pod 的事件与状态",
        category: "container",
        template: "kubectl describe pod * -n *",
    },
    BuiltinCommandPreset {
        id: "preset-kubectl-logs",
        name: "查看 Pod 日志",
        description: "查看指定命名空间内 Pod 的日志",
        category: "container",
        template: "kubectl logs * -n *",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_presets_have_unique_ids_and_valid_templates() {
        let mut seen = std::collections::HashSet::new();
        for p in BUILTIN_COMMAND_PRESETS {
            assert!(seen.insert(p.id), "duplicate preset id: {}", p.id);
            let normalized = validate_template_line(p.template)
                .unwrap_or_else(|e| panic!("builtin preset {} invalid: {e}", p.id));
            assert_eq!(normalized, p.template, "builtin preset {} not normalized", p.id);
            assert!(
                COMMAND_PRESET_CATEGORIES
                    .iter()
                    .any(|(id, _)| *id == p.category),
                "unknown category on {}",
                p.id
            );
        }
    }

    #[test]
    fn template_validation_rejects_wildcard_binary_and_shell_syntax() {
        for bad in [
            "",
            "   ",
            "*",
            "* status",
            ".* status",
            "systemctl status *; id",
            "systemctl status * && id",
            "bash -c *",
            "systemctl status * | sh",
            "systemctl status $UNIT",
            "systemctl status `id`",
            "cat /var/log/*\nid",
            "systemctl status [",
        ] {
            assert!(
                validate_template_line(bad).is_err(),
                "invalid template accepted: {bad:?}"
            );
        }
    }

    #[test]
    fn template_validation_normalizes_whitespace() {
        assert_eq!(
            validate_template_line("  systemctl   status   * ").unwrap(),
            "systemctl status *"
        );
        assert_eq!(
            validate_template_line("tail -n [0-9]+ /var/log/.*").unwrap(),
            "tail -n [0-9]+ /var/log/.*"
        );
    }

    #[test]
    fn empty_argv_segment_is_rejected() {
        let tokens = vec!["systemctl".to_string(), "".to_string()];
        assert!(normalize_argv_template(&tokens).is_err());
    }
}

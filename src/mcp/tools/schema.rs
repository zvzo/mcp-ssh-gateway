//! JSON schemas advertised through `tools/list`.

use serde_json::{json, Value};

use crate::models::{MAX_OUTPUT_BYTES_LIMIT, MIN_OUTPUT_BYTES_LIMIT};


pub fn tools_json() -> Value {
    json!([
        {
            "name": "list_environments",
            "title": "列出环境",
            "description": "列出所有 SSH 环境及其主机数量与在线概况。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": {
                "title": "列出环境",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "list_hosts",
            "title": "列出主机",
            "description": "列出已配置的 SSH 主机（不含任何密码或私钥），包含所属环境、连接状态、最近保活时间与错误信息。可用 environment 过滤。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "environment": {
                        "type": "string",
                        "description": "环境名称或环境 ID；省略则返回所有环境的主机"
                    }
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "列出主机",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "host_status",
            "title": "查询主机状态",
            "description": "查询单个主机的详细连接状态、保活心跳、重连次数与最近错误。host 可传主机名、主机 ID 或 \"环境/主机\"。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "主机名、主机 ID 或 \"环境/主机\""},
                    "environment": {"type": "string", "description": "环境名称或 ID，用于消除重名歧义"}
                },
                "required": ["host"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "查询主机状态",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "ssh_exec",
            "title": "SSH 执行命令",
            "description": "在目标主机上执行一条 shell 命令并返回 stdout、stderr、退出码、耗时。使用持久连接池（带保活）。危险命令会被拦截：命中人工审批规则时不执行并返回 status=approval_required 与 approval_id（随后用 get_approval 查询结果）；命中直接阻止规则时返回 status=blocked。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "主机名、主机 ID 或 \"环境/主机\""},
                    "environment": {"type": "string", "description": "环境名称或 ID，用于消除重名歧义"},
                    "command": {"type": "string", "description": "要在远程主机上执行的 shell 命令（原样交给远程 shell）"},
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 600,
                        "default": 60,
                        "description": "命令执行超时秒数，默认 60，范围 1-600"
                    },
                    "max_output_bytes": {
                        "type": "integer",
                        "minimum": MIN_OUTPUT_BYTES_LIMIT,
                        "maximum": MAX_OUTPUT_BYTES_LIMIT,
                        "default": 262144,
                        "description": "stdout 与 stderr 各自的捕获上限（字节），默认 262144，范围 64-4194304；超出部分被丢弃并标记截断"
                    },
                    "justification": {
                        "type": "string",
                        "description": "可选。命中审批规则时展示给审批人的操作说明/原因（最多 1000 字符），强烈建议填写"
                    }
                },
                "required": ["host", "command"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "SSH 执行命令",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "get_approval",
            "title": "查询审批单",
            "description": "查询危险命令审批单的状态与执行结果。状态：pending（等待人工处理）、approving（已批准，执行中）、approved（已批准并执行，result 内含 stdout/stderr/exit_code）、failed（批准后执行失败）、rejected（人工拒绝）、expired（超时未处理，系统自动拒绝）。命令未执行前不会产生副作用。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "approval_id": {"type": "string", "description": "ssh_exec 返回的 approval_id"}
                },
                "required": ["approval_id"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "查询审批单",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "reconnect_host",
            "title": "重连主机",
            "description": "主动断开并重新建立指定主机的 SSH 连接（使用最新配置与凭据），返回最新连接状态。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "主机名、主机 ID 或 \"环境/主机\""},
                    "environment": {"type": "string", "description": "环境名称或 ID"}
                },
                "required": ["host"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "重连主机",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        },
        {
            "name": "list_audit_logs",
            "title": "查询审计日志",
            "description": "按条件查询网关审计日志（命令执行、连接事件、审批、配置变更等）。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                    "offset": {"type": "integer", "minimum": 0, "default": 0},
                    "category": {"type": "string", "description": "ssh / approval / policy / mcp / config / auth / security / system"},
                    "status": {"type": "string", "description": "success / error / denied / pending"},
                    "environment": {"type": "string", "description": "环境名称或 ID"},
                    "host": {"type": "string", "description": "主机名、主机 ID 或 \"环境/主机\""}
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "查询审计日志",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "list_datasources",
            "title": "列出数据库数据源",
            "description": "列出已配置的数据库数据源（不含密码），包含所属环境、类型、访问模式（readonly/readwrite）、连接状态、允许访问的数据库、脱敏列与查询限制。可用 environment 过滤。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "environment": {"type": "string", "description": "环境名称或环境 ID；省略则返回所有环境的数据源"}
                },
                "additionalProperties": false
            },
            "annotations": {
                "title": "列出数据库数据源",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "list_databases",
            "title": "列出数据库",
            "description": "列出指定数据源可访问的数据库（已按 allowed_databases 过滤）。支持 PostgreSQL / MySQL / SQL Server / SQLite。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源名称、ID 或 \"环境/数据源\""},
                    "environment": {"type": "string", "description": "环境名称或 ID，用于消除重名歧义"}
                },
                "required": ["datasource"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "列出数据库",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        },
        {
            "name": "list_tables",
            "title": "列出表",
            "description": "列出指定数据源/数据库中的表与视图（包含 schema 与类型）。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源名称、ID 或 \"环境/数据源\""},
                    "database": {"type": "string", "description": "数据库名称；省略使用数据源默认数据库"},
                    "schema": {"type": "string", "description": "schema 名称（PostgreSQL / SQL Server，可选）"},
                    "environment": {"type": "string", "description": "环境名称或 ID"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 500, "description": "最多返回的表数量，默认 500"}
                },
                "required": ["datasource"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "列出表",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        },
        {
            "name": "describe_table",
            "title": "查看表结构",
            "description": "查看指定表的列定义（名称、类型、可空、默认值、主键）与索引。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源名称、ID 或 \"环境/数据源\""},
                    "table": {"type": "string", "description": "表名或视图名"},
                    "database": {"type": "string", "description": "数据库名称；省略使用数据源默认数据库"},
                    "schema": {"type": "string", "description": "schema 名称（PostgreSQL / SQL Server，可选）"},
                    "environment": {"type": "string", "description": "环境名称或 ID"}
                },
                "required": ["datasource", "table"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "查看表结构",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        },
        {
            "name": "query_readonly",
            "title": "数据库只读查询",
            "description": "在指定数据源上执行单条只读 SQL（SELECT / SHOW / DESCRIBE / EXPLAIN），返回列名、行数据、是否截断与耗时。受数据源的 max_rows、超时、脱敏列与 allowed_databases 限制；不允许写语句、多语句、EXPLAIN ANALYZE 与锁/过程调用。只读操作。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源名称、ID 或 \"环境/数据源\""},
                    "sql": {"type": "string", "description": "单条只读 SQL 语句"},
                    "database": {"type": "string", "description": "数据库名称；省略使用数据源默认数据库"},
                    "environment": {"type": "string", "description": "环境名称或 ID"},
                    "max_rows": {"type": "integer", "minimum": 1, "maximum": 10000, "description": "本次最多返回行数；不能超过数据源配置的上限"},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 300, "description": "超时秒数；不能超过数据源配置的超时"},
                    "justification": {"type": "string", "description": "可选，操作说明/原因（写入审计日志，最多 1000 字符）"}
                },
                "required": ["datasource", "sql"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "数据库只读查询",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        },
        {
            "name": "execute_write",
            "title": "数据库写入",
            "description": "在读写模式（readwrite）的数据源上执行单条写入 SQL（INSERT / UPDATE / DELETE 及 DDL）。危险操作（DDL、权限变更、无有效 WHERE 的 UPDATE/DELETE、WHERE 恒真、MERGE/CALL/COPY 等）默认不执行，而是返回 status=approval_required 与 approval_id，需管理员在审批中心批准后由网关执行，随后用 get_approval 查询结果；被拒绝或超时不会执行。只读模式数据源一律拒绝写入。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源名称、ID 或 \"环境/数据源\""},
                    "sql": {"type": "string", "description": "单条写入 SQL 语句"},
                    "database": {"type": "string", "description": "数据库名称；省略使用数据源默认数据库"},
                    "environment": {"type": "string", "description": "环境名称或 ID"},
                    "justification": {"type": "string", "description": "可选。命中危险操作需要审批时展示给审批人的操作说明/原因（最多 1000 字符），建议填写"}
                },
                "required": ["datasource", "sql"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "数据库写入",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            }
        }
    ])
}

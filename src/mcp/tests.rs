use serde_json::{json, Value};

use crate::audit::AuditFilter;
use crate::db::HostRow;
use crate::gateway::AppState;
use crate::gateway::McpAuth;
use crate::models::ApprovalStatus;
use crate::models::DataSourceRow;
use crate::models::DbAccessMode;
use crate::models::SCOPE_DB_READ;

use super::{
    dispatch_request, endpoint_authorized, instructions, mcp_tool_summary, optional_u64,
    parse_http_endpoint, required_string, tool_access_denied, tools_json, tools_json_filtered,
    McpEndpoint, TOOL_SPECS,
};

fn grant_all(db: &crate::db::Db, token_id: &str) {
    db.set_token_grants(
        token_id,
        &[crate::models::TokenGrant {
            resource_type: crate::models::GrantResourceType::Environment,
            resource_id: "*".into(),
            access: crate::models::GrantAccess::Write,
            command_mode: crate::models::CommandMode::Unrestricted,
            command_allowlist: Vec::new(),
        }],
    )
    .unwrap();
}

fn test_mcp_auth() -> McpAuth {
    McpAuth {
        token_id: "test-token".into(),
        is_bootstrap: false,
        token_name: "test".into(),
        actor: "mcp".into(),
        scopes: crate::models::ALL_TOKEN_SCOPES
            .iter()
            .map(|s| s.to_string())
            .collect(),
        grants: crate::models::TokenGrants::full_access(),
    }
}

#[test]
fn parses_http_endpoints() {
    let ep = parse_http_endpoint("http://127.0.0.1:8787/mcp").unwrap();
    assert_eq!(ep.host, "127.0.0.1");
    assert_eq!(ep.port, 8787);
    assert_eq!(ep.path, "/mcp");
    let ep = parse_http_endpoint("http://localhost").unwrap();
    assert_eq!(ep.port, 80);
    assert_eq!(ep.path, "/mcp");
    let ep = parse_http_endpoint("http://[::1]:9000/custom").unwrap();
    assert_eq!(ep.host, "::1");
    assert_eq!(ep.port, 9000);
    assert_eq!(ep.path, "/custom");
    assert!(parse_http_endpoint("https://example.com/mcp").is_err());
    assert!(parse_http_endpoint("ftp://x").is_err());
}

#[test]
fn tools_list_has_unique_names_and_required_exec_fields() {
    let tools = tools_json();
    let arr = tools.as_array().unwrap();
    let names: Vec<&str> = arr.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for name in [
        "ssh_exec",
        "get_approval",
        "list_hosts",
        "list_environments",
        "host_status",
        "reconnect_host",
    ] {
        assert!(names.contains(&name), "missing tool {name}");
    }
    assert!(
        !names.contains(&"list_audit_logs"),
        "audit logs are management-plane only"
    );
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), names.len());
    let exec = arr.iter().find(|t| t["name"] == "ssh_exec").unwrap();
    assert_eq!(exec["inputSchema"]["required"], json!(["host", "command"]));
}

#[test]
fn argument_helpers_validate_ranges() {
    let args = json!({"host":"web-1","command":"uname -a","timeout_secs": 30});
    assert_eq!(required_string(&args, "host").unwrap(), "web-1");
    assert_eq!(optional_u64(&args, "timeout_secs", 60, 1, 600).unwrap(), 30);
    assert!(optional_u64(&args, "timeout_secs", 60, 1, 600).is_ok());
    let bad = json!({"timeout_secs": 0});
    assert!(optional_u64(&bad, "timeout_secs", 60, 1, 600).is_err());
    let bad = json!({"timeout_secs": "30"});
    assert!(optional_u64(&bad, "timeout_secs", 60, 1, 600).is_err());
    assert!(required_string(&json!({"host":"  "}), "host").is_err());
}

fn sample_host(env_id: &str) -> HostRow {
    HostRow {
        id: crate::db::new_id(),
        environment_id: env_id.into(),
        environment_name: "prod".into(),
        name: "web-1".into(),
        host: "127.0.0.1".into(),
        port: 1,
        username: "root".into(),
        auth_type: "password".into(),
        password_enc: None,
        private_key_enc: None,
        passphrase_enc: None,
        host_key_policy: "accept_new".into(),
        host_key_fingerprint: None,
        keepalive_interval_secs: 30,
        keepalive_max_missed: 3,
        connect_timeout_secs: 1,
        max_sessions: 4,
        auto_connect: false,
        enabled: true,
        description: None,
        created_at: crate::db::now_iso(),
        updated_at: crate::db::now_iso(),
    }
}

fn audit_page(state: &AppState, category: &str) -> crate::audit::AuditPage {
    state
        .db()
        .query_audit(&AuditFilter {
            category: Some(category.into()),
            limit: Some(100),
            ..Default::default()
        })
        .unwrap()
}

#[test]
fn tool_summary_describes_arguments() {
    assert_eq!(
        mcp_tool_summary(
            "host_status",
            &json!({"environment": "uat", "host": "app-1"})
        ),
        "environment=uat host=app-1"
    );
    assert_eq!(
        mcp_tool_summary("list_hosts", &json!({"environment": "uat"})),
        "environment=uat"
    );
    assert_eq!(
        mcp_tool_summary("list_environments", &json!({})),
        "列出全部环境"
    );
    assert_eq!(
        mcp_tool_summary("get_approval", &json!({"approval_id": "apr_123"})),
        "approval_id=apr_123"
    );
    let with_cmd = mcp_tool_summary("ssh_exec", &json!({"host": "app-1", "command": "uname -a"}));
    assert_eq!(with_cmd, "host=app-1 command=uname -a");
}

#[tokio::test]
async fn mcp_tool_calls_are_audited_with_meaningful_summary_and_target() {
    let dir = tempfile::TempDir::new().unwrap();
    let runtime = crate::gateway::RuntimeConfig {
        data_dir: dir.path().to_path_buf(),
        bind: "127.0.0.1:0".into(),
        ui_enabled: true,
        public_url: None,
        cookie_secure: false,
    };
    let gw = crate::gateway::Gateway::init(crate::gateway::InitOptions {
        runtime,
        startup_admin_password: Some("test-password-123".into()),
        mcp_token_override: Some("test-token-1234567890".into()),
    })
    .await
    .unwrap();
    let state = gw.state;
    let env = state.db().create_environment("UAT", None).unwrap();
    let host = sample_host(&env.id);
    state.db().insert_host(&host).unwrap();

    // Read-only tool: one mcp/tools/call record with tool, summary and resolved target.
    let params = json!({"name": "host_status", "arguments": {"host": "web-1"}});
    dispatch_request(
        &state,
        &test_mcp_auth(),
        McpEndpoint::All,
        Some("127.0.0.1"),
        "tools/call",
        &params,
    )
    .await
    .unwrap();
    let page = audit_page(&state, "mcp");
    assert_eq!(page.total, 1, "expected exactly one mcp audit record");
    let item = &page.items[0];
    assert_eq!(item.action, "tools/call");
    assert_eq!(item.category, "mcp");
    assert_eq!(item.host_name.as_deref(), Some("web-1"));
    assert_eq!(item.environment_name.as_deref(), Some("UAT"));
    let detail = item.detail.as_ref().unwrap();
    assert_eq!(detail["tool"], json!("host_status"));
    assert_eq!(detail["summary"], json!("host=web-1"));

    // ssh_exec that hits a dangerous-rule (approval flow): only the dedicated
    // approval record is written, no duplicate generic tools/call record.
    let params = json!({
        "name": "ssh_exec",
        "arguments": {"host": "web-1", "command": "rm -rf /"}
    });
    dispatch_request(
        &state,
        &test_mcp_auth(),
        McpEndpoint::All,
        Some("127.0.0.1"),
        "tools/call",
        &params,
    )
    .await
    .unwrap();
    assert_eq!(
        audit_page(&state, "mcp").total,
        1,
        "ssh_exec must not add a duplicate mcp tools/call record"
    );
    let approvals = audit_page(&state, "approval");
    assert_eq!(approvals.total, 1);
    assert_eq!(approvals.items[0].action, "requested");
    assert_eq!(approvals.items[0].command.as_deref(), Some("rm -rf /"));

    // ssh_exec targeting an unknown host: no ssh.exec record exists, so the
    // generic record is kept and filled with tool/command/target/summary.
    let params = json!({
        "name": "ssh_exec",
        "arguments": {"host": "ghost-host", "command": "uptime"}
    });
    dispatch_request(
        &state,
        &test_mcp_auth(),
        McpEndpoint::All,
        Some("127.0.0.1"),
        "tools/call",
        &params,
    )
    .await
    .unwrap();
    let page = audit_page(&state, "mcp");
    assert_eq!(page.total, 2);
    let latest = &page.items[0];
    assert_eq!(latest.host_name.as_deref(), Some("ghost-host"));
    assert_eq!(latest.command.as_deref(), Some("uptime"));
    let detail = latest.detail.as_ref().unwrap();
    assert_eq!(detail["tool"], json!("ssh_exec"));
    assert!(detail["summary"].as_str().unwrap().contains("uptime"));
    assert!(detail["summary"].as_str().unwrap().contains("失败"));

    state.shutdown().await;
}

#[test]
fn tools_and_access_are_scoped_by_endpoint_and_token_scopes() {
    let all: Vec<String> = crate::models::ALL_TOKEN_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let names = |v: Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    };
    let ssh_tools = names(tools_json_filtered(McpEndpoint::Ssh, &all));
    assert!(ssh_tools.contains(&"ssh_exec".to_string()));
    assert!(ssh_tools.contains(&"get_approval".to_string()));
    assert!(!ssh_tools.contains(&"query_readonly".to_string()));
    assert!(!ssh_tools.contains(&"execute_write".to_string()));
    let db_tools = names(tools_json_filtered(McpEndpoint::Db, &all));
    assert!(db_tools.contains(&"query_readonly".to_string()));
    assert!(db_tools.contains(&"execute_write".to_string()));
    assert!(!db_tools.contains(&"ssh_exec".to_string()));

    let read_only: Vec<String> = vec![SCOPE_DB_READ.to_string()];
    let read_tools = names(tools_json_filtered(McpEndpoint::Db, &read_only));
    assert!(read_tools.contains(&"query_readonly".to_string()));
    assert!(!read_tools.contains(&"execute_write".to_string()));

    let db_auth = McpAuth {
        token_id: "reader-token".into(),
        is_bootstrap: false,
        token_name: "reader".into(),
        actor: "mcp:reader".into(),
        scopes: read_only,
        grants: crate::models::TokenGrants::full_access(),
    };
    assert!(tool_access_denied(McpEndpoint::All, &db_auth, "query_readonly").is_none());
    assert!(tool_access_denied(McpEndpoint::All, &db_auth, "execute_write").is_some());
    assert!(tool_access_denied(McpEndpoint::All, &db_auth, "ssh_exec").is_some());
    assert!(tool_access_denied(McpEndpoint::Ssh, &db_auth, "get_approval").is_none());
    assert!(tool_access_denied(McpEndpoint::Db, &db_auth, "get_approval").is_none());
    assert!(!endpoint_authorized(McpEndpoint::Ssh, &db_auth));
    assert!(endpoint_authorized(McpEndpoint::Db, &db_auth));
}

fn sqlite_ds_row(id: &str, env_id: &str, path: &str, mode: DbAccessMode) -> DataSourceRow {
    DataSourceRow {
        id: id.into(),
        environment_id: env_id.into(),
        environment_name: "dev".into(),
        name: if mode == DbAccessMode::Readwrite {
            "rw-sqlite"
        } else {
            "ro-sqlite"
        }
        .into(),
        db_type: "sqlite".into(),
        host: String::new(),
        port: 0,
        database_name: String::new(),
        username: String::new(),
        password_enc: None,
        sqlite_path: path.into(),
        extra_options: "{}".into(),
        mode: mode.as_str().into(),
        max_rows: 50,
        timeout_seconds: 10,
        connect_timeout_secs: 5,
        keepalive_enabled: false,
        keepalive_interval_secs: 30,
        keepalive_max_missed: 3,
        allowed_databases: vec![],
        masked_columns: vec![],
        enabled: true,
        description: None,
        created_at: crate::db::now_iso(),
        updated_at: crate::db::now_iso(),
        lan_enabled: false,
        lan_port: 0,
        lan_username: String::new(),
        lan_password_enc: None,
        lan_pool_size: 1,
        lan_access_mode: DbAccessMode::Readwrite.as_str().into(),
        lan_ip_mode: "inherit".into(),
        lan_whitelist: vec![],
    }
}

#[tokio::test]
async fn sqlite_db_tools_query_write_scope_and_approval_flow() {
    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("shop.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
                "CREATE TABLE orders (id INTEGER PRIMARY KEY, name TEXT NOT NULL, amount REAL);
                 INSERT INTO orders (id, name, amount) VALUES (1, 'alpha', 10.5), (2, 'beta', 20.0);",
            )
            .unwrap();
    }
    let runtime = crate::gateway::RuntimeConfig {
        data_dir: dir.path().join("gateway"),
        bind: "127.0.0.1:0".into(),
        ui_enabled: true,
        public_url: None,
        cookie_secure: false,
    };
    std::fs::create_dir_all(&runtime.data_dir).unwrap();
    let gw = crate::gateway::Gateway::init(crate::gateway::InitOptions {
        runtime,
        startup_admin_password: Some("test-password-123".into()),
        mcp_token_override: None,
    })
    .await
    .unwrap();
    let state = gw.state;
    let env = state.db().create_environment("dev", None).unwrap();
    let path_str = db_path.to_string_lossy().to_string();
    let ro = sqlite_ds_row("ds-ro", &env.id, &path_str, DbAccessMode::Readonly);
    let rw = sqlite_ds_row("ds-rw", &env.id, &path_str, DbAccessMode::Readwrite);
    state.db().insert_datasource(&ro).unwrap();
    state.db().insert_datasource(&rw).unwrap();

    // Use a real stored token so approval binding and requester-token validity
    // checks are exercised end to end.
    let (_, token_view) = state.create_mcp_token("test", None, None).unwrap();
    grant_all(state.db(), &token_view.id);
    let auth = McpAuth {
        token_id: token_view.id,
        is_bootstrap: false,
        actor: format!("mcp:{}", token_view.name),
        token_name: token_view.name,
        scopes: crate::models::ALL_TOKEN_SCOPES
            .iter()
            .map(|s| s.to_string())
            .collect(),
        grants: crate::models::TokenGrants::full_access(),
    };
    let call = |name: &'static str, args: Value| {
        let state = state.clone();
        let auth = auth.clone();
        async move {
            let params = json!({"name": name, "arguments": args});
            let value = dispatch_request(
                &state,
                &auth,
                McpEndpoint::All,
                Some("127.0.0.1"),
                "tools/call",
                &params,
            )
            .await
            .unwrap();
            value
        }
    };

    // list_datasources / list_tables / describe_table
    let res = call("list_datasources", json!({})).await;
    assert_eq!(
        res["structuredContent"]["datasources"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let res = call("list_tables", json!({"datasource": "ro-sqlite"})).await;
    assert_eq!(res["structuredContent"]["total"], json!(1));
    assert_eq!(
        res["structuredContent"]["tables"][0]["name"],
        json!("orders")
    );
    let res = call(
        "describe_table",
        json!({"datasource": "ro-sqlite", "table": "orders"}),
    )
    .await;
    assert_eq!(
        res["structuredContent"]["description"]["columns"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // query_readonly works on the readonly datasource and returns rows.
    let res = call(
        "query_readonly",
        json!({
            "datasource": "ro-sqlite",
            "sql": "SELECT id, name FROM orders ORDER BY id"
        }),
    )
    .await;
    assert_eq!(res["isError"], json!(false));
    assert_eq!(res["structuredContent"]["row_count"], json!(2));
    assert_eq!(res["structuredContent"]["rows"][0][1], json!("alpha"));
    // A write statement is rejected by query_readonly.
    let res = call(
        "query_readonly",
        json!({
            "datasource": "ro-sqlite",
            "sql": "DELETE FROM orders"
        }),
    )
    .await;
    assert_eq!(res["isError"], json!(true));
    assert!(res["structuredContent"]["error"]
        .as_str()
        .unwrap()
        .contains("只读"));

    // execute_write is refused on the readonly datasource.
    let res = call(
        "execute_write",
        json!({
            "datasource": "ro-sqlite",
            "sql": "INSERT INTO orders (id, name, amount) VALUES (3, 'gamma', 1.0)"
        }),
    )
    .await;
    assert_eq!(res["isError"], json!(true));
    assert!(res["structuredContent"]["error"]
        .as_str()
        .unwrap()
        .contains("只读模式"));

    // Simple INSERT on the readwrite datasource executes immediately.
    let res = call(
        "execute_write",
        json!({
            "datasource": "rw-sqlite",
            "sql": "INSERT INTO orders (id, name, amount) VALUES (3, 'gamma', 1.0)"
        }),
    )
    .await;
    assert_eq!(res["isError"], json!(false));
    assert_eq!(res["structuredContent"]["status"], json!("executed"));
    assert_eq!(res["structuredContent"]["affected_rows"], json!(1));

    // DELETE without WHERE needs approval and must NOT execute yet.
    let res = call(
        "execute_write",
        json!({
            "datasource": "rw-sqlite",
            "sql": "DELETE FROM orders",
            "justification": "cleanup test rows"
        }),
    )
    .await;
    assert_eq!(res["isError"], json!(false));
    assert_eq!(
        res["structuredContent"]["status"],
        json!("approval_required")
    );
    let approval_id = res["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    {
        let page = state.db().list_approvals(Some("pending"), 10, 0).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].kind, "db");
        assert_eq!(page.items[0].datasource_name.as_deref(), Some("rw-sqlite"));
    }
    // Table still has 3 rows.
    let res = call(
        "query_readonly",
        json!({
            "datasource": "rw-sqlite",
            "sql": "SELECT COUNT(*) AS n FROM orders"
        }),
    )
    .await;
    assert_eq!(res["structuredContent"]["rows"][0][0], json!(3));

    // Approving runs the stored SQL once and stores the DbExecResult.
    let view = crate::gateway::approve_approval(&state, &approval_id, "admin", Some("ok"), None)
        .await
        .unwrap();
    assert_eq!(view.status, ApprovalStatus::Approved);
    let db_res = view.db_result.expect("db result recorded");
    assert_eq!(db_res.affected_rows, 3);
    let res = call("get_approval", json!({"approval_id": approval_id})).await;
    assert_eq!(res["structuredContent"]["kind"], json!("db"));
    assert_eq!(res["structuredContent"]["executed"], json!(true));
    assert_eq!(
        res["structuredContent"]["db_result"]["affected_rows"],
        json!(3)
    );

    let res = call(
        "query_readonly",
        json!({
            "datasource": "rw-sqlite",
            "sql": "SELECT COUNT(*) AS n FROM orders"
        }),
    )
    .await;
    assert_eq!(res["structuredContent"]["rows"][0][0], json!(0));

    // A token with only db:read cannot call execute_write.
    let reader = McpAuth {
        token_id: "reader-token".into(),
        is_bootstrap: false,
        token_name: "reader".into(),
        actor: "mcp:reader".into(),
        scopes: vec![SCOPE_DB_READ.to_string()],
        grants: crate::models::TokenGrants::full_access(),
    };
    let params = json!({"name": "execute_write", "arguments": {
        "datasource": "rw-sqlite",
        "sql": "INSERT INTO orders (id, name, amount) VALUES (9, 'x', 0)"
    }});
    let res = dispatch_request(
        &state,
        &reader,
        McpEndpoint::All,
        Some("127.0.0.1"),
        "tools/call",
        &params,
    )
    .await
    .unwrap();
    assert_eq!(res["isError"], json!(true));
    assert_eq!(res["structuredContent"]["status"], json!("forbidden"));

    // Audit trail: db/query, db/exec and approval records exist.
    let db_logs = audit_page(&state, "db");
    assert!(db_logs.items.iter().any(|l| l.action == "query"));
    assert!(db_logs.items.iter().any(|l| l.action == "exec"));
    let approvals = audit_page(&state, "approval");
    assert!(approvals.items.iter().any(|l| l.action == "requested"));
    assert!(approvals.items.iter().any(|l| l.action == "approved"));
    state.shutdown().await;
}

#[test]
fn tool_registry_and_schema_stay_in_sync() {
    let tools = tools_json();
    let schema_names: Vec<&str> = tools
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for spec in TOOL_SPECS {
        assert!(
            schema_names.contains(&spec.name),
            "tool {} is registered but missing from tools_json()",
            spec.name
        );
    }
    for name in &schema_names {
        assert!(
            TOOL_SPECS.iter().any(|s| s.name == *name),
            "tool {name} is exposed in tools_json() but missing from TOOL_SPECS"
        );
    }
    assert_eq!(TOOL_SPECS.len(), schema_names.len());

    let instructions = instructions();
    for name in &schema_names {
        assert!(
            instructions.contains(*name),
            "instructions text is missing tool {name}"
        );
    }
}

#[tokio::test]
async fn every_registered_tool_has_a_dispatch_branch() {
    let dir = tempfile::TempDir::new().unwrap();
    let runtime = crate::gateway::RuntimeConfig {
        data_dir: dir.path().to_path_buf(),
        bind: "127.0.0.1:0".into(),
        ui_enabled: true,
        public_url: None,
        cookie_secure: false,
    };
    let gw = crate::gateway::Gateway::init(crate::gateway::InitOptions {
        runtime,
        startup_admin_password: Some("test-password-123".into()),
        mcp_token_override: Some("test-token-1234567890".into()),
    })
    .await
    .unwrap();
    let state = gw.state;
    for spec in TOOL_SPECS {
        if let Err(err) =
            super::tools::dispatch_tool(&state, &test_mcp_auth(), None, spec.name, &json!({})).await
        {
            assert!(
                !err.message.contains("未知工具"),
                "tool {} is registered and advertised but has no dispatch branch: {}",
                spec.name,
                err.message
            );
        }
    }
    state.shutdown().await;
}

async fn call_get_approval(state: &crate::gateway::AppState, auth: &McpAuth, id: &str) -> Value {
    let params = json!({"name": "get_approval", "arguments": {"approval_id": id}});
    dispatch_request(
        state,
        auth,
        McpEndpoint::All,
        Some("127.0.0.1"),
        "tools/call",
        &params,
    )
    .await
    .unwrap()
}

fn dummy_ssh_host(env_id: &str) -> HostRow {
    HostRow {
        id: crate::db::new_id(),
        environment_id: env_id.into(),
        environment_name: "prod".into(),
        name: "web-1".into(),
        host: "127.0.0.1".into(),
        port: 1,
        username: "root".into(),
        auth_type: "password".into(),
        password_enc: None,
        private_key_enc: None,
        passphrase_enc: None,
        host_key_policy: "accept_new".into(),
        host_key_fingerprint: None,
        keepalive_interval_secs: 30,
        keepalive_max_missed: 3,
        connect_timeout_secs: 1,
        max_sessions: 4,
        auto_connect: false,
        enabled: true,
        description: None,
        created_at: crate::db::now_iso(),
        updated_at: crate::db::now_iso(),
    }
}

#[tokio::test]
async fn get_approval_is_scoped_to_requesting_token() {
    let dir = tempfile::TempDir::new().unwrap();
    let runtime = crate::gateway::RuntimeConfig {
        data_dir: dir.path().join("gateway"),
        bind: "127.0.0.1:0".into(),
        ui_enabled: true,
        public_url: None,
        cookie_secure: false,
    };
    std::fs::create_dir_all(&runtime.data_dir).unwrap();
    let gw = crate::gateway::Gateway::init(crate::gateway::InitOptions {
        runtime,
        startup_admin_password: Some("test-password-123".into()),
        mcp_token_override: None,
    })
    .await
    .unwrap();
    let state = gw.state;
    let (_, token_a) = state.create_mcp_token("token-a", None, None).unwrap();
    let (_, token_b) = state.create_mcp_token("token-b", None, None).unwrap();
    let env = state.db().create_environment("prod", None).unwrap();
    let host = dummy_ssh_host(&env.id);
    state.db().insert_host(&host).unwrap();
    let matches = vec![crate::models::RuleMatch {
        rule_id: "builtin.rm_rf_system_root".into(),
        rule_name: "递归删除关键系统目录".into(),
        description: "test".into(),
        severity: crate::models::RuleSeverity::Critical,
        action: crate::models::RuleAction::Approval,
        matched_text: "rm -rf /".into(),
        builtin: true,
        downgraded_from: None,
    }];
    let view = crate::gateway::create_approval(
        &state,
        &host,
        &crate::models::ExecRequest::new("rm -rf /"),
        &matches,
        "mcp:token-a",
        &token_a.id,
        None,
        None,
    )
    .unwrap();
    let auth_a = McpAuth {
        token_id: token_a.id.clone(),
        is_bootstrap: false,
        token_name: token_a.name,
        actor: "mcp:token-a".into(),
        scopes: crate::models::ALL_TOKEN_SCOPES
            .iter()
            .map(|s| s.to_string())
            .collect(),
        grants: crate::models::TokenGrants::full_access(),
    };
    let auth_b = McpAuth {
        token_id: token_b.id.clone(),
        is_bootstrap: false,
        token_name: token_b.name,
        actor: "mcp:token-b".into(),
        scopes: crate::models::ALL_TOKEN_SCOPES
            .iter()
            .map(|s| s.to_string())
            .collect(),
        grants: crate::models::TokenGrants::full_access(),
    };

    // Owner can read the command and status.
    let own = call_get_approval(&state, &auth_a, &view.id).await;
    assert_eq!(own["structuredContent"]["status"], json!("pending"));
    assert_eq!(own["structuredContent"]["command"], json!("rm -rf /"));

    // Another token gets an indistinguishable not_found response (only the
    // caller-supplied approval_id is echoed, no command/SQL/result fields).
    let foreign = call_get_approval(&state, &auth_b, &view.id).await;
    let missing = call_get_approval(&state, &auth_b, "no-such-approval").await;
    assert_eq!(foreign["structuredContent"]["status"], json!("not_found"));
    assert_eq!(foreign["structuredContent"]["executed"], json!(false));
    assert_eq!(
        foreign["structuredContent"]["status"],
        missing["structuredContent"]["status"]
    );
    for key in ["command", "sql", "result", "db_result", "matches"] {
        assert!(
            foreign["structuredContent"].get(key).is_none(),
            "{key} leaked"
        );
    }

    // Legacy rows without a token binding are fail-closed on the tool surface.
    let mut legacy = state.db().get_approval(&view.id).unwrap().unwrap();
    legacy.id = crate::db::new_id();
    legacy.requester_token_id = None;
    state.db().insert_approval(&legacy).unwrap();
    let legacy_res = call_get_approval(&state, &auth_a, &legacy.id).await;
    assert_eq!(
        legacy_res["structuredContent"]["status"],
        json!("not_found")
    );

    let page = state
        .db()
        .query_audit(&AuditFilter {
            category: Some("security".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(page.items.iter().any(|a| {
        a.action == "mcp.forbidden"
            && a.detail.as_ref().and_then(|d| d["reason"].as_str()) == Some("approval_not_owned")
    }));
    state.shutdown().await;
}

#[tokio::test]
async fn audit_logs_are_not_exposed_as_mcp_tool() {
    let dir = tempfile::TempDir::new().unwrap();
    let runtime = crate::gateway::RuntimeConfig {
        data_dir: dir.path().join("gateway"),
        bind: "127.0.0.1:0".into(),
        ui_enabled: true,
        public_url: None,
        cookie_secure: false,
    };
    std::fs::create_dir_all(&runtime.data_dir).unwrap();
    let gw = crate::gateway::Gateway::init(crate::gateway::InitOptions {
        runtime,
        startup_admin_password: Some("test-password-123".into()),
        mcp_token_override: None,
    })
    .await
    .unwrap();
    let state = gw.state;
    let err = dispatch_request(
        &state,
        &test_mcp_auth(),
        McpEndpoint::All,
        None,
        "tools/call",
        &json!({"name": "list_audit_logs", "arguments": {}}),
    )
    .await
    .unwrap_err();
    assert!(err.message.contains("未知工具"));
    let list = dispatch_request(
        &state,
        &test_mcp_auth(),
        McpEndpoint::All,
        None,
        "tools/list",
        &json!({}),
    )
    .await
    .unwrap();
    assert!(!list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "list_audit_logs"));
    state.shutdown().await;
}

async fn init_test_gateway(dir: &tempfile::TempDir) -> crate::gateway::AppState {
    let runtime = crate::gateway::RuntimeConfig {
        data_dir: dir.path().join("gateway"),
        bind: "127.0.0.1:0".into(),
        ui_enabled: true,
        public_url: None,
        cookie_secure: false,
    };
    std::fs::create_dir_all(&runtime.data_dir).unwrap();
    let gw = crate::gateway::Gateway::init(crate::gateway::InitOptions {
        runtime,
        startup_admin_password: Some("test-password-123".into()),
        mcp_token_override: None,
    })
    .await
    .unwrap();
    gw.state
}

fn test_host(env_id: &str, env_name: &str, name: &str) -> HostRow {
    HostRow {
        id: crate::db::new_id(),
        environment_id: env_id.into(),
        environment_name: env_name.into(),
        name: name.into(),
        host: "127.0.0.1".into(),
        port: 1,
        username: "root".into(),
        auth_type: "password".into(),
        password_enc: None,
        private_key_enc: None,
        passphrase_enc: None,
        host_key_policy: "accept_new".into(),
        host_key_fingerprint: None,
        keepalive_interval_secs: 30,
        keepalive_max_missed: 3,
        connect_timeout_secs: 1,
        max_sessions: 4,
        auto_connect: false,
        enabled: true,
        description: None,
        created_at: crate::db::now_iso(),
        updated_at: crate::db::now_iso(),
    }
}

async fn call_tool(
    state: &crate::gateway::AppState,
    auth: &McpAuth,
    name: &str,
    args: Value,
) -> Value {
    dispatch_request(
        state,
        auth,
        McpEndpoint::All,
        None,
        "tools/call",
        &json!({"name": name, "arguments": args}),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn token_grants_restrict_visible_objects_and_hosts() {
    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("shop.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY); INSERT INTO items VALUES (1);",
        )
        .unwrap();
    }
    let state = init_test_gateway(&dir).await;
    let env_a = state.db().create_environment("env-a", None).unwrap();
    let env_b = state.db().create_environment("env-b", None).unwrap();
    let host_a = test_host(&env_a.id, "env-a", "host-1");
    let host_b = test_host(&env_b.id, "env-b", "host-2");
    state.db().insert_host(&host_a).unwrap();
    state.db().insert_host(&host_b).unwrap();
    let mut ds = sqlite_ds_row(
        "ds-ro",
        &env_a.id,
        &db_path.to_string_lossy(),
        DbAccessMode::Readonly,
    );
    ds.environment_name = "env-a".into();
    state.db().insert_datasource(&ds).unwrap();

    let (plain, _) = state
        .create_mcp_token_with_grants(
            "scoped",
            None,
            None,
            None,
            Some(&[
                crate::models::TokenGrant {
                    resource_type: crate::models::GrantResourceType::Host,
                    resource_id: host_a.id.clone(),
                    access: crate::models::GrantAccess::Exec,
                    command_mode: crate::models::CommandMode::Readonly,
                    command_allowlist: Vec::new(),
                },
                crate::models::TokenGrant {
                    resource_type: crate::models::GrantResourceType::Datasource,
                    resource_id: ds.id.clone(),
                    access: crate::models::GrantAccess::Read,
                    command_mode: crate::models::CommandMode::Readonly,
                    command_allowlist: Vec::new(),
                },
            ]),
        )
        .unwrap();
    let auth = state.authenticate_mcp_token(&plain, None).unwrap();

    let envs = call_tool(&state, &auth, "list_environments", json!({})).await;
    let listed = envs["structuredContent"]["environments"]
        .as_array()
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["id"], json!(env_a.id));
    assert_eq!(listed[0]["hosts"].as_array().unwrap().len(), 1);

    let hosts = call_tool(&state, &auth, "list_hosts", json!({})).await;
    let listed = hosts["structuredContent"]["hosts"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["id"], json!(host_a.id));

    let dss = call_tool(&state, &auth, "list_datasources", json!({})).await;
    assert_eq!(
        dss["structuredContent"]["datasources"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let denied = call_tool(
        &state,
        &auth,
        "ssh_exec",
        json!({"host": "host-2", "command": "id"}),
    )
    .await;
    assert_eq!(
        denied["structuredContent"]["error"],
        json!("未找到主机：host-2")
    );

    let ok = call_tool(
        &state,
        &auth,
        "query_readonly",
        json!({"datasource": "ds-ro", "sql": "SELECT COUNT(*) FROM items"}),
    )
    .await;
    assert_eq!(ok["structuredContent"]["rows"][0][0], json!(1));

    let denied = call_tool(
        &state,
        &auth,
        "execute_write",
        json!({"datasource": "ds-ro", "sql": "INSERT INTO items VALUES (2)"}),
    )
    .await;
    assert_eq!(
        denied["structuredContent"]["error"],
        json!("未找到数据源：ds-ro")
    );
    state.shutdown().await;
}

#[tokio::test]
async fn token_command_mode_readonly_and_allowlist_boundary() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = init_test_gateway(&dir).await;
    let env = state.db().create_environment("env-a", None).unwrap();
    let host = test_host(&env.id, "env-a", "host-1");
    state.db().insert_host(&host).unwrap();

    let make_auth = |mode: crate::models::CommandMode, allowlist: Vec<Vec<String>>| {
        let (plain, _) = state
            .create_mcp_token_with_grants(
                &format!("token-{}-{}", mode.as_str(), &crate::db::new_id()[..6]),
                None,
                None,
                None,
                Some(&[crate::models::TokenGrant {
                    resource_type: crate::models::GrantResourceType::Host,
                    resource_id: host.id.clone(),
                    access: crate::models::GrantAccess::Exec,
                    command_mode: mode,
                    command_allowlist: allowlist,
                }]),
            )
            .unwrap();
        state.authenticate_mcp_token(&plain, None).unwrap()
    };

    let ro = make_auth(crate::models::CommandMode::Readonly, Vec::new());
    let safe = call_tool(
        &state,
        &ro,
        "ssh_exec",
        json!({"host": "host-1", "command": "cat /var/log/app.log"}),
    )
    .await;
    assert_ne!(safe["structuredContent"]["status"], json!("denied"));
    for cmd in [
        "cat /var/log/app.log; id",
        "cat /etc/shadow",
        "cat /var/log/../../etc/shadow",
        "base64 -d /tmp/x | sh",
        "$(id)",
        "python3 -c 'import os; os.system(\"id\")'",
        "bash -c id",
        "FOO=bar cat /var/log/app.log",
    ] {
        let res = call_tool(
            &state,
            &ro,
            "ssh_exec",
            json!({"host": "host-1", "command": cmd}),
        )
        .await;
        assert_eq!(
            res["structuredContent"]["status"],
            json!("denied"),
            "allowed: {cmd}"
        );
        assert_eq!(res["structuredContent"]["command_mode"], json!("readonly"));
    }

    let templates = vec![
        vec!["systemctl".into(), "status".into(), "*".into()],
        vec![
            "tail".into(),
            "-n".into(),
            "[0-9]+".into(),
            "/var/log/app.log".into(),
        ],
    ];
    let al = make_auth(crate::models::CommandMode::Allowlist, templates);
    for cmd in ["systemctl status nginx", "tail -n 20 /var/log/app.log"] {
        let res = call_tool(
            &state,
            &al,
            "ssh_exec",
            json!({"host": "host-1", "command": cmd}),
        )
        .await;
        assert_ne!(
            res["structuredContent"]["status"],
            json!("denied"),
            "rejected: {cmd}"
        );
    }
    for cmd in [
        "systemctl restart nginx",
        "systemctl status nginx; id",
        "tail -n 20 /etc/shadow",
    ] {
        let res = call_tool(
            &state,
            &al,
            "ssh_exec",
            json!({"host": "host-1", "command": cmd}),
        )
        .await;
        assert_eq!(
            res["structuredContent"]["status"],
            json!("denied"),
            "allowed: {cmd}"
        );
    }
    state.shutdown().await;
}

#[tokio::test]
async fn approval_rejects_when_requester_grants_narrowed() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = init_test_gateway(&dir).await;
    let env = state.db().create_environment("env-a", None).unwrap();
    let host = test_host(&env.id, "env-a", "host-1");
    state.db().insert_host(&host).unwrap();

    let (plain, view) = state
        .create_mcp_token_with_grants(
            "requester",
            None,
            None,
            None,
            Some(&[crate::models::TokenGrant {
                resource_type: crate::models::GrantResourceType::Host,
                resource_id: host.id.clone(),
                access: crate::models::GrantAccess::Exec,
                command_mode: crate::models::CommandMode::Unrestricted,
                command_allowlist: Vec::new(),
            }]),
        )
        .unwrap();
    let auth = state.authenticate_mcp_token(&plain, None).unwrap();
    let res = call_tool(
        &state,
        &auth,
        "ssh_exec",
        json!({"host": "host-1", "command": "rm -rf /"}),
    )
    .await;
    let approval_id = res["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Narrow the requester's grant after the approval was created.
    state
        .db()
        .set_token_grants(
            &view.id,
            &[crate::models::TokenGrant {
                resource_type: crate::models::GrantResourceType::Host,
                resource_id: host.id.clone(),
                access: crate::models::GrantAccess::Exec,
                command_mode: crate::models::CommandMode::Readonly,
                command_allowlist: Vec::new(),
            }],
        )
        .unwrap();
    let approved = crate::gateway::approve_approval(&state, &approval_id, "admin", None, None)
        .await
        .unwrap();
    assert_eq!(approved.status, ApprovalStatus::Rejected);
    assert!(approved
        .error
        .as_deref()
        .unwrap_or("")
        .contains("command_mode_denied"));
    state.shutdown().await;
}

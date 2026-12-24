use crate::crypto::token_hash;
use crate::crypto::token_hint;
use crate::crypto::Crypto;
use crate::db::format_iso;
use crate::db::new_id;
use crate::db::now_iso;
use crate::db::Db;
use crate::db::HostRow;
use crate::db::SETTING_ADMIN_PASSWORD_HASH;
use crate::db::SETTING_MCP_TOKEN_ENC;
use crate::models::ApprovalRow;
use crate::models::ApprovalStatus;
use crate::models::ExecRequest;
use crate::models::RuleMatch;
use crate::models::DEFAULT_TOKEN_NAME;
use chrono::Utc;

use super::{
    approve_approval, audit_policy_alert, create_approval, expire_due_approvals_once,
    refresh_approval, reject_approval, AppState, ApprovalActionError, Gateway, InitOptions,
    RuntimeConfig, TokenError, TokenMode, TokenUpdate,
};
use tempfile::TempDir;

fn grant_all(db: &Db, token_id: &str) {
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

async fn test_state() -> (TempDir, AppState) {
    test_state_with_override(Some("test-token-1234567890".into())).await
}

async fn test_state_with_override(mcp_token_override: Option<String>) -> (TempDir, AppState) {
    let dir = TempDir::new().unwrap();
    let runtime = RuntimeConfig {
        data_dir: dir.path().to_path_buf(),
        bind: "127.0.0.1:0".into(),
        ui_enabled: true,
        public_url: None,
        cookie_secure: false,
    };
    let gw = Gateway::init(InitOptions {
        runtime,
        startup_admin_password: Some("test-password-123".into()),
        mcp_token_override,
    })
    .await
    .unwrap();
    (dir, gw.state)
}

fn dummy_host(env_id: &str) -> HostRow {
    HostRow {
        id: new_id(),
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
        created_at: now_iso(),
        updated_at: now_iso(),
    }
}

fn rule_match() -> RuleMatch {
    RuleMatch {
        rule_id: "builtin.rm_rf_system_root".into(),
        rule_name: "递归删除关键系统目录".into(),
        description: "test".into(),
        severity: crate::models::RuleSeverity::Critical,
        action: crate::models::RuleAction::Approval,
        matched_text: "rm -rf /".into(),
        builtin: true,
        downgraded_from: None,
    }
}

#[test]
fn bootstrap_generates_secrets_and_credentials_file() {
    let dir = TempDir::new().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let runtime = RuntimeConfig {
        data_dir: dir.path().to_path_buf(),
        bind: "127.0.0.1:8787".into(),
        ui_enabled: true,
        public_url: None,
        cookie_secure: false,
    };
    let gw = rt
        .block_on(Gateway::init(InitOptions {
            runtime,
            startup_admin_password: None,
            mcp_token_override: None,
        }))
        .unwrap();
    assert!(gw.report.first_run);
    let admin_pw = gw.report.admin_password.clone().unwrap();
    let token = gw.report.mcp_token.clone().unwrap();
    assert!(token.starts_with("smg_"));
    assert!(gw.state.verify_admin_password(&admin_pw));
    assert!(gw.state.verify_mcp_token(&token));
    assert!(!gw.state.verify_mcp_token("smg_definitely-not-the-token"));
    assert!(gw.report.credentials_path.exists());
    let content = std::fs::read_to_string(&gw.report.credentials_path).unwrap();
    assert!(content.contains(&admin_pw));
    assert!(content.contains(&token));
    assert!(gw
        .state
        .db()
        .get_setting(SETTING_ADMIN_PASSWORD_HASH)
        .unwrap()
        .is_some());
    // The token is stored hashed (never plaintext) as the default named token.
    let rows = gw.state.db().list_mcp_tokens().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, DEFAULT_TOKEN_NAME);
    assert!(rows[0].is_default);
    assert_eq!(rows[0].hint, token_hint(&token));
    assert_eq!(rows[0].token_hash, token_hash(&token));
    assert!(!rows[0].token_hash.contains(&token));
    assert!(gw
        .state
        .db()
        .get_setting(SETTING_MCP_TOKEN_ENC)
        .unwrap()
        .is_none());
    rt.block_on(gw.state.shutdown());

    // Restarting on the same data dir keeps the token instead of regenerating.
    let runtime2 = RuntimeConfig {
        data_dir: dir.path().to_path_buf(),
        bind: "127.0.0.1:8787".into(),
        ui_enabled: true,
        public_url: None,
        cookie_secure: false,
    };
    let gw2 = rt
        .block_on(Gateway::init(InitOptions {
            runtime: runtime2,
            startup_admin_password: None,
            mcp_token_override: None,
        }))
        .unwrap();
    assert!(!gw2.report.first_run);
    assert!(
        gw2.report.mcp_token.is_none(),
        "restart must not regenerate the default token"
    );
    assert!(gw2.state.verify_mcp_token(&token));
    rt.block_on(gw2.state.shutdown());
}

#[test]
fn legacy_single_token_is_migrated_to_default_token() {
    let dir = TempDir::new().unwrap();
    // Simulate a v0.0.1 data dir: legacy encrypted token setting, no token rows.
    let (crypto, _) = Crypto::load_or_create(dir.path()).unwrap();
    let legacy = "smg_legacy_token_1234567890";
    let db = Db::open(&dir.path().join("gateway.db")).unwrap();
    db.set_setting(SETTING_MCP_TOKEN_ENC, &crypto.encrypt(legacy).unwrap())
        .unwrap();
    drop(db);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let runtime = RuntimeConfig {
        data_dir: dir.path().to_path_buf(),
        bind: "127.0.0.1:0".into(),
        ui_enabled: false,
        public_url: None,
        cookie_secure: false,
    };
    let gw = rt
        .block_on(Gateway::init(InitOptions {
            runtime,
            startup_admin_password: Some("test-password-123".into()),
            mcp_token_override: None,
        }))
        .unwrap();
    assert!(
        gw.report.mcp_token.is_none(),
        "migrated token must not be regenerated"
    );
    assert!(gw.state.verify_mcp_token(legacy));
    let rows = gw.state.list_mcp_tokens();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, DEFAULT_TOKEN_NAME);
    assert!(rows[0].is_default);
    assert_eq!(rows[0].hint, token_hint(legacy));
    assert!(gw
        .state
        .db()
        .get_setting(SETTING_MCP_TOKEN_ENC)
        .unwrap()
        .is_none());
    rt.block_on(gw.state.shutdown());
}

#[test]
fn mcp_token_lifecycle_and_attribution() {
    let dir = TempDir::new().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let runtime = RuntimeConfig {
        data_dir: dir.path().to_path_buf(),
        bind: "127.0.0.1:0".into(),
        ui_enabled: true,
        public_url: None,
        cookie_secure: false,
    };
    let gw = rt
        .block_on(Gateway::init(InitOptions {
            runtime,
            startup_admin_password: Some("test-password-123".into()),
            mcp_token_override: None,
        }))
        .unwrap();
    let state = gw.state;
    let default_token = gw.report.mcp_token.clone().unwrap();

    // Default token authenticates, maps to its name and records last use.
    let auth = state
        .authenticate_mcp_token(&default_token, Some("10.0.0.5"))
        .unwrap();
    assert_eq!(auth.actor, format!("mcp:{DEFAULT_TOKEN_NAME}"));
    let rows = state.list_mcp_tokens();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "active");
    assert!(rows[0].last_used_at.is_some());
    assert_eq!(rows[0].last_used_ip.as_deref(), Some("10.0.0.5"));

    // Create a named token for another client.
    let (cursor_token, cursor) = state
        .create_mcp_token("Cursor", Some("IDE 插件"), Some(30))
        .unwrap();
    assert!(cursor_token.starts_with("smg_"));
    assert_eq!(cursor.name, "Cursor");
    assert_eq!(cursor.note.as_deref(), Some("IDE 插件"));
    assert_eq!(cursor.status, "active");
    assert!(cursor.expires_at.is_some());
    assert!(cursor.hint.starts_with("smg_"));
    assert_ne!(cursor.hint, cursor_token);
    assert_eq!(
        state
            .authenticate_mcp_token(&cursor_token, None)
            .unwrap()
            .actor,
        "mcp:Cursor"
    );

    // Duplicate names (case-insensitive) and bad input are rejected.
    match state.create_mcp_token("cursor", None, None) {
        Err(TokenError::Conflict(_)) => {}
        other => panic!("expected conflict, got {other:?}"),
    }
    assert!(matches!(
        state.create_mcp_token("  ", None, None),
        Err(TokenError::BadRequest(_))
    ));
    assert!(matches!(
        state.create_mcp_token("X", None, Some(-1)),
        Err(TokenError::BadRequest(_))
    ));
    assert!(matches!(
        state.create_mcp_token("X", None, Some(99_999)),
        Err(TokenError::BadRequest(_))
    ));

    // Rotation invalidates the old secret immediately.
    let (rotated, rotated_view) = state.rotate_mcp_token(&cursor.id).unwrap();
    assert_ne!(rotated, cursor_token);
    assert_eq!(rotated_view.name, "Cursor");
    assert_eq!(
        state
            .authenticate_mcp_token(&cursor_token, None)
            .unwrap_err(),
        "invalid bearer token"
    );
    assert_eq!(
        state.authenticate_mcp_token(&rotated, None).unwrap().actor,
        "mcp:Cursor"
    );

    // Disabling blocks authentication with a specific reason.
    let disabled = state
        .update_mcp_token(
            &cursor.id,
            TokenUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(disabled.status, "disabled");
    assert_eq!(
        state.authenticate_mcp_token(&rotated, None).unwrap_err(),
        "token disabled"
    );

    // Re-enable and set an expiry; then force the stored expiry into the past.
    let expiring = state
        .update_mcp_token(
            &cursor.id,
            TokenUpdate {
                enabled: Some(true),
                expires_in_days: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(expiring.expires_at.is_some());
    assert_eq!(
        state.authenticate_mcp_token(&rotated, None).unwrap().actor,
        "mcp:Cursor"
    );
    let past = format_iso(Utc::now() - chrono::Duration::seconds(5));
    {
        let mut row = state.db().get_mcp_token(&cursor.id).unwrap().unwrap();
        row.expires_at = Some(past);
        assert!(state
            .db()
            .update_mcp_token(
                &row.id,
                &row.name,
                row.note.as_deref(),
                row.enabled,
                row.expires_at.as_deref(),
                &row.scopes,
                &now_iso(),
            )
            .unwrap());
    }
    assert_eq!(
        state.authenticate_mcp_token(&rotated, None).unwrap_err(),
        "token expired"
    );
    let view = state
        .list_mcp_tokens()
        .into_iter()
        .find(|t| t.id == cursor.id)
        .unwrap();
    assert_eq!(view.status, "expired");

    // Clearing the expiry (0) makes the token usable again.
    let cleared = state
        .update_mcp_token(
            &cursor.id,
            TokenUpdate {
                expires_in_days: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(cleared.expires_at.is_none());
    assert_eq!(cleared.status, "active");
    assert_eq!(
        state.authenticate_mcp_token(&rotated, None).unwrap().actor,
        "mcp:Cursor"
    );

    // Renaming works and duplicate names are still rejected.
    let renamed = state
        .update_mcp_token(
            &cursor.id,
            TokenUpdate {
                name: Some("Claude Desktop".into()),
                note: Some(String::new()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(renamed.name, "Claude Desktop");
    assert!(renamed.note.is_none());
    assert_eq!(
        state.authenticate_mcp_token(&rotated, None).unwrap().actor,
        "mcp:Claude Desktop"
    );

    // The last enabled token can neither be disabled nor deleted.
    state.delete_mcp_token(&cursor.id).unwrap();
    assert_eq!(state.list_mcp_tokens().len(), 1);
    match state.update_mcp_token(
        &rows[0].id,
        TokenUpdate {
            enabled: Some(false),
            ..Default::default()
        },
    ) {
        Err(TokenError::Conflict(_)) => {}
        other => panic!("expected conflict disabling last token, got {other:?}"),
    }
    match state.delete_mcp_token(&rows[0].id) {
        Err(TokenError::Conflict(_)) => {}
        other => panic!("expected conflict deleting last token, got {other:?}"),
    }
    assert!(matches!(
        state.delete_mcp_token("missing"),
        Err(TokenError::NotFound(_))
    ));
    assert!(matches!(
        state.update_mcp_token(
            "missing",
            TokenUpdate {
                name: Some("x".into()),
                ..Default::default()
            },
        ),
        Err(TokenError::NotFound(_))
    ));
    assert!(matches!(
        state.rotate_mcp_token("missing"),
        Err(TokenError::NotFound(_))
    ));

    rt.block_on(state.shutdown());
}

#[test]
fn override_mode_token_wins_and_blocks_management() {
    let (_dir, state) = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(test_state());
    assert_eq!(state.inner.mcp_token_mode, TokenMode::Override);
    let auth = state
        .authenticate_mcp_token("test-token-1234567890", Some("127.0.0.1"))
        .unwrap();
    assert_eq!(auth.actor, "mcp:启动参数");
    assert_eq!(
        state
            .authenticate_mcp_token("wrong-token-000000", None)
            .unwrap_err(),
        "invalid bearer token"
    );
    // Token management is read-only while a startup override is active.
    assert!(matches!(
        state.create_mcp_token("Cursor", None, None),
        Err(TokenError::Conflict(_))
    ));
    assert!(matches!(
        state.update_mcp_token("x", TokenUpdate::default()),
        Err(TokenError::Conflict(_))
    ));
    assert!(matches!(
        state.rotate_mcp_token("x"),
        Err(TokenError::Conflict(_))
    ));
    assert!(matches!(
        state.delete_mcp_token("x"),
        Err(TokenError::Conflict(_))
    ));
    assert!(state.list_mcp_tokens().is_empty());
}

#[test]
fn approval_request_approve_and_reject_flow() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (_dir, state) = rt.block_on(test_state());
    let env = state.db().create_environment("prod", None).unwrap();
    let host = dummy_host(&env.id);
    state.db().insert_host(&host).unwrap();

    // --- Reject path ---
    let req = ExecRequest::new("rm -rf /");
    let view = create_approval(
        &state,
        &host,
        &req,
        &[rule_match()],
        "mcp",
        "token-test",
        Some("127.0.0.1"),
        Some("cleanup"),
    )
    .unwrap();
    assert_eq!(view.status, ApprovalStatus::Pending);
    let rejected =
        reject_approval(&state, &view.id, "admin", Some("太危险"), Some("127.0.0.1")).unwrap();
    assert_eq!(rejected.status, ApprovalStatus::Rejected);
    assert_eq!(rejected.decided_by.as_deref(), Some("admin"));
    // Cannot approve a rejected request.
    match rt.block_on(approve_approval(&state, &view.id, "admin", None, None)) {
        Err(ApprovalActionError::Conflict(v)) => assert_eq!(v.status, ApprovalStatus::Rejected),
        other => panic!("expected conflict, got {other:?}"),
    }

    // --- Expiry path (no human action) ---
    let view2 = create_approval(
        &state,
        &host,
        &req,
        &[rule_match()],
        "mcp",
        "token-test",
        None,
        None,
    )
    .unwrap();
    assert_eq!(view2.status, ApprovalStatus::Pending);
    // Insert an overdue pending request whose deadline is already in the past.
    let past = format_iso(Utc::now() - chrono::Duration::seconds(5));
    let now_str = now_iso();
    let overdue = ApprovalRow {
        id: "overdue-1".into(),
        kind: "ssh".into(),
        created_at: past.clone(),
        expires_at: past,
        status: "pending".into(),
        host_id: host.id.clone(),
        host_name: host.name.clone(),
        environment_id: Some(host.environment_id.clone()),
        environment_name: Some(host.environment_name.clone()),
        datasource_id: None,
        datasource_name: None,
        database: None,
        requester: "mcp".into(),
        source_ip: None,
        justification: None,
        command: "rm -rf /".into(),
        timeout_secs: 30,
        max_output_bytes: 1024,
        matches: serde_json::to_value([rule_match()]).unwrap(),
        decided_at: None,
        decided_by: None,
        decision_note: None,
        result: None,
        error: None,
        requester_token_id: Some("token-test".into()),
        command_hash: Some(ApprovalRow::digest("rm -rf /")),
        policy_tier_at_request: Some("strict".into()),
        policy_fingerprint_at_request: None,
        target_fingerprint: None,
        decided_session_id: None,
    };
    state.db().insert_approval(&overdue).unwrap();
    let expired = expire_due_approvals_once(&state).unwrap();
    assert_eq!(expired, 1);
    let after = refresh_approval(&state, "overdue-1").unwrap().unwrap();
    assert_eq!(after.status, ApprovalStatus::Expired);
    assert_eq!(after.decided_by.as_deref(), Some("system"));
    match rt.block_on(approve_approval(&state, "overdue-1", "admin", None, None)) {
        Err(ApprovalActionError::Expired(v)) => assert_eq!(v.status, ApprovalStatus::Expired),
        other => panic!("expected expired, got {other:?}"),
    }
    // A late human rejection also cannot flip an expired request.
    assert!(matches!(
        reject_approval(&state, "overdue-1", "admin", None, None),
        Err(ApprovalActionError::Expired(_))
    ));
    assert_eq!(state.db().pending_approval_count(), 1); // view2 is still pending
    let _ = now_str;

    // Audit trail contains requested + rejected + expired events.
    let page = state
        .db()
        .query_audit(&crate::audit::AuditFilter {
            category: Some("approval".into()),
            ..Default::default()
        })
        .unwrap();
    let actions: Vec<String> = page.items.iter().map(|a| a.action.clone()).collect();
    assert!(actions.contains(&"requested".into()));
    assert!(actions.contains(&"rejected".into()));
    assert!(actions.contains(&"expired".into()));
}

#[test]
fn policy_alert_audit_records_tier_and_downgrade() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (_dir, state) = rt.block_on(test_state());
    let env = state.db().create_environment("prod", None).unwrap();
    let host = dummy_host(&env.id);
    let m = RuleMatch {
        rule_id: "builtin.tunnel_or_forward".into(),
        rule_name: "SSH 隧道/端口转发与穿透工具".into(),
        description: "test".into(),
        severity: crate::models::RuleSeverity::High,
        action: crate::models::RuleAction::Alert,
        matched_text: "socat TCP-LISTEN:8080".into(),
        builtin: true,
        downgraded_from: Some(crate::models::RuleAction::Approval),
    };
    audit_policy_alert(
        &state,
        &host,
        "socat TCP-LISTEN:8080,fork TCP:127.0.0.1:80",
        std::slice::from_ref(&m),
        "mcp:test",
        Some("127.0.0.1"),
        "mcp",
    );
    let page = state
        .db()
        .query_audit(&crate::audit::AuditFilter {
            category: Some("policy".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.items.len(), 1);
    let item = &page.items[0];
    assert_eq!(item.action, "alert");
    assert_eq!(item.status, "alerted");
    assert_eq!(item.level, "warn");
    let detail = item.detail.as_ref().unwrap();
    assert_eq!(detail["environment_tier"], "strict");
    assert_eq!(detail["rule_ids"][0], "builtin.tunnel_or_forward");
    assert_eq!(detail["matches"][0]["downgraded_from"], "approval");
}

/// Create a pending approval bound to a real stored token, so approval
/// revalidation exercises the same path as production MCP requests.
fn bound_approval(state: &AppState, host: &HostRow, command: &str) -> (String, String) {
    let (_, token) = state
        .create_mcp_token(&format!("requester-{}", &new_id()[..8]), None, None)
        .unwrap();
    grant_all(state.db(), &token.id);
    let req = ExecRequest::new(command);
    let view = create_approval(
        state,
        host,
        &req,
        &[rule_match()],
        "mcp:requester",
        &token.id,
        None,
        None,
    )
    .unwrap();
    assert_eq!(view.status, ApprovalStatus::Pending);
    (view.id, token.id)
}

fn assert_invalidated(state: &AppState, view: &crate::models::ApprovalView, reason: &str) {
    assert_eq!(view.status, ApprovalStatus::Rejected, "reason: {reason}");
    assert!(
        view.error.as_deref().unwrap_or("").contains(reason),
        "expected error to contain {reason}, got {:?}",
        view.error
    );
    let page = state
        .db()
        .query_audit(&crate::audit::AuditFilter {
            category: Some("approval".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(
        page.items.iter().any(|a| {
            a.action == "revalidated"
                && a.detail.as_ref().and_then(|d| d["reason"].as_str()) == Some(reason)
        }),
        "missing approval.revalidated audit for {reason}"
    );
}

#[test]
fn approval_revalidation_is_fail_closed() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (_dir, state) = rt.block_on(test_state_with_override(None));
    let env = state.db().create_environment("prod", None).unwrap();
    let host = dummy_host(&env.id);
    state.db().insert_host(&host).unwrap();
    let command = "rm -rf /";

    // Self-approval is forbidden.
    let (id, _) = bound_approval(&state, &host, command);
    let view = rt
        .block_on(approve_approval(&state, &id, "mcp:requester", None, None))
        .unwrap();
    assert_invalidated(&state, &view, "self_approval");

    // Command hash mismatch (stored command tampered after request).
    let (_, token) = state.create_mcp_token("tamper", None, None).unwrap();
    grant_all(state.db(), &token.id);
    let mut tampered = ApprovalRow {
        id: new_id(),
        kind: "ssh".into(),
        created_at: now_iso(),
        expires_at: format_iso(Utc::now() + chrono::Duration::seconds(300)),
        status: "pending".into(),
        host_id: host.id.clone(),
        host_name: host.name.clone(),
        environment_id: Some(host.environment_id.clone()),
        environment_name: Some(host.environment_name.clone()),
        datasource_id: None,
        datasource_name: None,
        database: None,
        requester: "mcp:tamper".into(),
        source_ip: None,
        justification: None,
        command: command.into(),
        timeout_secs: 30,
        max_output_bytes: 1024,
        matches: serde_json::to_value([rule_match()]).unwrap(),
        decided_at: None,
        decided_by: None,
        decision_note: None,
        result: None,
        error: None,
        requester_token_id: Some(token.id.clone()),
        command_hash: Some("deadbeef".into()),
        policy_tier_at_request: Some("strict".into()),
        policy_fingerprint_at_request: Some(
            crate::policy::snapshot_fingerprint(state.db()).unwrap(),
        ),
        target_fingerprint: Some(ApprovalRow::target_fingerprint(
            "ssh",
            Some(&host.environment_id),
            &host.id,
        )),
        decided_session_id: None,
    };
    // A valid binding passes revalidation and reaches execution (the dummy
    // host has no SSH listener, so execution fails rather than being rejected).
    tampered.command_hash = Some(ApprovalRow::digest(command));
    state.db().insert_approval(&tampered).unwrap();
    let view = rt
        .block_on(approve_approval(&state, &tampered.id, "admin", None, None))
        .unwrap();
    assert_eq!(view.status, ApprovalStatus::Failed);

    // Now corrupt the command digest on a fresh pending row.
    tampered.id = new_id();
    tampered.status = "pending".into();
    tampered.command_hash = Some("deadbeef".into());
    state.db().insert_approval(&tampered).unwrap();
    let view = rt
        .block_on(approve_approval(&state, &tampered.id, "admin", None, None))
        .unwrap();
    assert_invalidated(&state, &view, "hash_mismatch");

    // Policy tier / rules changed after request.
    let (id, _) = bound_approval(&state, &host, command);
    state
        .db()
        .update_environment_policy(&env.id, crate::models::PolicyTier::Relaxed)
        .unwrap();
    let view = rt
        .block_on(approve_approval(&state, &id, "admin", None, None))
        .unwrap();
    let reason = view.error.as_deref().unwrap();
    assert!(
        reason.contains("policy_changed") || reason.contains("policy_tier_changed"),
        "unexpected reason: {reason}"
    );

    // Requester token disabled after request (on a fresh strict environment).
    let env2 = state.db().create_environment("prod2", None).unwrap();
    let host2 = dummy_host(&env2.id);
    state.db().insert_host(&host2).unwrap();
    let (id, token_id) = bound_approval(&state, &host2, command);
    state
        .update_mcp_token(
            &token_id,
            TokenUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
    let view = rt
        .block_on(approve_approval(&state, &id, "admin", None, None))
        .unwrap();
    assert_invalidated(&state, &view, "requester_token_invalid");

    // Target host disabled after request.
    let (id, _) = bound_approval(&state, &host2, command);
    let mut disabled = host2.clone();
    disabled.enabled = false;
    state.db().update_host(&disabled).unwrap();
    let view = rt
        .block_on(approve_approval(&state, &id, "admin", None, None))
        .unwrap();
    assert_invalidated(&state, &view, "target_changed");
}

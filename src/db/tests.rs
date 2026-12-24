use crate::audit::AuditEvent;
use crate::audit::AuditFilter;
use crate::models::ApprovalRow;
use crate::models::ApprovalStatus;
use chrono::Utc;

use super::{format_iso, new_id, now_iso, Db, ExecStats, HostLookupError, HostRow};

fn sample_host(env_id: &str, name: &str) -> HostRow {
    HostRow {
        id: new_id(),
        environment_id: env_id.into(),
        environment_name: String::new(),
        name: name.into(),
        host: "127.0.0.1".into(),
        port: 22,
        username: "root".into(),
        auth_type: "password".into(),
        password_enc: Some("v1:xxx".into()),
        private_key_enc: None,
        passphrase_enc: None,
        host_key_policy: "accept_new".into(),
        host_key_fingerprint: None,
        keepalive_interval_secs: 30,
        keepalive_max_missed: 3,
        connect_timeout_secs: 10,
        max_sessions: 4,
        auto_connect: true,
        enabled: true,
        description: None,
        created_at: now_iso(),
        updated_at: now_iso(),
    }
}

#[test]
fn environment_and_host_crud() {
    let db = Db::open_in_memory().unwrap();
    let env = db.create_environment("prod", Some("生产环境")).unwrap();
    assert_eq!(db.list_environments().unwrap().len(), 1);
    let host = sample_host(&env.id, "web-1");
    db.insert_host(&host).unwrap();
    let hosts = db.list_hosts().unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].environment_name, "prod");
    assert_eq!(db.list_environments().unwrap()[0].host_count, 1);

    // Duplicate environment name (case-insensitive) must fail.
    assert!(db.create_environment("PROD", None).is_err());

    // Ambiguous host names across environments.
    let env2 = db.create_environment("staging", None).unwrap();
    let host2 = sample_host(&env2.id, "web-1");
    db.insert_host(&host2).unwrap();
    match db.find_host("web-1", None) {
        Err(HostLookupError::Ambiguous(..)) => {}
        other => panic!("expected ambiguous, got {other:?}"),
    }
    assert!(db.find_host(&host.id, None).is_ok());
    assert!(db.find_host("prod/web-1", None).is_ok());
    assert!(db.find_host("staging/web-1", None).is_ok());

    // update_host must persist every mutable column (regression: parameter count).
    let mut changed = host.clone();
    changed.name = "web-1-renamed".into();
    changed.port = 2200;
    changed.username = "deploy".into();
    changed.password_enc = Some("enc-value".into());
    changed.host_key_policy = "strict".into();
    changed.host_key_fingerprint = Some("SHA256:abc".into());
    changed.keepalive_interval_secs = 15;
    changed.keepalive_max_missed = 5;
    changed.connect_timeout_secs = 20;
    changed.max_sessions = 9;
    changed.auto_connect = false;
    changed.enabled = false;
    changed.description = Some("updated".into());
    changed.updated_at = "2026-01-01T00:00:00Z".into();
    assert!(db.update_host(&changed).unwrap());
    let stored = db.get_host_row(&host.id).unwrap().expect("host exists");
    assert_eq!(stored.name, "web-1-renamed");
    assert_eq!(stored.port, 2200);
    assert_eq!(stored.username, "deploy");
    assert_eq!(stored.password_enc.as_deref(), Some("enc-value"));
    assert_eq!(stored.host_key_policy, "strict");
    assert_eq!(stored.host_key_fingerprint.as_deref(), Some("SHA256:abc"));
    assert_eq!(stored.keepalive_interval_secs, 15);
    assert_eq!(stored.keepalive_max_missed, 5);
    assert_eq!(stored.connect_timeout_secs, 20);
    assert_eq!(stored.max_sessions, 9);
    assert!(!stored.auto_connect);
    assert!(!stored.enabled);
    assert_eq!(stored.description.as_deref(), Some("updated"));
    assert!(!db
        .update_host(&HostRow {
            id: "missing".into(),
            ..changed.clone()
        })
        .unwrap());
}

#[test]
fn audit_insert_and_filter() {
    let db = Db::open_in_memory().unwrap();
    let ev = AuditEvent::new("ssh", "exec", "mcp")
        .host("h1", "web-1", "e1", "prod")
        .status("success")
        .command("uname -a")
        .exit_code(Some(0))
        .detail(serde_json::json!({"stdout_preview":"Linux"}));
    let id = db.insert_audit(&ev).unwrap();
    assert!(id > 0);
    let ev2 = AuditEvent::new("approval", "requested", "mcp")
        .status("pending")
        .command("rm -rf /");
    db.insert_audit(&ev2).unwrap();

    let page = db
        .query_audit(&AuditFilter {
            category: Some("ssh".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].command.as_deref(), Some("uname -a"));

    let page = db
        .query_audit(&AuditFilter {
            q: Some("rm -rf".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total, 1);

    let page = db
        .query_audit(&AuditFilter {
            status: Some("success".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total, 1);
}

#[test]
fn count_execs_includes_ssh_and_database_sql() {
    let db = Db::open_in_memory().unwrap();
    for (category, action, status) in [
        ("ssh", "exec", "success"),
        ("ssh", "connect", "success"),
        ("ssh", "exec", "error"),
        ("db", "query", "success"),
        ("db", "exec", "success"),
        ("db", "exec", "error"),
        ("auth", "login", "success"),
        ("approval", "requested", "pending"),
        ("approval", "rejected", "denied"),
        ("approval", "expired", "denied"),
        ("approval", "approved", "success"),
        ("policy", "blocked", "denied"),
    ] {
        db.insert_audit(&AuditEvent::new(category, action, "mcp").status(status))
            .unwrap();
    }
    let since = "2000-01-01T00:00:00.000Z";
    assert_eq!(db.count_execs_since(since).unwrap(), 5);
    let stats = db.exec_stats_since(since).unwrap();
    assert_eq!(
        stats,
        ExecStats {
            success: 3,
            failed: 2,
            rejected: 3,
        }
    );
    assert_eq!(db.count_execs_since("2999-01-01T00:00:00.000Z").unwrap(), 0);
    assert_eq!(
        db.exec_stats_since("2999-01-01T00:00:00.000Z").unwrap(),
        ExecStats::default()
    );
}

#[test]
fn approval_claim_is_atomic_and_expires_due() {
    let db = Db::open_in_memory().unwrap();
    let now = Utc::now();
    let row = ApprovalRow {
        id: "a1".into(),
        kind: "ssh".into(),
        created_at: format_iso(now),
        expires_at: format_iso(now + chrono::Duration::seconds(60)),
        status: "pending".into(),
        host_id: "h1".into(),
        host_name: "web-1".into(),
        environment_id: None,
        environment_name: None,
        datasource_id: None,
        datasource_name: None,
        database: None,
        requester: "mcp".into(),
        source_ip: None,
        justification: None,
        command: "rm -rf /".into(),
        timeout_secs: 60,
        max_output_bytes: 1024,
        matches: serde_json::json!([]),
        decided_at: None,
        decided_by: None,
        decision_note: None,
        result: None,
        error: None,
        requester_token_id: Some("token-1".into()),
        command_hash: Some(ApprovalRow::digest("rm -rf /")),
        policy_tier_at_request: Some("strict".into()),
        policy_fingerprint_at_request: None,
        target_fingerprint: None,
        decided_session_id: None,
    };
    db.insert_approval(&row).unwrap();
    let now_str = format_iso(now);
    assert!(db.claim_approval("a1", &now_str, "admin").unwrap());
    assert!(!db.claim_approval("a1", &now_str, "admin").unwrap());
    assert!(db
        .finalize_approval("a1", ApprovalStatus::Approved, None, None)
        .unwrap());
    let view = db.get_approval("a1").unwrap().unwrap().into_view();
    assert_eq!(view.status, ApprovalStatus::Approved);

    let mut row2 = row.clone();
    row2.id = "a2".into();
    row2.expires_at = format_iso(now - chrono::Duration::seconds(1));
    db.insert_approval(&row2).unwrap();
    let expired = db.expire_due_approvals(&now_str).unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].id, "a2");
    assert_eq!(db.get_approval("a2").unwrap().unwrap().status, "expired");
    // An expired approval can never be claimed or rejected afterwards.
    assert!(!db.claim_approval("a2", &now_str, "admin").unwrap());
    assert!(!db.reject_approval("a2", &now_str, "admin", None).unwrap());
}

#[test]
fn command_presets_are_seeded_and_maintainable() {
    use crate::models::CommandPreset;
    use crate::models::BUILTIN_COMMAND_PRESETS;

    let db = Db::open_in_memory().unwrap();
    let presets = db.list_command_presets().unwrap();
    assert_eq!(presets.len(), BUILTIN_COMMAND_PRESETS.len());
    assert!(presets.iter().all(|p| p.builtin && p.enabled));

    let status = presets
        .iter()
        .find(|p| p.id == "preset-systemctl-status")
        .unwrap();
    assert_eq!(status.template, "systemctl status *");
    assert!(db
        .update_command_preset(
            &status.id,
            "查看服务状态",
            "自定义说明",
            "inspect",
            "systemctl status *",
            false,
        )
        .unwrap());
    let updated = db.get_command_preset(&status.id).unwrap().unwrap();
    assert!(!updated.enabled);
    assert_eq!(updated.description, "自定义说明");

    let custom = CommandPreset {
        id: new_id(),
        name: "查看服务详情".into(),
        description: String::new(),
        category: "custom".into(),
        template: "systemctl show *".into(),
        builtin: false,
        enabled: true,
        created_at: now_iso(),
        updated_at: now_iso(),
    };
    db.insert_command_preset(&custom).unwrap();
    assert!(db.get_command_preset(&custom.id).unwrap().is_some());
    assert!(db.delete_command_preset(&custom.id).unwrap());
    assert!(!db.delete_command_preset(&custom.id).unwrap());
    assert!(db.get_command_preset(&custom.id).unwrap().is_none());
    assert!(!db.delete_command_preset("missing").unwrap());
}

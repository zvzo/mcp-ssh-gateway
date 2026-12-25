use super::*;

fn base_host_input() -> HostInput {
    HostInput {
        environment_id: "env-1".into(),
        name: "web-1".into(),
        host: "10.0.0.1".into(),
        port: None,
        username: "root".into(),
        auth_type: AuthType::Password,
        password: Some("pw".into()),
        private_key: None,
        passphrase: None,
        clear_passphrase: false,
        host_key_policy: None,
        host_key_fingerprint: None,
        keepalive_interval_secs: None,
        keepalive_max_missed: None,
        connect_timeout_secs: None,
        max_sessions: None,
        auto_connect: None,
        enabled: None,
        description: None,
    }
}

#[test]
fn host_defaults_are_applied() {
    let v = base_host_input().validate().unwrap();
    assert_eq!(v.port, 22);
    assert_eq!(v.keepalive_interval_secs, 30);
    assert_eq!(v.keepalive_max_missed, 3);
    assert_eq!(v.connect_timeout_secs, 10);
    assert_eq!(v.max_sessions, 4);
    assert!(v.auto_connect);
    assert!(v.enabled);
    assert_eq!(v.host_key_policy, HostKeyPolicy::AcceptNew);
}

#[test]
fn host_rejects_bad_values() {
    let mut input = base_host_input();
    input.name = "bad name".into();
    assert!(input.validate().is_err());

    let mut input = base_host_input();
    input.keepalive_interval_secs = Some(0);
    assert!(input.validate().is_err());

    let mut input = base_host_input();
    input.port = Some(0);
    assert!(input.validate().is_err());

    let mut input = base_host_input();
    input.host = "a b".into();
    assert!(input.validate().is_err());
}

#[test]
fn fingerprint_is_normalized() {
    let mut input = base_host_input();
    input.host_key_fingerprint = Some("256 SHA256:abcDEF root@host (ED25519)".into());
    let v = input.validate().unwrap();
    assert_eq!(v.host_key_fingerprint.as_deref(), Some("SHA256:abcDEF"));
    assert!(v.fingerprint_supplied);
}

#[test]
fn empty_password_becomes_none() {
    let mut input = base_host_input();
    input.password = Some(String::new());
    let v = input.validate().unwrap();
    assert!(v.password.is_none());
}

#[test]
fn token_grant_templates_are_validated_like_presets() {
    let base = |template: Vec<String>| TokenGrantInput {
        resource_type: "environment".into(),
        resource_id: "*".into(),
        access: "exec".into(),
        command_mode: Some("allowlist".into()),
        command_allowlist: vec![template],
    };
    let ok = normalize_token_grants(Some(&[base(vec![
        "systemctl".into(),
        "status".into(),
        "*".into(),
    ])]))
    .unwrap();
    assert_eq!(ok[0].command_allowlist[0].len(), 3);

    assert!(normalize_token_grants(Some(&[base(vec!["*".into(), "*".into()])])).is_err());
    assert!(normalize_token_grants(Some(&[base(vec![
        "bash".into(),
        "-c".into(),
        "*".into()
    ])]))
    .is_err());
    assert!(normalize_token_grants(Some(&[base(vec![
        "systemctl".into(),
        "restart".into(),
        "$UNIT".into()
    ])]))
    .is_err());
}

fn base_datasource_input() -> DataSourceInput {
    DataSourceInput {
        environment_id: "env-1".into(),
        name: "orders".into(),
        db_type: "postgres".into(),
        host: Some("10.0.0.5".into()),
        port: None,
        database_name: Some("orders".into()),
        username: Some("svc".into()),
        password: Some("upstream-pw".into()),
        sqlite_path: None,
        mode: Some("readonly".into()),
        max_rows: None,
        timeout_seconds: None,
        connect_timeout_secs: None,
        keepalive_enabled: None,
        keepalive_interval_secs: None,
        keepalive_max_missed: None,
        allowed_databases: None,
        masked_columns: None,
        enabled: None,
        description: None,
        lan_enabled: None,
        lan_port: None,
        lan_username: None,
        lan_password: None,
        lan_pool_size: None,
        lan_access_mode: None,
        lan_ip_mode: None,
        lan_whitelist: None,
    }
}

#[test]
fn lan_gateway_validation_enforces_independent_credentials_and_policy() {
    let mut input = base_datasource_input();
    input.lan_enabled = Some(true);
    input.lan_port = Some(15432);
    assert!(input
        .validate()
        .unwrap_err()
        .contains("独立的局域网连接密码"));

    input.lan_password = Some("lan-only-pw".into());
    input.lan_username = Some("dev".into());
    let v = input.validate().unwrap();
    assert!(v.lan_enabled);
    assert_eq!(v.lan_port, 15432);
    assert_eq!(v.lan_username, "dev");
    assert_eq!(v.lan_password.as_deref(), Some("lan-only-pw"));
    assert_eq!(v.lan_access_mode, DbAccessMode::Readwrite);
    assert_eq!(v.lan_ip_mode, DbLanIpMode::Inherit);
    assert_eq!(v.lan_pool_size, DEFAULT_DB_LAN_POOL_SIZE);
    assert!(v.keepalive_enabled);

    // Keepalive is mandatory so the upstream one-time credential stays alive.
    let mut no_keepalive = input.clone();
    no_keepalive.keepalive_enabled = Some(false);
    assert!(no_keepalive.validate().is_err());

    // Whitelist mode requires at least one rule.
    let mut wl = input.clone();
    wl.lan_ip_mode = Some("whitelist".into());
    assert!(wl.validate().is_err());
    wl.lan_whitelist = Some(vec!["192.168.1.0/24".into()]);
    assert_eq!(
        wl.validate().unwrap().lan_ip_mode,
        DbLanIpMode::Whitelist
    );

    // Unsupported types and Redis read-only mode are rejected.
    let mut sqlite = input.clone();
    sqlite.db_type = "sqlite".into();
    sqlite.host = None;
    sqlite.username = None;
    sqlite.sqlite_path = Some("/tmp/a.db".into());
    assert!(sqlite.validate().is_err());

    let mut redis = input.clone();
    redis.db_type = "redis".into();
    redis.lan_access_mode = Some("readonly".into());
    assert!(redis.validate().is_err());
    redis.lan_access_mode = Some("readwrite".into());
    // Redis LAN direct pass-through requires a readwrite datasource mode too.
    assert!(redis
        .validate()
        .unwrap_err()
        .contains("访问模式为只读"));
    redis.mode = Some("readwrite".into());
    assert_eq!(redis.validate().unwrap().lan_port, 15432);

    // Pool size is bounded.
    let mut pool = input.clone();
    pool.lan_pool_size = Some(17);
    assert!(pool.validate().is_err());

    // Defaults when LAN is disabled.
    let mut disabled = base_datasource_input();
    disabled.lan_enabled = Some(false);
    let v = disabled.validate().unwrap();
    assert!(!v.lan_enabled);
    assert_eq!(v.lan_access_mode, DbAccessMode::Readwrite);
    assert_eq!(DbLanIpMode::parse("inherit").unwrap(), DbLanIpMode::Inherit);
    assert!(DbType::Postgres.supports_lan_gateway());
    assert!(DbType::MySql.supports_lan_gateway());
    assert!(DbType::Redis.supports_lan_gateway());
    assert!(!DbType::Sqlite.supports_lan_gateway());
    assert_eq!(DbType::Postgres.default_lan_port(), 15432);
    assert_eq!(DbType::MySql.default_lan_port(), 13306);
    assert_eq!(DbType::Redis.default_lan_port(), 16379);
}

    use super::*;
    use crate::models::{DataSourceRow, DbAccessMode};
    use tempfile::TempDir;

    fn sqlite_row(id: &str, env_id: &str, path: &str) -> DataSourceRow {
        DataSourceRow {
            id: id.into(),
            environment_id: env_id.into(),
            environment_name: "dev".into(),
            name: "local-sqlite".into(),
            db_type: "sqlite".into(),
            host: String::new(),
            port: 0,
            database_name: String::new(),
            username: String::new(),
            password_enc: None,
            sqlite_path: path.into(),
            extra_options: "{}".into(),
            mode: DbAccessMode::Readonly.as_str().into(),
            max_rows: 100,
            timeout_seconds: 15,
            connect_timeout_secs: 5,
            keepalive_enabled: true,
            keepalive_interval_secs: 5,
            keepalive_max_missed: 2,
            allowed_databases: vec![],
            masked_columns: vec![],
            enabled: true,
            description: None,
            created_at: "2026-01-01T00:00:00.000Z".into(),
            updated_at: "2026-01-01T00:00:00.000Z".into(),
        }
    }

    fn make_file(dir: &TempDir) -> String {
        let p = dir.path().join("sample.sqlite");
        let conn = rusqlite::Connection::open(&p).unwrap();
        conn.execute_batch("CREATE TABLE t(id INTEGER); INSERT INTO t VALUES (1);")
            .unwrap();
        p.to_string_lossy().to_string()
    }

    async fn wait_state(manager: &Arc<DbSourceManager>, row: &DataSourceRow, want: &str) -> DataSourceRuntime {
        for _ in 0..60 {
            let rt = manager.runtime(row);
            if rt.state == want {
                return rt;
            }
            sleep(Duration::from_millis(50)).await;
        }
        manager.runtime(row)
    }

    #[tokio::test]
    async fn sqlite_datasource_connects_and_keeps_alive() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("gateway");
        std::fs::create_dir_all(&data_dir).unwrap();
        let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
        let db = Db::open(&data_dir.join("gateway.db")).unwrap();
        let env = db.create_environment("dev", None).unwrap();
        let row = sqlite_row("ds-1", &env.id, &make_file(&dir));
        db.insert_datasource(&row).unwrap();
        let manager = DbSourceManager::new(db.clone(), crypto, data_dir.clone());

        manager.on_source_created(&row).await;
        let rt = wait_state(&manager, &row, "online").await;
        assert_eq!(rt.state, "online");
        assert!(rt.last_keepalive_at.is_some());
        assert!(rt.last_latency_ms.is_some());

        // Deleting the data row and disconnecting stops the supervisor and marks disconnected.
        manager.disconnect_source(&row.id, "admin", None).await.unwrap();
        let rt = manager.runtime(&row);
        assert_eq!(rt.state, "disconnected");

        // Keepalive must not reconnect after a manual disconnect.
        sleep(Duration::from_millis(200)).await;
        assert_eq!(manager.runtime(&row).state, "disconnected");

        // Editing connection settings while paused must not auto-reconnect either.
        let mut edited = row.clone();
        edited.host = "changed.example".into();
        assert!(manager.on_source_updated(&row, &edited, "admin").await);
        sleep(Duration::from_millis(150)).await;
        assert_eq!(manager.runtime(&row).state, "disconnected");

        // Manual reconnect works after disconnect and clears the pause.
        manager.connect_source(&row.id, true, "admin", Some("127.0.0.1")).await.unwrap();
        assert_eq!(manager.runtime(&row).state, "online");

        // Audit trail records connect/disconnect events with the datasource target.
        let page = db
            .query_audit(&crate::audit::AuditFilter {
                category: Some("db".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(page.items.iter().any(|l| l.action == "connect" && l.datasource_name.as_deref() == Some("local-sqlite")));
        assert!(page.items.iter().any(|l| l.action == "disconnect"));
        manager.shutdown().await;
    }

    #[test]
    fn connection_fingerprint_ignores_metadata_fields() {
        let old = sqlite_row("ds-x", "env-x", "/tmp/a.sqlite");
        let mut new = old.clone();
        new.name = "renamed".into();
        new.mode = DbAccessMode::Readwrite.as_str().into();
        new.max_rows = 500;
        new.timeout_seconds = 30;
        new.connect_timeout_secs = 15;
        new.keepalive_interval_secs = 20;
        new.keepalive_max_missed = 5;
        new.allowed_databases = vec!["app".into()];
        new.masked_columns = vec!["users.phone".into()];
        new.description = Some("updated".into());
        new.updated_at = "2026-01-02T00:00:00.000Z".into();
        assert!(!source_connection_changed(&old, &new));

        for mutate in [
            (|r: &mut DataSourceRow| r.db_type = "postgres".into()) as fn(&mut DataSourceRow),
            |r: &mut DataSourceRow| r.host = "10.0.0.5".into(),
            |r: &mut DataSourceRow| r.port = 5432,
            |r: &mut DataSourceRow| r.database_name = "app".into(),
            |r: &mut DataSourceRow| r.username = "svc".into(),
            |r: &mut DataSourceRow| r.password_enc = Some("enc-new".into()),
            |r: &mut DataSourceRow| r.sqlite_path = "/tmp/b.sqlite".into(),
            |r: &mut DataSourceRow| r.extra_options = "{\"sslmode\":\"require\"}".into(),
        ] {
            let mut changed = new.clone();
            mutate(&mut changed);
            assert!(source_connection_changed(&new, &changed));
        }
    }

    #[tokio::test]
    async fn metadata_update_keeps_existing_connection() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("gateway");
        std::fs::create_dir_all(&data_dir).unwrap();
        let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
        let db = Db::open(&data_dir.join("gateway.db")).unwrap();
        let env = db.create_environment("dev", None).unwrap();
        let row = sqlite_row("ds-keep", &env.id, &make_file(&dir));
        db.insert_datasource(&row).unwrap();
        let manager = DbSourceManager::new(db.clone(), crypto, data_dir.clone());
        manager.on_source_created(&row).await;
        let before = wait_state(&manager, &row, "online").await;
        assert_eq!(before.state, "online");
        assert!(before.connected_at.is_some());

        // Non-connection fields: keep the live connection untouched.
        let mut meta = row.clone();
        meta.name = "renamed".into();
        meta.max_rows = 500;
        meta.mode = DbAccessMode::Readwrite.as_str().into();
        meta.description = Some("basic info only".into());
        db.update_datasource(&meta).unwrap();
        assert!(!manager.on_source_updated(&row, &meta, "admin").await);
        let after = manager.runtime(&meta);
        assert_eq!(after.state, "online");
        assert_eq!(after.connected_at, before.connected_at);

        // Connection field changed: pool is reset/reconnected.
        let mut changed = meta.clone();
        changed.sqlite_path = dir.path().join("another.sqlite").to_string_lossy().to_string();
        db.update_datasource(&changed).unwrap();
        assert!(manager.on_source_updated(&meta, &changed, "admin").await);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn sqlite_test_source_reports_missing_file() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("gateway");
        std::fs::create_dir_all(&data_dir).unwrap();
        let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
        let db = Db::open(&data_dir.join("gateway.db")).unwrap();
        let env = db.create_environment("dev", None).unwrap();
        let row = sqlite_row("ds-missing", &env.id, "/definitely/not/here.sqlite");
        let manager = DbSourceManager::new(db, crypto, data_dir);
        let err = manager.test_source(&row, "admin", None, false).await.unwrap_err();
        assert_eq!(err.kind, DbErrorKind::Connection);
        assert!(err.message.contains("不存在"));
    }

    #[tokio::test]
    async fn test_source_succeeds_for_existing_sqlite_file() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("gateway");
        std::fs::create_dir_all(&data_dir).unwrap();
        let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
        let db = Db::open(&data_dir.join("gateway.db")).unwrap();
        let env = db.create_environment("dev", None).unwrap();
        let row = sqlite_row("ds-2", &env.id, &make_file(&dir));
        let manager = DbSourceManager::new(db, crypto, data_dir);
        let res = manager.test_source(&row, "admin", None, true).await.unwrap();
        assert!(res.ok);
        assert_eq!(res.message, "连接成功");
    }


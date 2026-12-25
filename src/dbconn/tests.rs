use crate::crypto::Crypto;
use crate::db::Db;
use crate::models::DataSourceRow;
use crate::models::DataSourceRuntime;
use crate::models::DbAccessMode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

use super::{source_connection_changed, DbErrorKind, DbSourceManager};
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

fn make_file(dir: &TempDir) -> String {
    let p = dir.path().join("sample.sqlite");
    let conn = rusqlite::Connection::open(&p).unwrap();
    conn.execute_batch("CREATE TABLE t(id INTEGER); INSERT INTO t VALUES (1);")
        .unwrap();
    p.to_string_lossy().to_string()
}

async fn wait_state(
    manager: &Arc<DbSourceManager>,
    row: &DataSourceRow,
    want: &str,
) -> DataSourceRuntime {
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
    manager
        .disconnect_source(&row.id, "admin", None)
        .await
        .unwrap();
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
    manager
        .connect_source(&row.id, true, "admin", Some("127.0.0.1"))
        .await
        .unwrap();
    assert_eq!(manager.runtime(&row).state, "online");

    // Audit trail records connect/disconnect events with the datasource target.
    let page = db
        .query_audit(&crate::audit::AuditFilter {
            category: Some("db".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(page
        .items
        .iter()
        .any(|l| l.action == "connect" && l.datasource_name.as_deref() == Some("local-sqlite")));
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
    // LAN gateway settings are independent of the upstream connection.
    new.lan_enabled = true;
    new.lan_port = 15432;
    new.lan_username = "dev".into();
    new.lan_password_enc = Some("enc-lan".into());
    new.lan_pool_size = 4;
    new.lan_access_mode = "readonly".into();
    new.lan_ip_mode = "whitelist".into();
    new.lan_whitelist = vec!["192.168.1.0/24".into()];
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
    changed.sqlite_path = dir
        .path()
        .join("another.sqlite")
        .to_string_lossy()
        .to_string();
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
    let err = manager
        .test_source(&row, "admin", None, false)
        .await
        .unwrap_err();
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
    let res = manager
        .test_source(&row, "admin", None, true)
        .await
        .unwrap();
    assert!(res.ok);
    assert_eq!(res.message, "连接成功");
}

#[tokio::test]
async fn wire_pool_reuses_persistent_session_and_clear_bumps_generation() {
    use super::wire::{WirePool, WireSession};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.contains("PING") {
                        let _ = sock.write_all(b"+PONG\r\n").await;
                    } else {
                        let _ = sock.write_all(b"+OK\r\n").await;
                    }
                }
            });
        }
    });

    let dir = TempDir::new().unwrap();
    let (_crypto, _) = Crypto::load_or_create(dir.path()).unwrap();
    let db = Db::open_in_memory().unwrap();
    let env = db.create_environment("dev", None).unwrap();
    let mut row = sqlite_row("ds-redis", &env.id, "");
    row.db_type = "redis".into();
    row.host = "127.0.0.1".into();
    row.port = port;
    row.username = String::new();

    let session = timeout(
        Duration::from_secs(3),
        WireSession::connect(&row, Some("upstream-pw")),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(session.connected_database(), None);
    assert!(!session.is_broken());

    let pool = WirePool::new();
    assert_eq!(pool.live_count(), 0);
    let gen = pool.generation();
    pool.push_fresh(session).await;
    assert_eq!(pool.live_count(), 1);

    let mut guard = pool.acquire(Duration::from_millis(200)).await.unwrap();
    timeout(Duration::from_secs(2), guard.as_mut().ping(Duration::from_secs(2)))
        .await
        .unwrap()
        .unwrap();
    guard.return_clean().await;
    assert_eq!(pool.live_count(), 1);

    // Clearing drops idle sessions and invalidates in-flight borrowers.
    pool.clear().await;
    assert_eq!(pool.live_count(), 0);
    assert_eq!(pool.generation(), gen + 1);
    let err = match pool.acquire(Duration::from_millis(50)).await {
        Ok(_) => panic!("cleared pool must not hand out a session"),
        Err(e) => e,
    };
    assert!(err.contains("未建立持久化连接"));
    server.abort();
}

fn pg_test_row(env_id: &str, port: u16, lan_password_enc: Option<String>) -> DataSourceRow {
    DataSourceRow {
        id: "ds-pg-lan".into(),
        environment_id: env_id.into(),
        environment_name: "dev".into(),
        name: "orders".into(),
        db_type: "postgres".into(),
        host: "127.0.0.1".into(),
        port: 1,
        database_name: "orders".into(),
        username: "svc".into(),
        password_enc: None,
        sqlite_path: String::new(),
        extra_options: "{}".into(),
        mode: DbAccessMode::Readonly.as_str().into(),
        max_rows: 100,
        timeout_seconds: 15,
        connect_timeout_secs: 1,
        keepalive_enabled: true,
        keepalive_interval_secs: 30,
        keepalive_max_missed: 3,
        allowed_databases: vec![],
        masked_columns: vec![],
        enabled: true,
        description: None,
        created_at: "2026-01-01T00:00:00.000Z".into(),
        updated_at: "2026-01-01T00:00:00.000Z".into(),
        lan_enabled: true,
        lan_port: port,
        lan_username: "dev".into(),
        lan_password_enc,
        lan_pool_size: 1,
        lan_access_mode: "readwrite".into(),
        lan_ip_mode: "all".into(),
        lan_whitelist: vec![],
    }
}

async fn read_pg_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    timeout(Duration::from_secs(3), stream.read_exact(&mut hdr))
        .await
        .unwrap()
        .unwrap();
    let len = i32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    assert!(len >= 4);
    let mut body = vec![0u8; len - 4];
    timeout(Duration::from_secs(3), stream.read_exact(&mut body))
        .await
        .unwrap()
        .unwrap();
    (hdr[0], body)
}

async fn write_pg_frame(stream: &mut TcpStream, tag: u8, body: &[u8]) {
    let len = (body.len() + 4) as i32;
    let mut frame = Vec::with_capacity(len as usize + 1);
    frame.push(tag);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(body);
    stream.write_all(&frame).await.unwrap();
    stream.flush().await.unwrap();
}

async fn pg_startup(stream: &mut TcpStream, user: &str, db: &str) {
    // Decline SSLRequest.
    stream.write_all(&8u32.to_be_bytes()).await.unwrap();
    stream.write_all(&80877103u32.to_be_bytes()).await.unwrap();
    let mut resp = [0u8; 1];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp[0], b'N');

    let mut params = Vec::new();
    params.extend_from_slice(b"user\0");
    params.extend_from_slice(user.as_bytes());
    params.push(0);
    params.extend_from_slice(b"database\0");
    params.extend_from_slice(db.as_bytes());
    params.push(0);
    params.push(0);
    let len = (8 + params.len()) as u32;
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    stream.write_all(&196608u32.to_be_bytes()).await.unwrap();
    stream.write_all(&params).await.unwrap();
    stream.flush().await.unwrap();
}

#[tokio::test]
async fn lan_gateway_listener_authenticates_with_independent_credentials() {
    let port = {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap().port()
    };
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("gateway");
    std::fs::create_dir_all(&data_dir).unwrap();
    let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
    let db = Db::open(&data_dir.join("gateway.db")).unwrap();
    let env = db.create_environment("dev", None).unwrap();
    let row = pg_test_row(
        &env.id,
        port,
        Some(crypto.encrypt("lan-only-secret").unwrap()),
    );
    db.insert_datasource(&row).unwrap();
    let manager = DbSourceManager::new(db.clone(), crypto, data_dir);

    let rt = manager.reconcile_lan_listener(&row).await.unwrap();
    assert!(rt.active);
    assert_eq!(rt.bind.as_deref(), Some(format!("0.0.0.0:{port}").as_str()));

    // Wrong LAN password is rejected before any upstream connection is touched.
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    pg_startup(&mut client, "dev", "orders").await;
    let (tag, body) = read_pg_frame(&mut client).await;
    assert_eq!(tag, b'R');
    assert_eq!(body, 3i32.to_be_bytes());
    write_pg_frame(&mut client, b'p', b"wrong-password\0").await;
    let (tag, body) = read_pg_frame(&mut client).await;
    assert_eq!(tag, b'E');
    assert!(String::from_utf8_lossy(&body).contains("28P01"));
    drop(client);

    // Correct LAN password passes local auth and reaches the upstream pool gate.
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    pg_startup(&mut client, "dev", "orders").await;
    let (tag, _) = read_pg_frame(&mut client).await;
    assert_eq!(tag, b'R');
    write_pg_frame(&mut client, b'p', b"lan-only-secret\0").await;
    let (tag, body) = read_pg_frame(&mut client).await;
    assert_eq!(tag, b'E');
    assert!(String::from_utf8_lossy(&body).contains("08006"));
    drop(client);

    let audits = db
        .query_audit(&crate::audit::AuditFilter::default())
        .unwrap();
    assert!(audits
        .items
        .iter()
        .any(|a| a.action == "db_gateway.client_auth_failed"));
    assert!(audits
        .items
        .iter()
        .any(|a| a.action == "db_gateway.ip_blocked" || a.action == "db_gateway.client_connected"));

    // Disabling the gateway stops the listener.
    let mut disabled = row.clone();
    disabled.lan_enabled = false;
    db.update_datasource(&disabled).unwrap();
    manager.reconcile_lan_listener(&disabled).await.unwrap();
    assert!(!manager.lan_runtime(&disabled).active);
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    manager.shutdown().await;
}

fn pg_frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = (body.len() + 4) as i32;
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn pg_startup_database(body: &[u8]) -> String {
    let mut parts = body.split(|&b| b == 0);
    while let Some(k) = parts.next() {
        if k.is_empty() {
            break;
        }
        if let Some(v) = parts.next() {
            if k == b"database" {
                return String::from_utf8_lossy(v).into_owned();
            }
        }
    }
    String::new()
}

/// Minimal upstream PostgreSQL v3 server that records each login and the
/// database requested in StartupMessage, so tests can assert session reuse.
async fn spawn_fake_pg_upstream(
) -> (
    u16,
    Arc<AtomicUsize>,
    Arc<StdMutex<Vec<String>>>,
    Arc<AtomicUsize>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let logins = Arc::new(AtomicUsize::new(0));
    let databases = Arc::new(StdMutex::new(Vec::new()));
    let queries = Arc::new(AtomicUsize::new(0));
    let logins_c = Arc::clone(&logins);
    let databases_c = Arc::clone(&databases);
    let queries_c = Arc::clone(&queries);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let logins = Arc::clone(&logins_c);
            let databases = Arc::clone(&databases_c);
            let queries = Arc::clone(&queries_c);
            tokio::spawn(async move {
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                if len < 8 {
                    return;
                }
                let mut body = vec![0u8; len - 4];
                if sock.read_exact(&mut body).await.is_err() {
                    return;
                }
                let code = u32::from_be_bytes(body[..4].try_into().unwrap());
                let startup_params = if code == 80877103 {
                    if sock.write_all(b"N").await.is_err() {
                        return;
                    }
                    if sock.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    if len < 8 {
                        return;
                    }
                    let mut b = vec![0u8; len - 4];
                    if sock.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    b[4..].to_vec()
                } else if code == 196608 {
                    body[4..].to_vec()
                } else {
                    return;
                };

                let db = pg_startup_database(&startup_params);
                logins.fetch_add(1, Ordering::SeqCst);
                databases.lock().unwrap().push(db);

                let mut init = Vec::new();
                init.extend_from_slice(&pg_frame(b'R', &0i32.to_be_bytes()));
                let mut param = b"server_version\0".to_vec();
                param.extend_from_slice(b"15.0\0");
                init.extend_from_slice(&pg_frame(b'S', &param));
                init.extend_from_slice(&pg_frame(b'K', &[0u8; 8]));
                init.extend_from_slice(&pg_frame(b'Z', b"I"));
                if sock.write_all(&init).await.is_err() {
                    return;
                }
                loop {
                    let mut hdr = [0u8; 5];
                    if sock.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    let len = i32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
                    if len < 4 {
                        break;
                    }
                    let mut payload = vec![0u8; len - 4];
                    if sock.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    match hdr[0] {
                        b'X' => break,
                        b'Q' => {
                            queries.fetch_add(1, Ordering::SeqCst);
                            let mut out = pg_frame(b'C', b"SELECT 1\0");
                            out.extend_from_slice(&pg_frame(b'Z', b"I"));
                            if sock.write_all(&out).await.is_err() {
                                break;
                            }
                        }
                        _ => {
                            let _ = sock.write_all(&pg_frame(b'Z', b"I")).await;
                        }
                    }
                }
            });
        }
    });
    (port, logins, databases, queries)
}

#[tokio::test]
async fn wire_pool_set_keeps_databases_isolated_and_clear_invalidates_all() {
    use super::wire::{WirePoolSet, WireSession};

    let (upstream_port, logins, databases, _) = spawn_fake_pg_upstream().await;
    let dir = TempDir::new().unwrap();
    let (_crypto, _) = Crypto::load_or_create(dir.path()).unwrap();
    let db = Db::open_in_memory().unwrap();
    let env = db.create_environment("dev", None).unwrap();
    let mut row = pg_test_row(&env.id, 1, None);
    row.port = upstream_port;

    let sets = WirePoolSet::new();
    let default_pool = sets.get_or_create("postgres");
    let app_pool = sets.get_or_create("app_test");
    let s1 = WireSession::connect_to(&row, None, Some("postgres"))
        .await
        .unwrap();
    let s2 = WireSession::connect_to(&row, None, Some("app_test"))
        .await
        .unwrap();
    default_pool.push_fresh(s1).await;
    app_pool.push_fresh(s2).await;
    assert_eq!(sets.live_count(), 2);
    assert_eq!(sets.keys().len(), 2);
    assert_eq!(logins.load(Ordering::SeqCst), 2);
    assert_eq!(*databases.lock().unwrap(), vec!["postgres", "app_test"]);

    sets.clear().await;
    assert_eq!(sets.live_count(), 0);
    assert!(sets.keys().is_empty());
    assert!(sets.get("app_test").is_none());
}

#[tokio::test]
async fn lan_gateway_reuses_per_database_upstream_sessions() {
    let (upstream_port, logins, databases, _) = spawn_fake_pg_upstream().await;
    let lan_port = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap().port()
    };
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("gateway");
    std::fs::create_dir_all(&data_dir).unwrap();
    let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
    let db = Db::open(&data_dir.join("gateway.db")).unwrap();
    let env = db.create_environment("dev", None).unwrap();
    let mut row = pg_test_row(
        &env.id,
        lan_port,
        Some(crypto.encrypt("lan-only-secret").unwrap()),
    );
    row.port = upstream_port;
    row.database_name = String::new();
    db.insert_datasource(&row).unwrap();
    let manager = DbSourceManager::new(db.clone(), crypto, data_dir);
    manager.reconcile_lan_listener(&row).await.unwrap();

    // Helper: connect a LAN client with the given startup database and read the
    // auth challenge + final AuthenticationOk -> ReadyForQuery sequence.
    let connect_lan = |db_name: &'static str| {
        async move {
            let mut client = TcpStream::connect(("127.0.0.1", lan_port))
                .await
                .unwrap();
            pg_startup(&mut client, "dev", db_name).await;
            let (tag, body) = read_pg_frame(&mut client).await;
            assert_eq!(tag, b'R');
            assert_eq!(body, 3i32.to_be_bytes());
            write_pg_frame(&mut client, b'p', b"lan-only-secret\0").await;
            loop {
                let (tag, _) = read_pg_frame(&mut client).await;
                if tag == b'Z' {
                    break;
                }
                assert!(
                    tag != b'E',
                    "unexpected FATAL for database {db_name}"
                );
            }
            write_pg_frame(&mut client, b'X', b"").await;
            drop(client);
        }
    };

    // First login for the default database.
    connect_lan("postgres").await;
    assert_eq!(logins.load(Ordering::SeqCst), 1);

    // Switching to a new database creates its own upstream session once.
    connect_lan("app_test").await;
    assert_eq!(logins.load(Ordering::SeqCst), 2);

    // Reusing the same database must not log in again (one-time credentials).
    connect_lan("app_test").await;
    connect_lan("postgres").await;
    assert_eq!(logins.load(Ordering::SeqCst), 2);
    assert_eq!(
        *databases.lock().unwrap(),
        vec!["postgres", "app_test"]
    );

    manager.shutdown().await;
}

async fn read_pg_until_ready(client: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    loop {
        let (tag, body) = read_pg_frame(client).await;
        frames.push((tag, body));
        if tag == b'Z' {
            break;
        }
    }
    frames
}

#[tokio::test]
async fn lan_gateway_applies_readonly_mode_immediately() {
    let (upstream_port, _logins, _databases, queries) = spawn_fake_pg_upstream().await;
    let lan_port = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap().port()
    };
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("gateway");
    std::fs::create_dir_all(&data_dir).unwrap();
    let (crypto, _) = Crypto::load_or_create(&data_dir).unwrap();
    let db = Db::open(&data_dir.join("gateway.db")).unwrap();
    let env = db.create_environment("dev", None).unwrap();
    let mut row = pg_test_row(
        &env.id,
        lan_port,
        Some(crypto.encrypt("lan-only-secret").unwrap()),
    );
    row.port = upstream_port;
    row.mode = DbAccessMode::Readwrite.as_str().into();
    row.lan_access_mode = DbAccessMode::Readwrite.as_str().into();
    db.insert_datasource(&row).unwrap();
    let manager = DbSourceManager::new(db.clone(), crypto, data_dir);
    manager.reconcile_lan_listener(&row).await.unwrap();

    let mut client = TcpStream::connect(("127.0.0.1", lan_port))
        .await
        .unwrap();
    pg_startup(&mut client, "dev", "orders").await;
    let (tag, _) = read_pg_frame(&mut client).await;
    assert_eq!(tag, b'R');
    write_pg_frame(&mut client, b'p', b"lan-only-secret\0").await;
    loop {
        let (tag, _) = read_pg_frame(&mut client).await;
        assert_ne!(tag, b'E', "unexpected auth failure");
        if tag == b'Z' {
            break;
        }
    }

    let q0 = queries.load(Ordering::SeqCst);
    write_pg_frame(&mut client, b'Q', b"SELECT 1\0").await;
    let frames = read_pg_until_ready(&mut client).await;
    assert!(frames.iter().any(|(t, _)| *t == b'C'));
    assert!(!frames.iter().any(|(t, _)| *t == b'E'));
    assert_eq!(queries.load(Ordering::SeqCst), q0 + 1);

    // Flip LAN mode to read-only in the persisted config without reconnecting.
    let mut ro = row.clone();
    ro.lan_access_mode = DbAccessMode::Readonly.as_str().into();
    db.update_datasource(&ro).unwrap();
    manager.reconcile_lan_listener(&ro).await.unwrap();
    let q1 = queries.load(Ordering::SeqCst);

    write_pg_frame(&mut client, b'Q', b"INSERT INTO t(a) VALUES (1)\0").await;
    let frames = read_pg_until_ready(&mut client).await;
    let err = frames
        .iter()
        .find(|(t, _)| *t == b'E')
        .expect("read-only mode must reject INSERT on an open connection");
    assert!(String::from_utf8_lossy(&err.1).contains("25006"));
    assert_eq!(
        queries.load(Ordering::SeqCst),
        q1,
        "rejected write must not reach the upstream database"
    );

    // Attempting to disable read-only from SQL is also blocked.
    write_pg_frame(
        &mut client,
        b'Q',
        b"SET default_transaction_read_only = off\0",
    )
    .await;
    let frames = read_pg_until_ready(&mut client).await;
    let err = frames
        .iter()
        .find(|(t, _)| *t == b'E')
        .expect("read-only toggle must be rejected");
    assert!(String::from_utf8_lossy(&err.1).contains("25006"));
    assert_eq!(queries.load(Ordering::SeqCst), q1);

    // Switching back to read-write applies immediately too.
    db.update_datasource(&row).unwrap();
    manager.reconcile_lan_listener(&row).await.unwrap();
    let q2 = queries.load(Ordering::SeqCst);
    write_pg_frame(&mut client, b'Q', b"INSERT INTO t(a) VALUES (1)\0").await;
    let frames = read_pg_until_ready(&mut client).await;
    assert!(frames.iter().any(|(t, _)| *t == b'C'));
    assert_eq!(queries.load(Ordering::SeqCst), q2 + 1);

    // Datasource mode=readonly also forces the LAN connection read-only.
    let mut ds_ro = row.clone();
    ds_ro.mode = DbAccessMode::Readonly.as_str().into();
    db.update_datasource(&ds_ro).unwrap();
    manager.reconcile_lan_listener(&ds_ro).await.unwrap();
    let q3 = queries.load(Ordering::SeqCst);
    write_pg_frame(&mut client, b'Q', b"UPDATE t SET a = 2 WHERE id = 1\0").await;
    let frames = read_pg_until_ready(&mut client).await;
    let err = frames
        .iter()
        .find(|(t, _)| *t == b'E')
        .expect("datasource readonly must block LAN writes");
    assert!(String::from_utf8_lossy(&err.1).contains("25006"));
    assert_eq!(queries.load(Ordering::SeqCst), q3);

    write_pg_frame(&mut client, b'X', b"").await;
    drop(client);
    manager.shutdown().await;
}

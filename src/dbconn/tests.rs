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

// ---------------------------------------------------------------------------
// Real MySQL / Doris integration tests.
//
// These are ignored by default because they need live servers. Run them with:
//
//   SMG_IT_MYSQL_PORT=13306 SMG_IT_DORIS_PORT=9030 \
//     cargo test --offline dbconn::tests::it_ -- --ignored --nocapture
//
// MySQL: user `svc` / password `svcpass` / database `appdb` with table
//   users(id, name, balance, created_at, updated_at, active, payload, raw)
// Doris: root without password, database `appdb` with the compatible
//   users(id, name, balance, created_at, updated_at, active, payload) table.
// ---------------------------------------------------------------------------

fn it_mysql_row(name: &str, port: u16, username: &str, database: &str) -> DataSourceRow {
    let mut row = sqlite_row("it-ds", "env-it", "");
    row.name = name.into();
    row.db_type = "mysql".into();
    row.host = "127.0.0.1".into();
    row.port = port;
    row.database_name = database.into();
    row.username = username.into();
    row.mode = DbAccessMode::Readwrite.as_str().into();
    row.connect_timeout_secs = 8;
    row.timeout_seconds = 30;
    row
}

fn it_env_port(key: &str, default: u16) -> u16 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[tokio::test]
#[ignore = "requires a live MySQL on SMG_IT_MYSQL_PORT (default 13306)"]
async fn it_mysql_probe_text_protocol_and_readonly_transaction() {
    let port = it_env_port("SMG_IT_MYSQL_PORT", 13306);
    let user = std::env::var("SMG_IT_MYSQL_USER").unwrap_or_else(|_| "svc".into());
    let pass = std::env::var("SMG_IT_MYSQL_PASSWORD").unwrap_or_else(|_| "svcpass".into());
    let row = it_mysql_row("mysql-it", port, &user, "appdb");
    let dir = TempDir::new().unwrap();

    // Probe::connect_to runs the MySQL probe over the text protocol; a server
    // error here would abort before we get to the assertions.
    let probe = super::Probe::connect_to(&row, Some(&pass), dir.path(), None)
        .await
        .expect("MySQL probe connection must succeed");
    let super::Probe::MySql(pool) = probe else {
        panic!("expected a MySQL probe");
    };
    let mut conn = pool.acquire().await.unwrap();

    // The upstream read-only transaction must actually be active: before the
    // fix, `SET TRANSACTION READ ONLY` ran inside the transaction, MySQL
    // answered ERROR 1568 and the INSERT below succeeded.
    let err = super::sql::mysql_collect_readonly(
        &mut conn,
        "INSERT INTO users(id, name) VALUES (999999, 'ro-tx-test')",
        10,
    )
    .await
    .expect_err("read-only transaction must reject writes");
    assert!(
        err.contains("READ ONLY") || err.contains("1792"),
        "unexpected error: {err}"
    );
    let (_, rows, _) = super::sql::mysql_collect_raw(
        &mut conn,
        "SELECT COUNT(*) FROM users WHERE id = 999999",
        10,
    )
    .await
    .unwrap();
    assert_eq!(
        rows[0][0],
        serde_json::json!(0),
        "read-only transaction must not persist the write"
    );

    // Text-protocol decoding across the interesting column types.
    let (columns, rows, truncated) = super::sql::mysql_collect_readonly(
        &mut conn,
        "SELECT id, name, balance, created_at, updated_at, active, payload, raw \
         FROM users ORDER BY id LIMIT 2",
        10,
    )
    .await
    .unwrap();
    assert!(!truncated);
    assert_eq!(
        columns,
        vec!["id", "name", "balance", "created_at", "updated_at", "active", "payload", "raw"]
    );
    assert_eq!(rows[0][0], serde_json::json!(1));
    assert_eq!(rows[0][1], serde_json::json!("alice"));
    assert_eq!(rows[0][2], serde_json::json!("100.50"));
    assert_eq!(rows[0][3], serde_json::json!("2026-12-26T10:00:00"));
    // MySQL TIMESTAMP text falls back to the raw server string.
    assert_eq!(rows[0][4], serde_json::json!("2026-12-26 10:00:00"));
    assert_eq!(rows[0][6], serde_json::json!({"k": "v"}));
    assert_eq!(rows[0][7], serde_json::json!("0xdeadbeef"));
    assert_eq!(rows[1][4], serde_json::Value::Null);

    // Text-protocol write path (execute_write uses raw_sql on MySQL).
    let res = sqlx::Executor::execute(
        &mut *conn,
        sqlx::raw_sql("UPDATE users SET name = name WHERE id = 999999"),
    )
    .await
    .unwrap();
    assert_eq!(res.rows_affected(), 0);
}

#[tokio::test]
#[ignore = "requires a live MySQL on SMG_IT_MYSQL_PORT (default 13306)"]
async fn it_mysql_wire_session_readonly_enforced_upstream() {
    let port = it_env_port("SMG_IT_MYSQL_PORT", 13306);
    let user = std::env::var("SMG_IT_MYSQL_USER").unwrap_or_else(|_| "svc".into());
    let pass = std::env::var("SMG_IT_MYSQL_PASSWORD").unwrap_or_else(|_| "svcpass".into());
    let row = it_mysql_row("mysql-wire-it", port, &user, "appdb");
    let mut sess = super::mysql_wire::MySqlWireSession::connect_to(&row, Some(&pass), None)
        .await
        .expect("MySQL wire handshake must succeed");

    sess.set_session_read_only(true)
        .await
        .expect("SET SESSION TRANSACTION READ ONLY must succeed on real MySQL");
    assert!(sess.is_session_read_only());
    let err = sess
        .execute_simple("INSERT INTO users(id, name) VALUES (9999, 'ro-test')")
        .await
        .expect_err("upstream read-only session must reject writes");
    assert!(
        err.contains("READ ONLY") || err.contains("1792"),
        "unexpected error: {err}"
    );

    // Switching back to read/write must lift the restriction.
    sess.set_session_read_only(false)
        .await
        .expect("SET SESSION TRANSACTION READ WRITE must succeed");
    assert!(!sess.is_session_read_only());
    let res = sess
        .execute_simple("INSERT INTO users(id, name) VALUES (9999, 'rw-test')")
        .await
        .expect("read/write session must accept writes");
    assert_eq!(res.affected_rows, 1);
    sess.execute_simple("DELETE FROM users WHERE id = 9999")
        .await
        .unwrap();
    sess.execute_simple("SET SESSION TRANSACTION READ ONLY")
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires a live Doris on SMG_IT_DORIS_PORT (default 9030)"]
async fn it_doris_probe_and_readonly_fallback() {
    let port = it_env_port("SMG_IT_DORIS_PORT", 9030);
    let row = it_mysql_row("doris-it", port, "root", "appdb");
    let dir = TempDir::new().unwrap();

    // Connection init must not send sqlx's default SET sql_mode / SET NAMES,
    // and the probe must use COM_QUERY instead of a prepared statement.
    let probe = super::Probe::connect_to(&row, None, dir.path(), None)
        .await
        .expect("Doris probe connection must succeed");
    let super::Probe::MySql(pool) = probe else {
        panic!("expected a MySQL-compatible probe");
    };
    let mut conn = pool.acquire().await.unwrap();

    // Doris rejects `START TRANSACTION READ ONLY`; the helper must degrade to
    // a direct text-protocol query and still return rows.
    let (columns, rows, _) = super::sql::mysql_collect_readonly(
        &mut conn,
        "SELECT id, name, balance, created_at, payload FROM users WHERE id = 1",
        10,
    )
    .await
    .expect("Doris read-only fallback must still return rows");
    assert_eq!(columns, vec!["id", "name", "balance", "created_at", "payload"]);
    assert_eq!(rows[0][0], serde_json::json!(1));
    assert_eq!(rows[0][1], serde_json::json!("alice"));
    assert_eq!(rows[0][2], serde_json::json!("100.50"));
    assert_eq!(rows[0][3], serde_json::json!("2026-12-26T10:00:00"));
    assert_eq!(rows[0][4], serde_json::json!({"k": "v"}));

    // Text-protocol write path on Doris.
    sqlx::Executor::execute(
        &mut *conn,
        sqlx::raw_sql("INSERT INTO users(id, name) VALUES (9001, 'it-doris-probe')"),
    )
    .await
    .expect("Doris text-protocol INSERT must succeed");
    let (_, rows, _) = super::sql::mysql_collect_raw(
        &mut conn,
        "SELECT name FROM users WHERE id = 9001",
        10,
    )
    .await
    .unwrap();
    assert_eq!(rows[0][0], serde_json::json!("it-doris-probe"));
    sqlx::Executor::execute(&mut *conn, sqlx::raw_sql("DELETE FROM users WHERE id = 9001"))
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires a live Doris on SMG_IT_DORIS_PORT (default 9030)"]
async fn it_doris_wire_session_readonly_and_text_protocol() {
    let port = it_env_port("SMG_IT_DORIS_PORT", 9030);
    let row = it_mysql_row("doris-wire-it", port, "root", "appdb");
    let mut sess = super::mysql_wire::MySqlWireSession::connect_to(&row, None, None)
        .await
        .expect("Doris wire handshake must succeed");

    // Doris accepts the statement (without enforcing it), so it must not put
    // the session into a broken/unsupported state.
    sess.set_session_read_only(true)
        .await
        .expect("Doris tolerates SET SESSION TRANSACTION READ ONLY");
    assert!(sess.is_session_read_only());
    let data = sess
        .query_simple(
            "SELECT id, name, balance, created_at FROM users WHERE id = 1",
            10,
        )
        .await
        .expect("Doris wire query must succeed");
    assert_eq!(data.columns, vec!["id", "name", "balance", "created_at"]);
    assert_eq!(data.rows[0][1], serde_json::json!("alice"));
    assert_eq!(data.rows[0][2], serde_json::json!("100.50"));

    // Doris has no explicit transaction for writes; the wire write path must
    // work directly over COM_QUERY.
    sess.execute_simple("INSERT INTO users(id, name) VALUES (9002, 'it-doris-wire')")
        .await
        .expect("Doris wire INSERT must succeed");
    let data = sess
        .query_simple("SELECT name FROM users WHERE id = 9002", 10)
        .await
        .unwrap();
    assert_eq!(data.rows[0][0], serde_json::json!("it-doris-wire"));
    sess.execute_simple("DELETE FROM users WHERE id = 9002")
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires a running gateway with a Doris LAN listener on SMG_IT_DORIS_LAN_PORT (default 13308)"]
async fn it_doris_lan_prepared_statement_roundtrip() {
    use sqlx::Connection;
    let port = it_env_port("SMG_IT_DORIS_LAN_PORT", 13308);
    let user = std::env::var("SMG_IT_LAN_USER").unwrap_or_else(|_| "lanuser".into());
    let pass = std::env::var("SMG_IT_LAN_PASSWORD").unwrap_or_else(|_| "LanPass#1234".into());
    let opts = sqlx::mysql::MySqlConnectOptions::new()
        .host("127.0.0.1")
        .port(port)
        .username(&user)
        .password(&pass)
        .database("appdb")
        .ssl_mode(sqlx::mysql::MySqlSslMode::Disabled);
    let mut conn = sqlx::MySqlConnection::connect_with(&opts)
        .await
        .expect("connect to gateway LAN MySQL listener");
    let row: (i32, String) = sqlx::query_as("SELECT id, name FROM users WHERE id = ?")
        .bind(1)
        .fetch_one(&mut conn)
        .await
        .expect("prepared statement through LAN proxy must work against Doris");
    assert_eq!(row, (1, "alice".to_string()));
    let _ = conn.close().await;
}

async fn it_lan_sqlx_connect(port: u16, user: &str, pass: &str) -> sqlx::MySqlConnection {
    use sqlx::Connection;
    let opts = sqlx::mysql::MySqlConnectOptions::new()
        .host("127.0.0.1")
        .port(port)
        .username(user)
        .password(pass)
        .database("appdb")
        .ssl_mode(sqlx::mysql::MySqlSslMode::Disabled);
    sqlx::MySqlConnection::connect_with(&opts)
        .await
        .expect("connect to gateway LAN MySQL listener")
}

#[tokio::test]
#[ignore = "requires a running gateway with a writable MySQL LAN listener on SMG_IT_MYSQL_LAN_PORT (default 13307)"]
async fn it_mysql_lan_prepared_and_transaction_roundtrip() {
    use sqlx::Connection;
    let port = it_env_port("SMG_IT_MYSQL_LAN_PORT", 13307);
    let user = std::env::var("SMG_IT_LAN_USER").unwrap_or_else(|_| "lanuser".into());
    let pass = std::env::var("SMG_IT_LAN_PASSWORD").unwrap_or_else(|_| "LanPass#1234".into());
    let mut conn = it_lan_sqlx_connect(port, &user, &pass).await;

    // Repeated prepared execution on a pooled upstream session: the statement
    // stays cached (sqlx keeps it until COM_QUIT), so every EXECUTE must hit
    // the same upstream session that answered PREPARE.
    for _ in 0..3 {
        let row: (i32, String) = sqlx::query_as("SELECT id, name FROM users WHERE id = ?")
            .bind(1)
            .fetch_one(&mut conn)
            .await
            .expect("prepared SELECT through LAN proxy must succeed");
        assert_eq!(row, (1, "alice".to_string()));
    }

    // Prepared statements inside an explicit transaction: COM_STMT_CLOSE (or
    // the sqlx statement cache) must not release the pinned transaction
    // session early, otherwise the INSERT would auto-commit on another session.
    let mut tx = conn.begin().await.expect("begin transaction via LAN");
    let row: (i32, String) = sqlx::query_as("SELECT id, name FROM users WHERE id = ?")
        .bind(2)
        .fetch_one(&mut *tx)
        .await
        .expect("prepared SELECT inside transaction");
    assert_eq!(row, (2, "bob".to_string()));
    sqlx::query("INSERT INTO users(id, name) VALUES (?, ?)")
        .bind(9100)
        .bind("lan-tx-rollback")
        .execute(&mut *tx)
        .await
        .expect("prepared INSERT inside transaction");
    tx.rollback().await.expect("rollback via LAN");
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM users WHERE id = ?")
            .bind(9100)
            .fetch_one(&mut conn)
            .await
            .expect("prepared count after rollback");
    assert_eq!(count, 0, "rolled-back INSERT must not be persisted");
    let _ = conn.close().await;
}

#[tokio::test]
#[ignore = "requires a running gateway on SMG_IT_GATEWAY_ADDR with a MySQL datasource named mysql-e2e"]
async fn it_lan_prepared_pins_pool_and_mcp_falls_back_to_probe() {
    use sqlx::Connection;
    // Two LAN clients keep prepared statements open on a pool of size 2, so
    // every pooled upstream session is pinned. MCP SQL must not hang/fail on
    // the busy pool: it falls back to an ephemeral probe connection.
    let lan_port = it_env_port("SMG_IT_MYSQL_LAN_PORT", 13307);
    let user = std::env::var("SMG_IT_LAN_USER").unwrap_or_else(|_| "lanuser".into());
    let pass = std::env::var("SMG_IT_LAN_PASSWORD").unwrap_or_else(|_| "LanPass#1234".into());
    let mut c1 = it_lan_sqlx_connect(lan_port, &user, &pass).await;
    let mut c2 = it_lan_sqlx_connect(lan_port, &user, &pass).await;
    let (v1,): (i32,) = sqlx::query_as("SELECT 1").fetch_one(&mut c1).await.unwrap();
    let (v2,): (i32,) = sqlx::query_as("SELECT 1").fetch_one(&mut c2).await.unwrap();
    assert_eq!((v1, v2), (1, 1));

    let addr = std::env::var("SMG_IT_GATEWAY_ADDR").unwrap_or_else(|_| "127.0.0.1:18787".into());
    let token = std::env::var("SMG_IT_MCP_TOKEN").unwrap_or_else(|_| "e2e-token-12345".into());
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "query_readonly",
            "arguments": {"datasource": "mysql-e2e", "sql": "SELECT COUNT(*) AS n FROM users"}
        }
    })
    .to_string();
    let started = std::time::Instant::now();
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    let req = format!(
        "POST /mcp/db HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.contains("\"status\":\"ok\"") || text.contains("\"status\": \"ok\""),
        "MCP query should succeed via ephemeral probe while pool is pinned: {text}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "MCP fallback took too long: {:?}",
        started.elapsed()
    );
    let _ = c1.close().await;
    let _ = c2.close().await;
}

#[test]
fn mongodb_uri_auth_source_defaults_and_explicit_override() {
    let mut row = sqlite_row("ds-mongo", "env", "");
    row.db_type = "mongodb".into();
    row.host = "127.0.0.1".into();
    row.port = 27017;
    row.username = "root".into();
    row.database_name = "appdb".into();

    // With a database path the driver defaults authSource to that database;
    // no explicit authSource is appended so database-local users keep working.
    let uri = super::mongodb_uri(&row, Some("p@ss"), "appdb", 10, None);
    assert!(uri.starts_with("mongodb://root:p%40ss@127.0.0.1:27017/appdb?"));
    assert!(!uri.contains("authSource"));

    // Admin fallback.
    let uri = super::mongodb_uri(&row, Some("p@ss"), "appdb", 10, Some("admin"));
    assert!(uri.ends_with("&authSource=admin"));

    // No database path defaults to authSource=admin.
    let uri = super::mongodb_uri(&row, Some("p@ss"), "", 10, None);
    assert!(uri.contains("/?connectTimeoutMS="));
    assert!(uri.ends_with("&authSource=admin"));

    // No username -> no authSource.
    let mut anon = row.clone();
    anon.username.clear();
    let uri = super::mongodb_uri(&anon, None, "", 10, None);
    assert!(!uri.contains("authSource"));
    assert!(!uri.contains('@'));

    assert!(super::is_mongodb_auth_error(
        "MongoDB 探测失败：Kind: SCRAM failure: Authentication failed."
    ));
    assert!(super::is_mongodb_auth_error(
        "MongoDB 探测失败：code_name: \"AuthenticationFailed\""
    ));
    assert!(!super::is_mongodb_auth_error("连接 MongoDB 超时（10 秒）"));
}

// ---------------------------------------------------------------------------
// Real SQL Server / MongoDB / Redis LAN integration tests.
//
// SQL Server: user `sa` / password `SqlPass#2026`, database `appdb`.
// MongoDB: admin user `root` / password `MongoPass#2026`.
// Redis LAN: gateway listener with the datasource's independent LAN credentials.
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires a live SQL Server on SMG_IT_MSSQL_PORT (default 11433)"]
async fn it_mssql_probe_formats_temporal_types() {
    let port = it_env_port("SMG_IT_MSSQL_PORT", 11433);
    let user = std::env::var("SMG_IT_MSSQL_USER").unwrap_or_else(|_| "sa".into());
    let pass = std::env::var("SMG_IT_MSSQL_PASSWORD").unwrap_or_else(|_| "SqlPass#2026".into());
    let mut row = sqlite_row("it-mssql", "env-it", "");
    row.db_type = "mssql".into();
    row.host = "127.0.0.1".into();
    row.port = port;
    row.database_name = "appdb".into();
    row.username = user;
    row.mode = DbAccessMode::Readwrite.as_str().into();
    let dir = TempDir::new().unwrap();

    let probe = super::Probe::connect_to(&row, Some(&pass), dir.path(), None)
        .await
        .expect("SQL Server probe connection must succeed");
    let super::Probe::Mssql(mut client) = probe else {
        panic!("expected an SQL Server probe");
    };
    let stream = client
        .simple_query(
            "SELECT CAST('2026-12-26' AS date) AS d, \
             CAST('12:34:56.789' AS time(3)) AS t, \
             CAST('2026-12-26 12:34:56.000' AS datetime) AS dt, \
             CAST('2026-12-26 12:35:00' AS smalldatetime) AS sdt, \
             CAST('2026-12-26 12:34:56.789' AS datetime2(3)) AS dt2, \
             CAST('2026-12-26 12:34:56.78 +08:00' AS datetimeoffset(2)) AS dto",
        )
        .await
        .expect("SQL Server temporal query");
    let rows = stream.into_first_result().await.expect("read result rows");
    let (cols, vals) = super::sql::mssql_rows_to_values(rows);
    assert_eq!(cols, vec!["d", "t", "dt", "sdt", "dt2", "dto"]);
    assert_eq!(
        vals[0],
        vec![
            serde_json::json!("2026-12-26"),
            serde_json::json!("12:34:56.789"),
            serde_json::json!("2026-12-26 12:34:56.000"),
            serde_json::json!("2026-12-26 12:35:00"),
            serde_json::json!("2026-12-26 12:34:56.789"),
            serde_json::json!("2026-12-26 12:34:56.78 +08:00"),
        ]
    );
}

#[tokio::test]
#[ignore = "requires MongoDB on SMG_IT_MONGO_PORT (default 27018) with root/MongoPass#2026"]
async fn it_mongodb_auth_source_falls_back_to_admin() {
    let port = it_env_port("SMG_IT_MONGO_PORT", 27018);
    let user = std::env::var("SMG_IT_MONGO_USER").unwrap_or_else(|_| "root".into());
    let pass = std::env::var("SMG_IT_MONGO_PASSWORD").unwrap_or_else(|_| "MongoPass#2026".into());
    let mut row = sqlite_row("it-mongo", "env-it", "");
    row.db_type = "mongodb".into();
    row.host = "127.0.0.1".into();
    row.port = port;
    row.database_name = "appdb".into();
    row.username = user;
    let dir = TempDir::new().unwrap();

    // The user lives in `admin` while the datasource sets a default database:
    // the probe must fall back to authSource=admin instead of failing SCRAM.
    let probe = super::Probe::connect_to(&row, Some(&pass), dir.path(), None)
        .await
        .expect("MongoDB probe with default database must authenticate via admin");
    assert!(matches!(probe, super::Probe::Mongo(_)));

    let err = super::Probe::connect_to(&row, Some("definitely-wrong"), dir.path(), None)
        .await
        .err()
        .expect("wrong MongoDB password must fail");
    assert!(err.contains("MongoDB"), "unexpected error: {err}");
}

#[tokio::test]
#[ignore = "requires a gateway Redis LAN listener on SMG_IT_REDIS_LAN_PORT (default 16379)"]
async fn it_redis_lan_roundtrip() {
    let port = it_env_port("SMG_IT_REDIS_LAN_PORT", 16379);
    let user = std::env::var("SMG_IT_LAN_USER").unwrap_or_else(|_| "lanuser".into());
    let pass = std::env::var("SMG_IT_LAN_PASSWORD").unwrap_or_else(|_| "LanPass#1234".into());
    let uri = format!(
        "redis://{}:{}@127.0.0.1:{}/",
        super::percent_encode(&user),
        super::percent_encode(&pass),
        port
    );
    let client = redis::Client::open(uri).expect("redis LAN URI");
    let mut conn = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect to gateway Redis LAN listener");

    let pong: String = redis::cmd("PING")
        .query_async(&mut conn)
        .await
        .expect("PING through LAN proxy");
    assert_eq!(pong, "PONG");
    let _: () = redis::cmd("SET")
        .arg("it:lan:key")
        .arg("值")
        .query_async(&mut conn)
        .await
        .expect("SET through LAN proxy");
    let got: String = redis::cmd("GET")
        .arg("it:lan:key")
        .query_async(&mut conn)
        .await
        .expect("GET through LAN proxy");
    assert_eq!(got, "值");
    let _: () = redis::cmd("SELECT")
        .arg(1)
        .query_async(&mut conn)
        .await
        .expect("SELECT through LAN proxy");
    let other: Option<String> = redis::cmd("GET")
        .arg("it:lan:key")
        .query_async(&mut conn)
        .await
        .expect("GET on db 1");
    assert_eq!(other, None, "database 1 must be isolated from db 0");
    let _: () = redis::cmd("SELECT")
        .arg(0)
        .query_async(&mut conn)
        .await
        .expect("SELECT back to db 0");
    let _: i64 = redis::cmd("DEL")
        .arg("it:lan:key")
        .query_async(&mut conn)
        .await
        .expect("DEL cleanup");
}

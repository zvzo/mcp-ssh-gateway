//! Gateway bootstrap: storage init, default credentials and background workers.

use crate::audit::AuditEvent;
use crate::crypto::generate_token;
use crate::crypto::hash_password;
use crate::crypto::restrict_dir_permissions;
use crate::crypto::restrict_file_permissions;
use crate::crypto::token_hash;
use crate::crypto::token_hint;
use crate::crypto::Crypto;
use crate::db::format_iso;
use crate::db::new_id;
use crate::db::Db;
use crate::db::DEFAULT_APPROVAL_TIMEOUT_SECS;
use crate::db::DEFAULT_AUDIT_RETENTION_DAYS;
use crate::db::SETTING_ADMIN_PASSWORD_HASH;
use crate::db::SETTING_APPROVAL_TIMEOUT_SECS;
use crate::db::SETTING_AUDIT_RETENTION_DAYS;
use crate::db::SETTING_MCP_TOKEN_ENC;
use crate::dbconn::DbSourceManager;
use crate::models::McpTokenRow;
use crate::models::DEFAULT_TOKEN_NAME;
use crate::ssh::SshManager;
use chrono::Utc;
use parking_lot::Mutex;
use parking_lot::RwLock;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use super::{
    AppInner, AppState, BootstrapReport, InitOptions, LanListenerStatus, TokenMode,
    CREDENTIALS_FILE,
};

use super::approval::expire_due_approvals_once;
use super::session::{validate_admin_password, write_credentials_file};

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------

pub struct Gateway {
    pub state: AppState,
    pub report: BootstrapReport,
}

impl Gateway {
    pub async fn init(opts: InitOptions) -> anyhow::Result<Self> {
        let data_dir = opts.runtime.data_dir.clone();
        std::fs::create_dir_all(&data_dir)?;
        restrict_dir_permissions(&data_dir);

        let (crypto, master_key_source) = Crypto::load_or_create(&data_dir)?;
        let db = Db::open(&data_dir.join("gateway.db"))?;
        restrict_file_permissions(&data_dir.join("gateway.db"));
        // Pre-compile policy regexes so the first command does not pay the
        // compilation cost (also validates all built-in patterns at startup).
        crate::policy::warmup();
        // SQLite creates WAL/SHM sidecar files lazily; keep them private as well.
        for sidecar in ["gateway.db-wal", "gateway.db-shm"] {
            restrict_file_permissions(&data_dir.join(sidecar));
        }

        // Ensure defaults exist for numeric settings.
        if db.get_setting(SETTING_AUDIT_RETENTION_DAYS)?.is_none() {
            db.set_setting(
                SETTING_AUDIT_RETENTION_DAYS,
                &DEFAULT_AUDIT_RETENTION_DAYS.to_string(),
            )?;
        }
        if db.get_setting(SETTING_APPROVAL_TIMEOUT_SECS)?.is_none() {
            db.set_setting(
                SETTING_APPROVAL_TIMEOUT_SECS,
                &DEFAULT_APPROVAL_TIMEOUT_SECS.to_string(),
            )?;
        }

        let existing_admin = db.get_setting(SETTING_ADMIN_PASSWORD_HASH)?;
        let first_run = existing_admin.is_none();
        let mut admin_password_for_file: Option<String> = None;
        let mut admin_password_for_console: Option<String> = None;
        if let Some(pw) = opts.startup_admin_password.as_deref() {
            validate_admin_password(pw).map_err(|e| anyhow::anyhow!(e))?;
            let hash = hash_password(pw).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            db.set_setting(SETTING_ADMIN_PASSWORD_HASH, &hash)?;
            admin_password_for_file = Some(pw.to_string());
            admin_password_for_console = Some(pw.to_string());
        } else if existing_admin.is_none() {
            let pw = generate_token("", 18);
            let hash = hash_password(&pw).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            db.set_setting(SETTING_ADMIN_PASSWORD_HASH, &hash)?;
            admin_password_for_file = Some(pw.clone());
            admin_password_for_console = Some(pw);
        }

        // MCP tokens. In Override mode the startup token wins and database
        // tokens are ignored; otherwise seed the mcp_tokens table (migrating
        // the legacy single-token setting when present).
        let mut token_for_file: Option<String> = None;
        let mut token_for_console: Option<String> = None;
        let token_mode;
        let override_token: Option<String>;
        if let Some(token) = opts.mcp_token_override.as_deref() {
            let token = token.trim();
            if token.len() < 8 {
                anyhow::bail!("MCP 令牌过短，至少需要 8 个字符");
            }
            token_mode = TokenMode::Override;
            override_token = Some(token.to_string());
            token_for_file = Some(token.to_string());
            token_for_console = Some(token.to_string());
        } else {
            token_mode = TokenMode::Stored;
            override_token = None;
            if let Some(token) = seed_mcp_tokens(&db, &crypto)? {
                token_for_file = Some(token.clone());
                token_for_console = Some(token);
            }
        }

        let credentials_path = data_dir.join(CREDENTIALS_FILE);
        if admin_password_for_file.is_some() || token_for_file.is_some() {
            write_credentials_file(
                &data_dir,
                &opts.runtime.base_url(),
                &opts.runtime.mcp_url(),
                admin_password_for_file.as_deref(),
                token_for_file.as_deref(),
            )?;
        }

        let manager = SshManager::new(db.clone(), crypto.clone());
        let db_sources = DbSourceManager::new(db.clone(), crypto.clone(), data_dir.clone());
        // `new_cyclic` gives the updater a `Weak<AppInner>` for its restart
        // hook before the `Arc` is complete, so `AppInner` stores the updater
        // directly: no `OnceLock`, no "initialized later" invariant to uphold.
        let state = AppState {
            inner: Arc::new_cyclic(|weak| {
                let updater = super::updater::build_updater(&db, &opts.runtime, weak.clone());
                AppInner {
                    db,
                    crypto,
                    manager: Arc::clone(&manager),
                    db_sources: Arc::clone(&db_sources),
                    runtime: opts.runtime,
                    mcp_token_mode: token_mode,
                    mcp_token_override: override_token,
                    sessions: RwLock::new(HashMap::new()),
                    started_at: Utc::now(),
                    login_failures: Mutex::new(HashMap::new()),
                    tasks: Mutex::new(Vec::new()),
                    lan_task: tokio::sync::Mutex::new(None),
                    lan_status: Mutex::new(LanListenerStatus::default()),
                    updater,
                }
            }),
        };

        manager.init().await;
        db_sources.init().await;
        db_sources.reconcile_all_lan_listeners().await;
        spawn_background_workers(&state);

        let report = BootstrapReport {
            first_run,
            admin_password: admin_password_for_console,
            mcp_token: token_for_console,
            credentials_path,
            token_mode,
            master_key_source,
        };
        Ok(Self { state, report })
    }
}

/// Ensure the `mcp_tokens` table has at least one row. When the legacy
/// single-token setting exists it is migrated into a default token named
/// "默认令牌"; otherwise a fresh default token is generated and returned so it
/// can be printed / written to `credentials.txt`.
fn seed_mcp_tokens(db: &Db, crypto: &Crypto) -> anyhow::Result<Option<String>> {
    if !db.list_mcp_tokens()?.is_empty() {
        return Ok(None);
    }
    let legacy = db.get_setting(SETTING_MCP_TOKEN_ENC)?;
    let (token, freshly_generated) = match legacy {
        Some(enc) => match crypto.decrypt(&enc) {
            Ok(token) => (token, false),
            Err(_) => {
                tracing::warn!(
                    "stored MCP token could not be decrypted (master key changed?); generating a new token"
                );
                (generate_token("smg_", 32), true)
            }
        },
        None => (generate_token("smg_", 32), true),
    };
    let now = Utc::now();
    let row = McpTokenRow {
        id: new_id(),
        name: DEFAULT_TOKEN_NAME.to_string(),
        note: None,
        hint: token_hint(&token),
        token_hash: token_hash(&token),
        enabled: true,
        is_default: true,
        created_at: format_iso(now),
        updated_at: format_iso(now),
        last_used_at: None,
        last_used_ip: None,
        expires_at: None,
        scopes: crate::models::ALL_TOKEN_SCOPES
            .iter()
            .map(|s| s.to_string())
            .collect(),
    };
    db.insert_mcp_token(&row)?;
    // Bootstrap token gets a full-object unrestricted grant so first-run
    // onboarding works; operators should narrow or replace it after setup.
    db.set_token_grants(
        &row.id,
        &[crate::models::TokenGrant {
            resource_type: crate::models::GrantResourceType::Environment,
            resource_id: "*".into(),
            access: crate::models::GrantAccess::Write,
            command_mode: crate::models::CommandMode::Unrestricted,
            command_allowlist: Vec::new(),
        }],
    )?;
    // The legacy settings row is superseded by the mcp_tokens table.
    let _ = db.delete_setting(SETTING_MCP_TOKEN_ENC);
    if freshly_generated {
        Ok(Some(token))
    } else {
        Ok(None)
    }
}

fn spawn_background_workers(state: &AppState) {
    // Approval expiry reaper: runs every 2 seconds and auto-rejects overdue requests.
    let st = state.clone();
    let reaper = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            if let Err(e) = expire_due_approvals_once(&st) {
                tracing::error!("approval reaper failed: {e}");
            }
        }
    });
    state.spawn_task(reaper);

    // Audit retention worker: once at startup, then every 6 hours.
    let st = state.clone();
    let retention = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(6 * 3600));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let days = st.db().audit_retention_days();
            if days > 0 {
                if let Err(e) = prune_audit_once(&st, days, "system", None) {
                    tracing::warn!("audit retention task failed: {e}");
                }
            }
        }
    });
    state.spawn_task(retention);

    // Update checker: once after startup (first launch) and then at most once per 8h.
    super::updater::reconcile_startup(state);
    super::updater::spawn_update_worker(state);
}

/// Remove audit records older than `days` (0 disables pruning) and log the prune itself.
pub fn prune_audit_once(
    state: &AppState,
    days: i64,
    actor: &str,
    source_ip: Option<&str>,
) -> Result<usize, String> {
    if days <= 0 {
        return Ok(0);
    }
    let cutoff = Utc::now() - chrono::Duration::days(days);
    let cutoff_iso = format_iso(cutoff);
    let deleted = state
        .db()
        .prune_audit_before(&cutoff_iso)
        .map_err(|e| format!("清理审计日志失败：{e}"))?;
    if deleted > 0 {
        let ev = AuditEvent::new("system", "audit.pruned", actor)
            .source_ip(source_ip.map(str::to_string))
            .detail(json!({
                "deleted": deleted,
                "retention_days": days,
                "cutoff": cutoff_iso,
                "message": format!("已清理 {deleted} 条超过 {days} 天的审计日志"),
            }));
        let _ = state.db().insert_audit(&ev);
    }
    Ok(deleted)
}

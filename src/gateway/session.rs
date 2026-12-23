//! Admin sessions, login throttling, password management and credential file.

use crate::crypto::generate_token;
use crate::crypto::hash_password;
use crate::crypto::restrict_file_permissions;
use crate::crypto::verify_password;
use crate::db::SETTING_ADMIN_PASSWORD_HASH;
use chrono::Utc;
use std::path::Path;
use std::path::PathBuf;

use super::{AppState, CREDENTIALS_FILE, SESSION_TTL_SECONDS};

impl AppState {
    // ---- sessions ----

    pub fn create_session(&self) -> String {
        let id = generate_token("", 32);
        let expires = Utc::now() + chrono::Duration::seconds(SESSION_TTL_SECONDS);
        let mut sessions = self.inner.sessions.write();
        // Opportunistically drop expired sessions.
        sessions.retain(|_, exp| *exp > Utc::now());
        sessions.insert(id.clone(), expires);
        id
    }

    pub fn session_valid(&self, id: &str) -> bool {
        let now = Utc::now();
        let mut sessions = self.inner.sessions.write();
        match sessions.get(id) {
            Some(exp) if *exp > now => true,
            Some(_) => {
                sessions.remove(id);
                false
            }
            None => false,
        }
    }

    pub fn remove_session(&self, id: &str) {
        self.inner.sessions.write().remove(id);
    }

    pub fn clear_sessions(&self) {
        self.inner.sessions.write().clear();
    }

    // ---- login throttling ----

    pub fn login_locked(&self, key: &str) -> bool {
        let now = Utc::now();
        let map = self.inner.login_failures.lock();
        match map.get(key) {
            Some((count, first)) => (now - *first).num_seconds() < 600 && *count >= 8,
            None => false,
        }
    }

    pub fn record_login_failure(&self, key: &str) {
        let now = Utc::now();
        let mut map = self.inner.login_failures.lock();
        let entry = map.entry(key.to_string()).or_insert((0, now));
        if (now - entry.1).num_seconds() >= 600 {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(1);
        if map.len() > 1000 {
            map.retain(|_, (_, first)| (now - *first).num_seconds() < 600);
        }
    }

    pub fn clear_login_failures(&self, key: &str) {
        self.inner.login_failures.lock().remove(key);
    }

    // ---- passwords / tokens ----

    pub fn set_admin_password(&self, new_password: &str) -> Result<(), String> {
        validate_admin_password(new_password)?;
        let hash = hash_password(new_password).map_err(|e| format!("密码哈希失败：{e}"))?;
        self.db()
            .set_setting(SETTING_ADMIN_PASSWORD_HASH, &hash)
            .map_err(|e| format!("保存管理员密码失败：{e}"))?;
        Ok(())
    }

    pub fn verify_admin_password(&self, candidate: &str) -> bool {
        match self.db().get_setting(SETTING_ADMIN_PASSWORD_HASH) {
            Ok(Some(hash)) => verify_password(&hash, candidate),
            _ => false,
        }
    }

    /// Rewrite the local credentials helper file (0600) with freshly known secrets.
    pub fn write_credentials(&self, admin_password: Option<&str>, mcp_token: Option<&str>) {
        let _ = write_credentials_file(
            &self.runtime().data_dir,
            &self.runtime().base_url(),
            &self.runtime().mcp_url(),
            admin_password,
            mcp_token,
        );
    }
}

pub(super) fn validate_admin_password(pw: &str) -> Result<(), String> {
    if pw.chars().count() < 8 {
        return Err("管理员密码至少需要 8 个字符".into());
    }
    if pw.chars().count() > 200 {
        return Err("管理员密码过长".into());
    }
    Ok(())
}

pub(super) fn write_credentials_file(
    data_dir: &Path,
    base_url: &str,
    mcp_url: &str,
    admin_password: Option<&str>,
    mcp_token: Option<&str>,
) -> std::io::Result<PathBuf> {
    let path = data_dir.join(CREDENTIALS_FILE);
    let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut content = String::new();
    content.push_str("SSH MCP Gateway 访问凭据（请妥善保管，文件权限 0600）\n");
    content.push_str(&format!("更新时间: {now}\n"));
    content.push_str(&format!("管理界面: {base_url}/\n"));
    content.push_str(&format!("MCP 端点: {mcp_url}\n"));
    content.push_str("------------------------------------------------------------\n");
    match admin_password {
        Some(pw) => content.push_str(&format!("管理员密码（本次设置）: {pw}\n")),
        None => content.push_str("管理员密码: （本次未变更，请使用你设置/上次生成的密码）\n"),
    }
    match mcp_token {
        Some(token) => content.push_str(&format!("默认 MCP 令牌（本次生效）: {token}\n")),
        None => content
            .push_str("MCP 令牌: （本次未变更；可在管理界面「MCP 接入」页面查看指纹或轮换）\n"),
    }
    content.push_str("------------------------------------------------------------\n");
    content.push_str("提示: 管理界面的「MCP 接入」页面可管理多个 MCP 令牌（按 AI 客户端区分）与查看接入命令；「设置」中可修改密码。\n");
    std::fs::write(&path, content)?;
    restrict_file_permissions(&path);
    Ok(path)
}

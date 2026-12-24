//! MCP token identity, scopes and token management on `AppState`.

use crate::crypto::constant_time_eq;
use crate::crypto::generate_token;
use crate::crypto::token_hash;
use crate::crypto::token_hint;
use crate::db::format_iso;
use crate::db::new_id;
use crate::models::token_expiry_from_days;
use crate::models::validate_token_name;
use crate::models::validate_token_note;
use crate::models::McpTokenRow;
use crate::models::McpTokenView;
use crate::models::TokenGrant;
use crate::models::TokenGrants;
use crate::models::MAX_MCP_TOKENS;
use chrono::DateTime;
use chrono::Utc;

use super::{AppState, TokenMode};

/// How often `last_used_at` / `last_used_ip` of an MCP token are persisted.
const TOKEN_TOUCH_INTERVAL_SECS: i64 = 60;

/// Identity of the MCP client behind a request, derived from the bearer token
/// used to authenticate. Recorded as audit actor and approval requester.
#[derive(Debug, Clone)]
pub struct McpAuth {
    /// Stable ID of the MCP token row, used for object-level authorization and
    /// approval ownership checks. Override mode uses `"startup-override"`.
    pub token_id: String,
    /// True when the token came from the `--mcp-token` startup override.
    pub is_bootstrap: bool,
    /// Display name of the token, e.g. "Cursor" or "默认令牌".
    pub token_name: String,
    /// Value recorded as audit actor / approval requester, e.g. "mcp:Cursor".
    pub actor: String,
    /// Capability scopes granted to this token (`ssh`, `db:read`, `db:write`).
    pub scopes: Vec<String>,
    /// Object-level grants resolved from `token_grants` at authentication time.
    pub grants: TokenGrants,
}

impl McpAuth {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// Partial update for an MCP token (`None` keeps the current value).
#[derive(Debug, Default, Clone)]
pub struct TokenUpdate {
    pub name: Option<String>,
    pub note: Option<String>,
    pub enabled: Option<bool>,
    /// `Some(0)` clears the expiry, `Some(n)` sets now + n days.
    pub expires_in_days: Option<i64>,
    /// Replacement capability scopes (`None` keeps the current value).
    pub scopes: Option<Vec<String>>,
    /// Replacement object-level grants (`None` keeps the current value).
    pub grants: Option<Vec<TokenGrant>>,
}

#[derive(Debug)]
pub enum TokenError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
}

impl AppState {
    /// Authenticate a bearer token presented to `/mcp` and return the client
    /// identity it belongs to. Failed attempts are rejected with a short reason
    /// that is safe to record in the audit log.
    pub fn authenticate_mcp_token(
        &self,
        candidate: &str,
        source_ip: Option<&str>,
    ) -> Result<McpAuth, &'static str> {
        self.check_mcp_token(candidate, source_ip, true)
    }

    /// Side-effect free boolean check (tests / internal callers).
    pub fn verify_mcp_token(&self, candidate: &str) -> bool {
        self.check_mcp_token(candidate, None, false).is_ok()
    }

    fn check_mcp_token(
        &self,
        candidate: &str,
        source_ip: Option<&str>,
        record_usage: bool,
    ) -> Result<McpAuth, &'static str> {
        if candidate.is_empty() {
            return Err("missing bearer token");
        }
        match self.inner.mcp_token_mode {
            TokenMode::Override => {
                let expected = self.inner.mcp_token_override.as_deref().unwrap_or("");
                if !expected.is_empty() && constant_time_eq(expected, candidate) {
                    Ok(McpAuth {
                        token_id: "startup-override".into(),
                        is_bootstrap: true,
                        token_name: "启动参数".into(),
                        actor: "mcp:启动参数".into(),
                        scopes: crate::models::ALL_TOKEN_SCOPES
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        grants: TokenGrants::full_access(),
                    })
                } else {
                    Err("invalid bearer token")
                }
            }
            TokenMode::Stored => {
                let hash = token_hash(candidate);
                let Ok(Some(row)) = self.db().find_mcp_token_by_hash(&hash) else {
                    return Err("invalid bearer token");
                };
                if !constant_time_eq(&row.token_hash, &hash) {
                    return Err("invalid bearer token");
                }
                if !row.enabled {
                    return Err("token disabled");
                }
                let now = Utc::now();
                if row.is_expired(now) {
                    return Err("token expired");
                }
                if record_usage {
                    self.touch_token_usage(&row, source_ip, now);
                }
                let grants = TokenGrants {
                    items: self.db().list_token_grants(&row.id).unwrap_or_default(),
                };
                Ok(McpAuth {
                    token_id: row.id.clone(),
                    is_bootstrap: false,
                    token_name: row.name.clone(),
                    actor: format!("mcp:{}", row.name),
                    scopes: row.scopes.clone(),
                    grants,
                })
            }
        }
    }

    fn touch_token_usage(&self, row: &McpTokenRow, source_ip: Option<&str>, now: DateTime<Utc>) {
        let stale = match row.last_used_at.as_deref() {
            Some(ts) => DateTime::parse_from_rfc3339(ts)
                .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds() >= TOKEN_TOUCH_INTERVAL_SECS)
                .unwrap_or(true),
            None => true,
        };
        let ip_changed = row.last_used_ip.as_deref() != source_ip;
        if stale || ip_changed {
            if let Err(e) = self
                .db()
                .touch_mcp_token(&row.id, source_ip, &format_iso(now))
            {
                tracing::warn!("failed to update MCP token usage metadata: {e}");
            }
        }
    }

    // ---- MCP token management ----

    fn ensure_tokens_editable(&self) -> Result<(), TokenError> {
        if self.inner.mcp_token_mode == TokenMode::Override {
            return Err(TokenError::Conflict(
                "MCP 令牌当前由启动参数或环境变量（--mcp-token / SSH_MCP_TOKEN）覆盖；请移除覆盖并重启后再管理令牌"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn list_mcp_tokens(&self) -> Vec<McpTokenView> {
        let now = Utc::now();
        match self.db().list_mcp_tokens() {
            Ok(rows) => rows
                .iter()
                .map(|r| {
                    let mut view = r.to_view(now);
                    view.grants = self.db().list_token_grants(&r.id).unwrap_or_default();
                    view
                })
                .collect(),
            Err(e) => {
                tracing::error!("failed to list MCP tokens: {e}");
                Vec::new()
            }
        }
    }

    /// Create a new named token. Returns `(plaintext, view)`; the plaintext is
    /// only ever available here, right after creation.
    /// Kept for callers that want the default (all) scopes.
    pub fn create_mcp_token(
        &self,
        name: &str,
        note: Option<&str>,
        expires_in_days: Option<i64>,
    ) -> Result<(String, McpTokenView), TokenError> {
        self.create_mcp_token_scoped(name, note, expires_in_days, None)
    }

    /// Create a new named token with explicit capability scopes
    /// (`None` grants all scopes for backwards compatibility).
    pub fn create_mcp_token_scoped(
        &self,
        name: &str,
        note: Option<&str>,
        expires_in_days: Option<i64>,
        scopes: Option<&[String]>,
    ) -> Result<(String, McpTokenView), TokenError> {
        self.create_mcp_token_with_grants(name, note, expires_in_days, scopes, None)
    }

    /// Create a token together with explicit object-level grants. When `grants`
    /// is `None`, the token starts with no object access (fail-closed).
    pub fn create_mcp_token_with_grants(
        &self,
        name: &str,
        note: Option<&str>,
        expires_in_days: Option<i64>,
        scopes: Option<&[String]>,
        grants: Option<&[TokenGrant]>,
    ) -> Result<(String, McpTokenView), TokenError> {
        self.ensure_tokens_editable()?;
        let name = validate_token_name(name).map_err(TokenError::BadRequest)?;
        let note = validate_token_note(note).map_err(TokenError::BadRequest)?;
        let scopes =
            crate::models::normalize_token_scopes(scopes).map_err(TokenError::BadRequest)?;
        let now = Utc::now();
        let expires_at =
            token_expiry_from_days(expires_in_days, now).map_err(TokenError::BadRequest)?;
        let existing = self
            .db()
            .list_mcp_tokens()
            .map_err(|e| TokenError::Internal(e.to_string()))?;
        if existing.len() >= MAX_MCP_TOKENS {
            return Err(TokenError::BadRequest(format!(
                "最多只能创建 {MAX_MCP_TOKENS} 个令牌"
            )));
        }
        if existing.iter().any(|t| t.name.eq_ignore_ascii_case(&name)) {
            return Err(TokenError::Conflict(format!("已存在同名令牌：{name}")));
        }
        let token = generate_token("smg_", 32);
        let row = McpTokenRow {
            id: new_id(),
            name,
            note,
            hint: token_hint(&token),
            token_hash: token_hash(&token),
            enabled: true,
            is_default: false,
            created_at: format_iso(now),
            updated_at: format_iso(now),
            last_used_at: None,
            last_used_ip: None,
            expires_at,
            scopes,
        };
        self.db()
            .insert_mcp_token(&row)
            .map_err(|e| TokenError::Conflict(format!("保存令牌失败：{e}")))?;
        let grants = grants.unwrap_or(&[]);
        self.db()
            .set_token_grants(&row.id, grants)
            .map_err(|e| TokenError::Internal(format!("保存令牌授权失败：{e}")))?;
        let mut view = row.to_view(now);
        view.grants = grants.to_vec();
        Ok((token, view))
    }

    /// Update name / note / enabled state / expiry of an existing token.
    pub fn update_mcp_token(
        &self,
        id: &str,
        input: TokenUpdate,
    ) -> Result<McpTokenView, TokenError> {
        self.ensure_tokens_editable()?;
        let row = self
            .db()
            .get_mcp_token(id)
            .map_err(|e| TokenError::Internal(e.to_string()))?
            .ok_or_else(|| TokenError::NotFound("令牌不存在".into()))?;
        let all = self
            .db()
            .list_mcp_tokens()
            .map_err(|e| TokenError::Internal(e.to_string()))?;
        let now = Utc::now();
        let name = match input.name.as_deref() {
            Some(raw) => validate_token_name(raw).map_err(TokenError::BadRequest)?,
            None => row.name.clone(),
        };
        if all
            .iter()
            .any(|t| t.id != id && t.name.eq_ignore_ascii_case(&name))
        {
            return Err(TokenError::Conflict(format!("已存在同名令牌：{name}")));
        }
        let note = match input.note.as_deref() {
            Some(raw) => validate_token_note(Some(raw)).map_err(TokenError::BadRequest)?,
            None => row.note.clone(),
        };
        let enabled = input.enabled.unwrap_or(row.enabled);
        if row.enabled && !enabled && !all.iter().any(|t| t.id != id && t.enabled) {
            return Err(TokenError::Conflict(
                "至少保留一个启用的 MCP 令牌，请先新建另一个令牌再停用此令牌".into(),
            ));
        }
        let expires_at = match input.expires_in_days {
            Some(days) => {
                token_expiry_from_days(Some(days), now).map_err(TokenError::BadRequest)?
            }
            None => row.expires_at.clone(),
        };
        let scopes = match input.scopes.as_deref() {
            Some(raw) => {
                crate::models::normalize_token_scopes(Some(raw)).map_err(TokenError::BadRequest)?
            }
            None => row.scopes.clone(),
        };
        let updated = self
            .db()
            .update_mcp_token(
                id,
                &name,
                note.as_deref(),
                enabled,
                expires_at.as_deref(),
                &scopes,
                &format_iso(now),
            )
            .map_err(|e| TokenError::Conflict(format!("更新令牌失败：{e}")))?;
        if !updated {
            return Err(TokenError::NotFound("令牌不存在".into()));
        }
        let grants = match input.grants.as_deref() {
            Some(raw) => {
                self.db()
                    .set_token_grants(id, raw)
                    .map_err(|e| TokenError::Internal(format!("更新令牌授权失败：{e}")))?;
                raw.to_vec()
            }
            None => self
                .db()
                .list_token_grants(id)
                .map_err(|e| TokenError::Internal(e.to_string()))?,
        };
        let mut fresh = row;
        fresh.name = name;
        fresh.note = note;
        fresh.enabled = enabled;
        fresh.expires_at = expires_at;
        fresh.scopes = scopes;
        fresh.updated_at = format_iso(now);
        let mut view = fresh.to_view(now);
        view.grants = grants;
        Ok(view)
    }

    /// Rotate a token's secret (old value stops working immediately).
    pub fn rotate_mcp_token(&self, id: &str) -> Result<(String, McpTokenView), TokenError> {
        self.ensure_tokens_editable()?;
        let row = self
            .db()
            .get_mcp_token(id)
            .map_err(|e| TokenError::Internal(e.to_string()))?
            .ok_or_else(|| TokenError::NotFound("令牌不存在".into()))?;
        let token = generate_token("smg_", 32);
        let hash = token_hash(&token);
        let hint = token_hint(&token);
        let now = Utc::now();
        let changed = self
            .db()
            .rotate_mcp_token_secret(id, &hash, &hint, &format_iso(now))
            .map_err(|e| TokenError::Conflict(format!("轮换令牌失败：{e}")))?;
        if !changed {
            return Err(TokenError::NotFound("令牌不存在".into()));
        }
        let mut fresh = row;
        fresh.token_hash = hash;
        fresh.hint = hint;
        fresh.updated_at = format_iso(now);
        Ok((token, fresh.to_view(now)))
    }

    pub fn delete_mcp_token(&self, id: &str) -> Result<McpTokenView, TokenError> {
        self.ensure_tokens_editable()?;
        let row = self
            .db()
            .get_mcp_token(id)
            .map_err(|e| TokenError::Internal(e.to_string()))?
            .ok_or_else(|| TokenError::NotFound("令牌不存在".into()))?;
        let all = self
            .db()
            .list_mcp_tokens()
            .map_err(|e| TokenError::Internal(e.to_string()))?;
        if row.enabled && !all.iter().any(|t| t.id != id && t.enabled) {
            return Err(TokenError::Conflict(
                "至少保留一个启用的 MCP 令牌，请先新建另一个令牌再删除此令牌".into(),
            ));
        }
        let deleted = self
            .db()
            .delete_mcp_token(id)
            .map_err(|e| TokenError::Internal(e.to_string()))?;
        if !deleted {
            return Err(TokenError::NotFound("令牌不存在".into()));
        }
        Ok(row.to_view(Utc::now()))
    }
}

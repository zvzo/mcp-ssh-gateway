//! Environment and SSH host persistence.

use crate::models::Environment;
use crate::models::PolicyTier;
use rusqlite::params;
use rusqlite::OptionalExtension;
use rusqlite::Row;

use super::{map_host_row, new_id, now_iso, Db, HostLookupError, HostRow, HOST_SELECT};

impl Db {
    // ------------------------------------------------------------------
    // Environments
    // ------------------------------------------------------------------

    fn map_environment(row: &Row<'_>) -> rusqlite::Result<Environment> {
        Ok(Environment {
            id: row.get(0)?,
            name: row.get(1)?,
            description: row.get(2)?,
            created_at: row.get(3)?,
            updated_at: row.get(4)?,
            host_count: row.get(5)?,
            datasource_count: row.get(6)?,
            policy_tier: PolicyTier::parse(&row.get::<_, String>(7)?).unwrap_or(PolicyTier::Strict),
        })
    }

    const ENV_SELECT: &'static str = r#"
SELECT e.id, e.name, e.description, e.created_at, e.updated_at,
       (SELECT COUNT(*) FROM hosts h WHERE h.environment_id = e.id) AS host_count,
       (SELECT COUNT(*) FROM db_datasources d WHERE d.environment_id = e.id) AS datasource_count,
       e.policy_tier
FROM environments e
"#;

    pub fn list_environments(&self) -> rusqlite::Result<Vec<Environment>> {
        let conn = self.conn.lock();
        let sql = format!("{} ORDER BY e.name COLLATE NOCASE ASC", Self::ENV_SELECT);
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], Self::map_environment)?;
        rows.collect()
    }

    pub fn get_environment(&self, id: &str) -> rusqlite::Result<Option<Environment>> {
        let conn = self.conn.lock();
        let sql = format!("{} WHERE e.id = ?1", Self::ENV_SELECT);
        conn.query_row(&sql, params![id], Self::map_environment)
            .optional()
    }

    pub fn create_environment(
        &self,
        name: &str,
        description: Option<&str>,
    ) -> rusqlite::Result<Environment> {
        self.create_environment_with_tier(name, description, PolicyTier::Strict)
    }

    pub fn create_environment_with_tier(
        &self,
        name: &str,
        description: Option<&str>,
        policy_tier: PolicyTier,
    ) -> rusqlite::Result<Environment> {
        let id = new_id();
        let now = now_iso();
        self.conn.lock().execute(
            "INSERT INTO environments (id, name, description, policy_tier, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![id, name, description, policy_tier.as_str(), now],
        )?;
        crate::policy::invalidate_cache();
        Ok(Environment {
            id,
            name: name.to_string(),
            description: description.map(str::to_string),
            policy_tier,
            created_at: now.clone(),
            updated_at: now,
            host_count: 0,
            datasource_count: 0,
        })
    }

    pub fn update_environment(
        &self,
        id: &str,
        name: &str,
        description: Option<&str>,
    ) -> rusqlite::Result<Option<Environment>> {
        let changed = self.conn.lock().execute(
            "UPDATE environments SET name = ?2, description = ?3, updated_at = ?4 WHERE id = ?1",
            params![id, name, description, now_iso()],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        crate::policy::invalidate_cache();
        self.get_environment(id)
    }

    pub fn update_environment_policy(
        &self,
        id: &str,
        policy_tier: PolicyTier,
    ) -> rusqlite::Result<Option<Environment>> {
        let changed = self.conn.lock().execute(
            "UPDATE environments SET policy_tier = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, policy_tier.as_str(), now_iso()],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        crate::policy::invalidate_cache();
        self.get_environment(id)
    }

    pub fn delete_environment(&self, id: &str) -> rusqlite::Result<bool> {
        let changed = self
            .conn
            .lock()
            .execute("DELETE FROM environments WHERE id = ?1", params![id])?;
        if changed > 0 {
            crate::policy::invalidate_cache();
        }
        Ok(changed > 0)
    }

    // ------------------------------------------------------------------
    // Hosts
    // ------------------------------------------------------------------

    pub fn list_hosts(&self) -> rusqlite::Result<Vec<HostRow>> {
        let conn = self.conn.lock();
        let sql = format!(
            "{} ORDER BY e.name COLLATE NOCASE ASC, h.name COLLATE NOCASE ASC",
            HOST_SELECT
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], map_host_row)?;
        rows.collect()
    }

    pub fn get_host_row(&self, id: &str) -> rusqlite::Result<Option<HostRow>> {
        let conn = self.conn.lock();
        let sql = format!("{} WHERE h.id = ?1", HOST_SELECT);
        conn.query_row(&sql, params![id], map_host_row).optional()
    }

    /// Resolve a host by ID, by `environment/host` shorthand, or by host name
    /// (optionally scoped by environment ID or name).
    pub fn find_host(
        &self,
        identifier: &str,
        environment: Option<&str>,
    ) -> Result<HostRow, HostLookupError> {
        let identifier = identifier.trim();
        if identifier.is_empty() {
            return Err(HostLookupError::NotFound("empty host identifier".into()));
        }
        let envs = self.list_environments().unwrap_or_default();
        let hosts = self.list_hosts().unwrap_or_default();
        let find_env = |name_or_id: &str| -> Option<Environment> {
            envs.iter()
                .find(|e| e.id == name_or_id || e.name.eq_ignore_ascii_case(name_or_id))
                .cloned()
        };

        let (target_env, target_ident) = match environment {
            Some(env_query) => {
                let env = find_env(env_query.trim()).ok_or_else(|| {
                    HostLookupError::NotFound(format!("environment '{env_query}'"))
                })?;
                (Some(env), identifier.to_string())
            }
            None => {
                if let Some((left, right)) = identifier.split_once('/') {
                    if let Some(env) = find_env(left) {
                        (Some(env), right.to_string())
                    } else {
                        (None, identifier.to_string())
                    }
                } else {
                    (None, identifier.to_string())
                }
            }
        };

        if let Some(env) = &target_env {
            let mut matches: Vec<HostRow> = hosts
                .into_iter()
                .filter(|h| h.environment_id == env.id)
                .filter(|h| h.id == target_ident || h.name.eq_ignore_ascii_case(&target_ident))
                .collect();
            // Prefer exact ID matches if both an ID and a name somehow match.
            if let Some(pos) = matches.iter().position(|h| h.id == target_ident) {
                let row = matches.swap_remove(pos);
                return Ok(row);
            }
            return match matches.len() {
                0 => Err(HostLookupError::NotFound(format!(
                    "{}/{}",
                    env.name, target_ident
                ))),
                1 => Ok(matches.remove(0)),
                _ => Err(HostLookupError::Ambiguous(target_ident, env.name.clone())),
            };
        }

        // No environment scope: an exact host ID always wins.
        if let Some(row) = hosts.iter().find(|h| h.id == identifier) {
            return Ok(row.clone());
        }
        let matches: Vec<HostRow> = hosts
            .into_iter()
            .filter(|h| h.name.eq_ignore_ascii_case(identifier))
            .collect();
        match matches.len() {
            0 => Err(HostLookupError::NotFound(identifier.to_string())),
            1 => Ok(matches.into_iter().next().unwrap()),
            _ => Err(HostLookupError::Ambiguous(
                identifier.to_string(),
                matches
                    .iter()
                    .map(|h| format!("{}/{}", h.environment_name, h.name))
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
        }
    }

    pub fn insert_host(&self, row: &HostRow) -> rusqlite::Result<()> {
        self.conn.lock().execute(
            r#"INSERT INTO hosts (
                id, environment_id, name, host, port, username, auth_type,
                password_enc, private_key_enc, passphrase_enc, host_key_policy,
                host_key_fingerprint, keepalive_interval_secs, keepalive_max_missed,
                connect_timeout_secs, max_sessions, auto_connect, enabled, description,
                created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)"#,
            params![
                row.id,
                row.environment_id,
                row.name,
                row.host,
                row.port,
                row.username,
                row.auth_type,
                row.password_enc,
                row.private_key_enc,
                row.passphrase_enc,
                row.host_key_policy,
                row.host_key_fingerprint,
                row.keepalive_interval_secs,
                row.keepalive_max_missed,
                row.connect_timeout_secs,
                row.max_sessions,
                row.auto_connect as i64,
                row.enabled as i64,
                row.description,
                row.created_at,
                row.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn update_host(&self, row: &HostRow) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            r#"UPDATE hosts SET
                environment_id = ?2, name = ?3, host = ?4, port = ?5, username = ?6,
                auth_type = ?7, password_enc = ?8, private_key_enc = ?9, passphrase_enc = ?10,
                host_key_policy = ?11, host_key_fingerprint = ?12, keepalive_interval_secs = ?13,
                keepalive_max_missed = ?14, connect_timeout_secs = ?15, max_sessions = ?16,
                auto_connect = ?17, enabled = ?18, description = ?19, updated_at = ?20
               WHERE id = ?1"#,
            params![
                row.id,
                row.environment_id,
                row.name,
                row.host,
                row.port,
                row.username,
                row.auth_type,
                row.password_enc,
                row.private_key_enc,
                row.passphrase_enc,
                row.host_key_policy,
                row.host_key_fingerprint,
                row.keepalive_interval_secs,
                row.keepalive_max_missed,
                row.connect_timeout_secs,
                row.max_sessions,
                row.auto_connect as i64,
                row.enabled as i64,
                row.description,
                row.updated_at,
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_host(&self, id: &str) -> rusqlite::Result<bool> {
        let changed = self
            .conn
            .lock()
            .execute("DELETE FROM hosts WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn set_host_fingerprint(&self, id: &str, fingerprint: &str) -> rusqlite::Result<bool> {
        let changed = self.conn.lock().execute(
            "UPDATE hosts SET host_key_fingerprint = ?2 WHERE id = ?1",
            params![id, fingerprint],
        )?;
        Ok(changed > 0)
    }
}

//! v0.2 Wave 2: operator administration views, session inventory & revocation,
//! and Passkey rename. Access changes reuse `update_operator_access`, which
//! enforces the strict "last active Admin" guard inside one transaction.

use crate::auth::{OperatorRecord, PasskeyRecord, random_id};
use crate::{Store, StoreError};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

/// Operator row enriched with credential/session counters for the admin console.
#[derive(Clone, Debug, Serialize)]
pub struct OperatorAdminView {
    #[serde(flatten)]
    pub operator: OperatorRecord,
    pub passkey_count: i64,
    pub active_session_count: i64,
    pub updated_at: i64,
}

/// Active (unrevoked, unexpired, current-revision) operator session.
/// The raw session token hash is never exposed; only an id prefix is listed.
#[derive(Clone, Debug, Serialize)]
pub struct SessionAdminView {
    pub session_id: String,
    pub session_id_prefix: String,
    pub operator_id: String,
    pub username: String,
    pub auth_method: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub step_up_active: bool,
}

/// Passkey metadata safe for listing (credential material is never returned).
#[derive(Clone, Debug, Serialize)]
pub struct PasskeyAdminView {
    pub credential_id_b64url: String,
    pub operator_id: String,
    pub label: String,
    pub created_at: i64,
}

pub fn validate_passkey_label(label: &str) -> Result<String, StoreError> {
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 80 {
        return Err(StoreError::InvalidInput(
            "passkey label must be 1..=80 characters".to_owned(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(StoreError::InvalidInput(
            "passkey label must not contain control characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn b64url_encode(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).map_or(0, |b| u32::from(*b));
        let b2 = chunk.get(2).map_or(0, |b| u32::from(*b));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(T[(n & 63) as usize] as char);
        }
    }
    out
}

impl Store {
    /// Lists all operators with passkey and active-session counts.
    pub fn list_operators_admin(&self, now: i64) -> Result<Vec<OperatorAdminView>, StoreError> {
        let operators = self.list_operators()?;
        let mut out = Vec::with_capacity(operators.len());
        for operator in operators {
            let passkey_count = self.count_passkeys(&operator.id)?;
            let active_session_count: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM operator_sessions s
                 JOIN operators o ON o.id = s.operator_id
                 WHERE s.operator_id = ?1 AND s.revoked_at IS NULL AND s.expires_at > ?2
                   AND s.operator_revision = o.revision",
                params![operator.id, now],
                |row| row.get(0),
            )?;
            let updated_at: i64 = self
                .conn
                .query_row(
                    "SELECT CASE WHEN updated_at > 0 THEN updated_at ELSE created_at END
                     FROM operators WHERE id = ?1",
                    params![operator.id],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or(operator.created_at);
            out.push(OperatorAdminView {
                operator,
                passkey_count,
                active_session_count,
                updated_at,
            });
        }
        Ok(out)
    }

    /// Enables or disables an operator, preserving role/capabilities/passkey policy.
    /// Refuses to disable the last enabled admin (`LastAdminProtected`).
    pub fn set_operator_enabled(
        &mut self,
        operator_id: &str,
        enabled: bool,
        now: i64,
    ) -> Result<OperatorRecord, StoreError> {
        let current = self.get_operator_by_id(operator_id)?;
        if current.enabled == enabled {
            return Ok(current);
        }
        self.update_operator_access(
            operator_id,
            current.access_level,
            current.capabilities,
            enabled,
            current.passkey_required,
            now,
        )
    }

    /// Updates role/capabilities, preserving enabled state and passkey policy.
    /// Refuses to demote the last enabled admin (`LastAdminProtected`).
    pub fn set_operator_role(
        &mut self,
        operator_id: &str,
        access_level: crate::OperatorLevel,
        capabilities: u32,
        now: i64,
    ) -> Result<OperatorRecord, StoreError> {
        let current = self.get_operator_by_id(operator_id)?;
        self.update_operator_access(
            operator_id,
            access_level,
            capabilities,
            current.enabled,
            current.passkey_required,
            now,
        )
    }

    /// Lists active sessions, optionally restricted to one operator.
    pub fn list_active_sessions(
        &self,
        operator_id: Option<&str>,
        now: i64,
    ) -> Result<Vec<SessionAdminView>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT s.id, s.operator_id, o.username, s.auth_method, s.created_at, s.expires_at,
                    s.step_up_until
             FROM operator_sessions s
             JOIN operators o ON o.id = s.operator_id
             WHERE s.revoked_at IS NULL AND s.expires_at > ?1
               AND s.operator_revision = o.revision AND o.enabled = 1
               AND (?2 IS NULL OR s.operator_id = ?2)
             ORDER BY s.created_at DESC, s.id ASC",
        )?;
        let rows = stmt.query_map(params![now, operator_id], |row| {
            let id: String = row.get(0)?;
            let step_up_until: i64 = row.get(6)?;
            Ok(SessionAdminView {
                session_id_prefix: id.chars().take(12).collect(),
                session_id: id,
                operator_id: row.get(1)?,
                username: row.get(2)?,
                auth_method: row.get(3)?,
                created_at: row.get(4)?,
                expires_at: row.get(5)?,
                step_up_active: step_up_until > now,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Looks up a session by full id or unique id prefix (>= 8 chars), active or not.
    pub fn find_session_owner(&self, id_or_prefix: &str) -> Result<(String, String), StoreError> {
        let key = id_or_prefix.trim();
        if key.len() < 8
            || key.len() > 64
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(StoreError::NotFound);
        }
        let exact: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT id, operator_id FROM operator_sessions WHERE id = ?1",
                params![key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some(found) = exact {
            return Ok(found);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT id, operator_id FROM operator_sessions WHERE substr(id, 1, length(?1)) = ?1 LIMIT 2")?;
        let rows = stmt.query_map(params![key], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut found = Vec::new();
        for row in rows {
            found.push(row?);
        }
        if found.len() == 1 {
            Ok(found.remove(0))
        } else {
            Err(StoreError::NotFound)
        }
    }

    /// Revokes a single session. Returns the owning operator id.
    pub fn revoke_session_by_id(
        &mut self,
        id_or_prefix: &str,
        now: i64,
    ) -> Result<(String, String), StoreError> {
        let (session_id, operator_id) = self.find_session_owner(id_or_prefix)?;
        let changed = self.conn.execute(
            "UPDATE operator_sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![now, session_id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok((session_id, operator_id))
    }

    /// Revokes every session of an operator by bumping the operator revision
    /// (session_revision invalidation) and marking sessions revoked.
    pub fn revoke_all_operator_sessions(
        &mut self,
        operator_id: &str,
        now: i64,
    ) -> Result<usize, StoreError> {
        let tx = self.conn.transaction()?;
        let bumped = tx.execute(
            "UPDATE operators SET revision = revision + 1, updated_at = ?1 WHERE id = ?2",
            params![now, operator_id],
        )?;
        if bumped == 0 {
            return Err(StoreError::NotFound);
        }
        let revoked = tx.execute(
            "UPDATE operator_sessions SET revoked_at = ?1
             WHERE operator_id = ?2 AND revoked_at IS NULL",
            params![now, operator_id],
        )?;
        tx.commit()?;
        Ok(revoked)
    }

    /// Lists Passkey metadata for an operator.
    pub fn list_passkeys_admin(
        &self,
        operator_id: &str,
    ) -> Result<Vec<PasskeyAdminView>, StoreError> {
        self.get_operator_by_id(operator_id)?;
        let keys: Vec<PasskeyRecord> = self.list_passkeys(operator_id)?;
        Ok(keys
            .into_iter()
            .map(|pk| PasskeyAdminView {
                credential_id_b64url: b64url_encode(&pk.credential_id),
                operator_id: pk.operator_id,
                label: pk.label,
                created_at: pk.created_at,
            })
            .collect())
    }

    /// Renames a Passkey owned by `operator_id`.
    pub fn rename_passkey(
        &self,
        operator_id: &str,
        credential_id: &[u8],
        label: &str,
    ) -> Result<PasskeyAdminView, StoreError> {
        let label = validate_passkey_label(label)?;
        let updated = self.conn.execute(
            "UPDATE operator_passkeys SET label = ?1 WHERE operator_id = ?2 AND id = ?3",
            params![label, operator_id, credential_id],
        )?;
        if updated == 0 {
            return Err(StoreError::NotFound);
        }
        let created_at: i64 = self.conn.query_row(
            "SELECT created_at FROM operator_passkeys WHERE operator_id = ?1 AND id = ?2",
            params![operator_id, credential_id],
            |row| row.get(0),
        )?;
        Ok(PasskeyAdminView {
            credential_id_b64url: b64url_encode(credential_id),
            operator_id: operator_id.to_owned(),
            label,
            created_at,
        })
    }
}

/// Generates a random operator id (exposed for tests/tools).
pub fn new_operator_id() -> String {
    random_id("op")
}

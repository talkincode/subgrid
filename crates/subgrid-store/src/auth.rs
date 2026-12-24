//! Operator authentication, Argon2id password hashing, session revision
//! invalidation, WebAuthn challenge & Passkey persistence, two-step review
//! confirmations, and structured audit trail.

use crate::{ALL_CAPABILITIES, OperatorAccess, OperatorLevel, Store, StoreError};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subgrid_core::crypto::encode_hex;
use subtle::ConstantTimeEq;

pub const MIN_PASSWORD_LEN: usize = 10;
pub const MAX_PASSWORD_LEN: usize = 256;
pub const DEFAULT_SESSION_TTL_SECS: i64 = 12 * 60 * 60;
pub const DEFAULT_CHALLENGE_TTL_SECS: i64 = 5 * 60;
pub const DEFAULT_REVIEW_TTL_SECS: i64 = 5 * 60;
pub const DEFAULT_STEP_UP_TTL_SECS: i64 = 5 * 60;

#[derive(Clone, Debug, Serialize)]
pub struct OperatorRecord {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub access_level: OperatorLevel,
    pub capabilities: u32,
    pub passkey_required: bool,
    pub enabled: bool,
    pub revision: i64,
    pub must_change_password: bool,
    pub created_at: i64,
}

impl OperatorRecord {
    pub fn access(&self) -> OperatorAccess {
        match self.access_level {
            OperatorLevel::Viewer => OperatorAccess::viewer(self.capabilities),
            OperatorLevel::Operator => OperatorAccess::operator(self.capabilities),
            OperatorLevel::Admin => OperatorAccess::admin(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct NewOperator {
    pub id: Option<String>,
    pub username: String,
    pub display_name: String,
    pub password: String,
    pub access_level: OperatorLevel,
    pub capabilities: u32,
    pub passkey_required: bool,
    pub must_change_password: bool,
}

#[derive(Clone, Debug)]
pub struct IssuedSession {
    pub session_id: String,
    pub raw_token: String,
    pub csrf_token: String,
    pub expires_at: i64,
    pub operator: OperatorRecord,
}

#[derive(Clone, Debug)]
pub struct ActiveSession {
    pub session_id: String,
    pub csrf_token: String,
    pub auth_method: String,
    pub step_up_until: i64,
    pub expires_at: i64,
    pub operator: OperatorRecord,
}

impl ActiveSession {
    pub fn has_fresh_step_up(&self, now: i64) -> bool {
        self.step_up_until > now
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengePurpose {
    PasskeyRegister,
    PasskeyLogin,
    PasskeyStepUp,
}

impl ChallengePurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PasskeyRegister => "passkey_register",
            Self::PasskeyLogin => "passkey_login",
            Self::PasskeyStepUp => "passkey_step_up",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "passkey_register" => Some(Self::PasskeyRegister),
            "passkey_login" => Some(Self::PasskeyLogin),
            "passkey_step_up" => Some(Self::PasskeyStepUp),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuthChallenge {
    pub id: String,
    pub purpose: ChallengePurpose,
    pub operator_id: Option<String>,
    pub session_id: Option<String>,
    pub challenge: [u8; 32],
    pub expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub credential_id: Vec<u8>,
    pub operator_id: String,
    pub label: String,
    pub material: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingReview {
    pub token: String,
    pub operator_id: String,
    pub session_id: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub summary: String,
    pub payload_json: String,
    pub expires_at: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditEvent {
    pub id: i64,
    pub actor_id: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub outcome: String,
    pub detail: String,
    pub created_at: i64,
}

pub fn random_bytes_32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn random_hex_32() -> String {
    encode_hex(&random_bytes_32())
}

pub fn random_id(prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}-{}", encode_hex(&bytes))
}

pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

pub fn hash_password(password: &str) -> Result<String, StoreError> {
    validate_password_policy(password)?;
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| StoreError::InvalidInput(format!("password hash failed: {e}")))?
        .to_string();
    Ok(hash)
}

pub fn verify_password(password: &str, encoded_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn validate_password_policy(password: &str) -> Result<(), StoreError> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(StoreError::InvalidInput(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(StoreError::InvalidInput(format!(
            "password must be at most {MAX_PASSWORD_LEN} characters"
        )));
    }
    Ok(())
}

pub fn validate_username(username: &str) -> Result<(), StoreError> {
    let bytes = username.as_bytes();
    if !(3..=64).contains(&bytes.len()) {
        return Err(StoreError::InvalidInput(
            "username must be 3..=64 characters".to_owned(),
        ));
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(StoreError::InvalidInput(
            "username must start with lowercase letter or digit".to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(StoreError::InvalidInput(
            "username contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

pub fn normalize_capabilities(level: OperatorLevel, capabilities: u32) -> Result<u32, StoreError> {
    if capabilities > ALL_CAPABILITIES {
        return Err(StoreError::InvalidInput(
            "capability mask exceeds allowed bits (0..=63)".to_owned(),
        ));
    }
    match level {
        OperatorLevel::Viewer => {
            if capabilities > 3 {
                return Err(StoreError::InvalidInput(
                    "viewer cannot hold write capability bits (only diagnostics=1, audit=2)"
                        .to_owned(),
                ));
            }
            Ok(capabilities)
        }
        OperatorLevel::Operator => Ok(capabilities),
        OperatorLevel::Admin => Ok(ALL_CAPABILITIES),
    }
}

fn map_operator_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OperatorRecord> {
    let level_str: String = row.get(3)?;
    let access_level = OperatorLevel::parse(&level_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown access_level: {level_str}"),
            )),
        )
    })?;
    let caps: i64 = row.get(4)?;
    Ok(OperatorRecord {
        id: row.get(0)?,
        username: row.get(1)?,
        display_name: row.get(2)?,
        access_level,
        capabilities: u32::try_from(caps).unwrap_or(0),
        passkey_required: row.get::<_, i64>(5)? != 0,
        enabled: row.get::<_, i64>(6)? != 0,
        revision: row.get(7)?,
        must_change_password: row.get::<_, i64>(8)? != 0,
        created_at: row.get(9)?,
    })
}

impl Store {
    pub fn count_operators(&self) -> Result<i64, StoreError> {
        self.conn
            .query_row("SELECT COUNT(*) FROM operators", [], |row| row.get(0))
            .map_err(StoreError::from)
    }

    pub fn create_operator(
        &mut self,
        input: NewOperator,
        now: i64,
    ) -> Result<OperatorRecord, StoreError> {
        validate_username(&input.username)?;
        let display_name = input.display_name.trim();
        if display_name.is_empty() || display_name.len() > 128 {
            return Err(StoreError::InvalidInput(
                "display_name must be 1..=128 characters".to_owned(),
            ));
        }
        let caps = normalize_capabilities(input.access_level, input.capabilities)?;
        let password_hash = hash_password(&input.password)?;
        let id = input.id.unwrap_or_else(|| random_id("op"));

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO operators
                (id, username, display_name, password_hash, access_level, capabilities,
                 passkey_required, enabled, revision, must_change_password, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, 1, ?8, ?9, ?9)",
            params![
                id,
                input.username,
                display_name,
                password_hash,
                input.access_level.as_str(),
                i64::from(caps),
                i64::from(input.passkey_required),
                i64::from(input.must_change_password),
                now,
            ],
        )?;
        tx.commit()?;

        self.get_operator_by_id(&id)
    }

    pub fn get_operator_by_id(&self, id: &str) -> Result<OperatorRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT id, username, display_name, access_level, capabilities,
                        passkey_required, enabled, revision, must_change_password, created_at
                 FROM operators WHERE id = ?1",
                params![id],
                map_operator_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn get_operator_by_username(&self, username: &str) -> Result<OperatorRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT id, username, display_name, access_level, capabilities,
                        passkey_required, enabled, revision, must_change_password, created_at
                 FROM operators WHERE username = ?1",
                params![username],
                map_operator_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn list_operators(&self) -> Result<Vec<OperatorRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, username, display_name, access_level, capabilities,
                    passkey_required, enabled, revision, must_change_password, created_at
             FROM operators ORDER BY created_at ASC, username ASC",
        )?;
        let rows = stmt.query_map([], map_operator_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Return the stored Argon2id password hash of an operator, for re-verifying the
    /// current password before sensitive self-service actions (e.g. passkey registration).
    /// Unlike [`Store::authenticate_password`] this does not apply login policy such as
    /// `passkey_required`; disabled operators are still rejected.
    pub fn operator_password_hash(&self, operator_id: &str) -> Result<String, StoreError> {
        let row: Option<(String, bool)> = self
            .conn
            .query_row(
                "SELECT password_hash, enabled FROM operators WHERE id = ?1",
                params![operator_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            Some((hash, true)) => Ok(hash),
            Some((_, false)) => Err(StoreError::OperatorDisabled),
            None => Err(StoreError::NotFound),
        }
    }

    /// Authenticate with username + password (Argon2id).
    /// Rejects disabled operators and operators with `passkey_required = 1`.
    pub fn authenticate_password(
        &self,
        username: &str,
        password: &str,
    ) -> Result<OperatorRecord, StoreError> {
        let row: Option<(OperatorRecord, String)> = self
            .conn
            .query_row(
                "SELECT id, username, display_name, access_level, capabilities,
                        passkey_required, enabled, revision, must_change_password, created_at,
                        password_hash
                 FROM operators WHERE username = ?1",
                params![username],
                |row| {
                    let rec = map_operator_row(row)?;
                    let hash: String = row.get(10)?;
                    Ok((rec, hash))
                },
            )
            .optional()?;

        let Some((rec, hash)) = row else {
            return Err(StoreError::InvalidCredentials);
        };
        if !rec.enabled {
            return Err(StoreError::OperatorDisabled);
        }
        if !verify_password(password, &hash) {
            return Err(StoreError::InvalidCredentials);
        }
        if rec.passkey_required {
            return Err(StoreError::PasskeyRequired);
        }
        Ok(rec)
    }

    /// Atomically update an operator's access level, capabilities, enabled flag,
    /// and passkey requirement. Bumps `revision` and revokes all active sessions
    /// for that operator. Refuses to disable or demote the last enabled admin,
    /// and refuses `passkey_required = true` if the operator has no enrolled passkey.
    pub fn update_operator_access(
        &mut self,
        operator_id: &str,
        access_level: OperatorLevel,
        capabilities: u32,
        enabled: bool,
        passkey_required: bool,
        now: i64,
    ) -> Result<OperatorRecord, StoreError> {
        let caps = normalize_capabilities(access_level, capabilities)?;
        let tx = self.conn.transaction()?;

        let current: OperatorRecord = tx
            .query_row(
                "SELECT id, username, display_name, access_level, capabilities,
                        passkey_required, enabled, revision, must_change_password, created_at
                 FROM operators WHERE id = ?1",
                params![operator_id],
                map_operator_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;

        // Guard against removing the last enabled admin.
        let was_active_admin = current.enabled && current.access_level == OperatorLevel::Admin;
        let will_be_active_admin = enabled && access_level == OperatorLevel::Admin;
        if was_active_admin && !will_be_active_admin {
            let other_admins: i64 = tx.query_row(
                "SELECT COUNT(*) FROM operators
                 WHERE access_level = 'admin' AND enabled = 1 AND id <> ?1",
                params![operator_id],
                |row| row.get(0),
            )?;
            if other_admins == 0 {
                return Err(StoreError::LastAdminProtected);
            }
        }

        if passkey_required {
            let pk_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM operator_passkeys WHERE operator_id = ?1",
                params![operator_id],
                |row| row.get(0),
            )?;
            if pk_count == 0 {
                return Err(StoreError::InvalidInput(
                    "cannot require passkey before enrolling at least one passkey".to_owned(),
                ));
            }
        }

        tx.execute(
            "UPDATE operators
             SET access_level = ?1,
                 capabilities = ?2,
                 enabled = ?3,
                 passkey_required = ?4,
                 revision = revision + 1,
                 updated_at = ?6
             WHERE id = ?5",
            params![
                access_level.as_str(),
                i64::from(caps),
                i64::from(enabled),
                i64::from(passkey_required),
                operator_id,
                now,
            ],
        )?;

        tx.execute(
            "UPDATE operator_sessions
             SET revoked_at = ?1
             WHERE operator_id = ?2 AND revoked_at IS NULL",
            params![now, operator_id],
        )?;

        tx.commit()?;
        self.get_operator_by_id(operator_id)
    }

    pub fn change_operator_password(
        &mut self,
        operator_id: &str,
        new_password: &str,
        clear_must_change: bool,
        now: i64,
    ) -> Result<OperatorRecord, StoreError> {
        let password_hash = hash_password(new_password)?;
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE operators
             SET password_hash = ?1,
                 must_change_password = CASE WHEN ?2 = 1 THEN 0 ELSE must_change_password END,
                 revision = revision + 1,
                 updated_at = ?4
             WHERE id = ?3",
            params![
                password_hash,
                i64::from(clear_must_change),
                operator_id,
                now
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        tx.execute(
            "UPDATE operator_sessions
             SET revoked_at = ?1
             WHERE operator_id = ?2 AND revoked_at IS NULL",
            params![now, operator_id],
        )?;
        tx.commit()?;
        self.get_operator_by_id(operator_id)
    }

    pub fn create_session(
        &self,
        operator: &OperatorRecord,
        auth_method: &str,
        ttl_secs: i64,
        now: i64,
    ) -> Result<IssuedSession, StoreError> {
        if !operator.enabled {
            return Err(StoreError::OperatorDisabled);
        }
        let session_id = random_id("sess");
        let raw_token = random_hex_32();
        let token_hash = sha256_bytes(raw_token.as_bytes());
        let csrf_token = random_hex_32();
        let expires_at = now + ttl_secs.max(60);
        let step_up_until = if auth_method == "passkey" {
            now + DEFAULT_STEP_UP_TTL_SECS
        } else {
            0
        };

        self.conn.execute(
            "INSERT INTO operator_sessions
                (id, token_hash, operator_id, operator_revision, csrf_token,
                 auth_method, step_up_until, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                session_id,
                &token_hash[..],
                operator.id,
                operator.revision,
                csrf_token,
                auth_method,
                step_up_until,
                expires_at,
                now,
            ],
        )?;

        Ok(IssuedSession {
            session_id,
            raw_token,
            csrf_token,
            expires_at,
            operator: operator.clone(),
        })
    }

    pub fn validate_session(&self, raw_token: &str, now: i64) -> Result<ActiveSession, StoreError> {
        if raw_token.len() != 64 {
            return Err(StoreError::InvalidSession);
        }
        let token_hash = sha256_bytes(raw_token.as_bytes());
        let row = self
            .conn
            .query_row(
                "SELECT s.id, s.operator_revision, s.csrf_token, s.auth_method,
                        s.step_up_until, s.expires_at, s.revoked_at,
                        o.id, o.username, o.display_name, o.access_level, o.capabilities,
                        o.passkey_required, o.enabled, o.revision, o.must_change_password, o.created_at
                 FROM operator_sessions s
                 JOIN operators o ON o.id = s.operator_id
                 WHERE s.token_hash = ?1",
                params![&token_hash[..]],
                |row| {
                    let level_str: String = row.get(10)?;
                    let access_level = OperatorLevel::parse(&level_str).unwrap_or(OperatorLevel::Viewer);
                    let caps: i64 = row.get(11)?;
                    let operator = OperatorRecord {
                        id: row.get(7)?,
                        username: row.get(8)?,
                        display_name: row.get(9)?,
                        access_level,
                        capabilities: u32::try_from(caps).unwrap_or(0),
                        passkey_required: row.get::<_, i64>(12)? != 0,
                        enabled: row.get::<_, i64>(13)? != 0,
                        revision: row.get(14)?,
                        must_change_password: row.get::<_, i64>(15)? != 0,
                        created_at: row.get(16)?,
                    };
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        operator,
                    ))
                },
            )
            .optional()?;

        let Some((
            session_id,
            session_rev,
            csrf_token,
            auth_method,
            step_up_until,
            expires_at,
            revoked_at,
            operator,
        )) = row
        else {
            return Err(StoreError::InvalidSession);
        };

        if revoked_at.is_some() {
            return Err(StoreError::InvalidSession);
        }
        if expires_at <= now {
            return Err(StoreError::SessionExpired);
        }
        if !operator.enabled {
            return Err(StoreError::OperatorDisabled);
        }
        if session_rev != operator.revision {
            return Err(StoreError::StaleSessionRevision);
        }

        Ok(ActiveSession {
            session_id,
            csrf_token,
            auth_method,
            step_up_until,
            expires_at,
            operator,
        })
    }

    pub fn revoke_session(&self, session_id: &str, now: i64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE operator_sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![now, session_id],
        )?;
        Ok(())
    }

    pub fn mark_session_step_up(&self, session_id: &str, until_ts: i64) -> Result<(), StoreError> {
        let updated = self.conn.execute(
            "UPDATE operator_sessions SET step_up_until = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![until_ts, session_id],
        )?;
        if updated == 0 {
            return Err(StoreError::InvalidSession);
        }
        Ok(())
    }

    pub fn create_auth_challenge(
        &self,
        purpose: ChallengePurpose,
        operator_id: Option<&str>,
        session_id: Option<&str>,
        ttl_secs: i64,
        now: i64,
    ) -> Result<AuthChallenge, StoreError> {
        let id = random_id("chg");
        let challenge = random_bytes_32();
        let expires_at = now + ttl_secs.max(30);
        self.conn.execute(
            "INSERT INTO auth_challenges
                (id, purpose, operator_id, session_id, challenge, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                purpose.as_str(),
                operator_id,
                session_id,
                &challenge[..],
                expires_at,
                now,
            ],
        )?;
        Ok(AuthChallenge {
            id,
            purpose,
            operator_id: operator_id.map(str::to_owned),
            session_id: session_id.map(str::to_owned),
            challenge,
            expires_at,
        })
    }

    /// Atomically validate and consume a single-use WebAuthn challenge.
    pub fn consume_auth_challenge(
        &mut self,
        challenge: &[u8],
        expected_purpose: ChallengePurpose,
        expected_session_id: Option<&str>,
        now: i64,
    ) -> Result<AuthChallenge, StoreError> {
        if challenge.len() != 32 {
            return Err(StoreError::ChallengeInvalid);
        }
        let tx = self.conn.transaction()?;
        let row = tx
            .query_row(
                "SELECT id, purpose, operator_id, session_id, expires_at, consumed_at
                 FROM auth_challenges WHERE challenge = ?1",
                params![challenge],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                    ))
                },
            )
            .optional()?;

        let Some((id, purpose_str, operator_id, session_id, expires_at, consumed_at)) = row else {
            return Err(StoreError::ChallengeInvalid);
        };
        if consumed_at.is_some() {
            return Err(StoreError::ChallengeInvalid);
        }
        if expires_at <= now {
            return Err(StoreError::ChallengeExpired);
        }
        let purpose = ChallengePurpose::parse(&purpose_str).ok_or(StoreError::ChallengeInvalid)?;
        if purpose != expected_purpose {
            return Err(StoreError::ChallengeInvalid);
        }
        if expected_session_id.is_some() && session_id.as_deref() != expected_session_id {
            return Err(StoreError::ChallengeInvalid);
        }

        let updated = tx.execute(
            "UPDATE auth_challenges SET consumed_at = ?1 WHERE id = ?2 AND consumed_at IS NULL",
            params![now, id],
        )?;
        if updated != 1 {
            return Err(StoreError::ChallengeInvalid);
        }
        tx.commit()?;

        let mut chg_arr = [0u8; 32];
        chg_arr.copy_from_slice(challenge);
        Ok(AuthChallenge {
            id,
            purpose,
            operator_id,
            session_id,
            challenge: chg_arr,
            expires_at,
        })
    }

    pub fn store_passkey(
        &self,
        credential_id: &[u8],
        operator_id: &str,
        label: &str,
        material: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let label = label.trim();
        if label.is_empty() || label.len() > 80 {
            return Err(StoreError::InvalidInput(
                "passkey label must be 1..=80 characters".to_owned(),
            ));
        }
        self.conn.execute(
            "INSERT INTO operator_passkeys (id, operator_id, label, material, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![credential_id, operator_id, label, material, now],
        )?;
        Ok(())
    }

    pub fn get_passkey(&self, credential_id: &[u8]) -> Result<PasskeyRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT id, operator_id, label, material, created_at
                 FROM operator_passkeys WHERE id = ?1",
                params![credential_id],
                |row| {
                    Ok(PasskeyRecord {
                        credential_id: row.get(0)?,
                        operator_id: row.get(1)?,
                        label: row.get(2)?,
                        material: row.get(3)?,
                        created_at: row.get(4)?,
                    })
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn list_passkeys(&self, operator_id: &str) -> Result<Vec<PasskeyRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, operator_id, label, material, created_at
             FROM operator_passkeys
             WHERE operator_id = ?1
             ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![operator_id], |row| {
            Ok(PasskeyRecord {
                credential_id: row.get(0)?,
                operator_id: row.get(1)?,
                label: row.get(2)?,
                material: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn count_passkeys(&self, operator_id: &str) -> Result<i64, StoreError> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM operator_passkeys WHERE operator_id = ?1",
                params![operator_id],
                |row| row.get(0),
            )
            .map_err(StoreError::from)
    }

    pub fn update_passkey_material(
        &self,
        credential_id: &[u8],
        material: &str,
    ) -> Result<(), StoreError> {
        let updated = self.conn.execute(
            "UPDATE operator_passkeys SET material = ?1 WHERE id = ?2",
            params![material, credential_id],
        )?;
        if updated == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn delete_passkey(
        &mut self,
        operator_id: &str,
        credential_id: &[u8],
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        let passkey_required: i64 = tx
            .query_row(
                "SELECT passkey_required FROM operators WHERE id = ?1",
                params![operator_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;

        if passkey_required != 0 {
            let remaining: i64 = tx.query_row(
                "SELECT COUNT(*) FROM operator_passkeys WHERE operator_id = ?1 AND id <> ?2",
                params![operator_id, credential_id],
                |row| row.get(0),
            )?;
            if remaining == 0 {
                return Err(StoreError::InvalidInput(
                    "cannot delete last passkey while passkey_required is enabled".to_owned(),
                ));
            }
        }

        let deleted = tx.execute(
            "DELETE FROM operator_passkeys WHERE operator_id = ?1 AND id = ?2",
            params![operator_id, credential_id],
        )?;
        if deleted == 0 {
            return Err(StoreError::NotFound);
        }
        tx.commit()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_pending_review(
        &self,
        operator_id: &str,
        session_id: &str,
        action: &str,
        target_type: &str,
        target_id: &str,
        summary: &str,
        payload_json: &str,
        ttl_secs: i64,
        now: i64,
    ) -> Result<PendingReview, StoreError> {
        let token = random_hex_32();
        let expires_at = now + ttl_secs.max(30);
        self.conn.execute(
            "INSERT INTO pending_reviews
                (token, operator_id, session_id, action, target_type, target_id,
                 summary, payload_json, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                token,
                operator_id,
                session_id,
                action,
                target_type,
                target_id,
                summary,
                payload_json,
                expires_at,
                now,
            ],
        )?;
        Ok(PendingReview {
            token,
            operator_id: operator_id.to_owned(),
            session_id: session_id.to_owned(),
            action: action.to_owned(),
            target_type: target_type.to_owned(),
            target_id: target_id.to_owned(),
            summary: summary.to_owned(),
            payload_json: payload_json.to_owned(),
            expires_at,
            created_at: now,
        })
    }

    pub fn consume_pending_review(
        &mut self,
        token: &str,
        operator_id: &str,
        session_id: &str,
        now: i64,
    ) -> Result<PendingReview, StoreError> {
        if token.len() != 64 {
            return Err(StoreError::ReviewInvalid);
        }
        let tx = self.conn.transaction()?;
        let row = tx
            .query_row(
                "SELECT token, operator_id, session_id, action, target_type, target_id,
                        summary, payload_json, expires_at, consumed_at, created_at
                 FROM pending_reviews WHERE token = ?1",
                params![token],
                |row| {
                    Ok((
                        PendingReview {
                            token: row.get(0)?,
                            operator_id: row.get(1)?,
                            session_id: row.get(2)?,
                            action: row.get(3)?,
                            target_type: row.get(4)?,
                            target_id: row.get(5)?,
                            summary: row.get(6)?,
                            payload_json: row.get(7)?,
                            expires_at: row.get(8)?,
                            created_at: row.get(10)?,
                        },
                        row.get::<_, Option<i64>>(9)?,
                    ))
                },
            )
            .optional()?;

        let Some((review, consumed_at)) = row else {
            return Err(StoreError::ReviewInvalid);
        };
        if consumed_at.is_some() {
            return Err(StoreError::ReviewInvalid);
        }
        if review.expires_at <= now {
            return Err(StoreError::ReviewExpired);
        }
        if review.operator_id != operator_id || review.session_id != session_id {
            return Err(StoreError::ReviewInvalid);
        }

        let updated = tx.execute(
            "UPDATE pending_reviews SET consumed_at = ?1 WHERE token = ?2 AND consumed_at IS NULL",
            params![now, token],
        )?;
        if updated != 1 {
            return Err(StoreError::ReviewInvalid);
        }
        tx.commit()?;
        Ok(review)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &self,
        actor_id: &str,
        action: &str,
        target_type: &str,
        target_id: &str,
        outcome: &str,
        detail: &str,
        now: i64,
    ) -> Result<i64, StoreError> {
        self.conn.execute(
            "INSERT INTO audit_events (actor_id, action, target_type, target_id, outcome, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![actor_id, action, target_type, target_id, outcome, detail, now],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_audit_events(
        &self,
        limit: usize,
        action_prefix: Option<&str>,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        let limit = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let mut out = Vec::new();
        if let Some(prefix) = action_prefix.filter(|s| !s.is_empty()) {
            let pattern = format!("{prefix}%");
            let mut stmt = self.conn.prepare(
                "SELECT id, actor_id, action, target_type, target_id, outcome, detail, created_at
                 FROM audit_events
                 WHERE action LIKE ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![pattern, limit], |row| {
                Ok(AuditEvent {
                    id: row.get(0)?,
                    actor_id: row.get(1)?,
                    action: row.get(2)?,
                    target_type: row.get(3)?,
                    target_id: row.get(4)?,
                    outcome: row.get(5)?,
                    detail: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, actor_id, action, target_type, target_id, outcome, detail, created_at
                 FROM audit_events
                 ORDER BY id DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit], |row| {
                Ok(AuditEvent {
                    id: row.get(0)?,
                    actor_id: row.get(1)?,
                    action: row.get(2)?,
                    target_type: row.get(3)?,
                    target_id: row.get(4)?,
                    outcome: row.get(5)?,
                    detail: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }
}

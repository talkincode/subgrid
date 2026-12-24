//! v0.2 Wave 2: operator & Passkey administration APIs and the bilingual
//! /console/operators management view.
//!
//! Authorization model:
//! - Managing other operators (create / enable / disable / role) is Admin-only,
//!   CSRF-protected, audited, and always goes through the existing two-step
//!   review flow (POST /api/v1/reviews/confirm), matching /api/v1/operators/review.
//! - Session and Passkey inventory: Admins may inspect/manage anyone; every
//!   operator may view, revoke, rename, and delete their own sessions/Passkeys.

use crate::console::{self, Locale};
use crate::http::{ApiError, AppState, LangQuery, require_admin, require_session, verify_csrf};
use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::json;
use subgrid_store::auth::{
    DEFAULT_REVIEW_TTL_SECS, NewOperator, OperatorRecord, normalize_capabilities,
    validate_password_policy, validate_username,
};
use subgrid_store::{OperatorLevel, StoreError};

fn is_admin(session_level: OperatorLevel) -> bool {
    session_level == OperatorLevel::Admin
}

fn audit_denied(state: &AppState, actor: &str, action: &str, target: &str, detail: &str) {
    let now = state.now();
    if let Ok(store) = state.store.lock() {
        let _ = store.record_audit(actor, action, "operator", target, "denied", detail, now);
    }
}

fn forbidden(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "forbidden", message)
}

fn lock_err() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        "store lock poisoned",
    )
}

/// GET /api/v1/operators — admin list with passkey/session counters.
pub(crate) async fn api_operators_list_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_admin(&state, &session, "operator.list")?;
    let now = state.now();
    let store = state.store.lock().map_err(|_| lock_err())?;
    let operators = store
        .list_operators_admin(now)
        .map_err(ApiError::from_store)?;
    Ok(Json(json!({ "operators": operators })).into_response())
}

#[derive(Deserialize)]
pub(crate) struct CreateOperatorReq {
    pub username: String,
    pub display_name: Option<String>,
    pub password: String,
    pub access_level: OperatorLevel,
    #[serde(default)]
    pub capabilities: u32,
    #[serde(default)]
    pub must_change_password: bool,
}

async fn stage_review(
    state: &AppState,
    session: &subgrid_store::auth::ActiveSession,
    action: &str,
    target_id: &str,
    summary: &str,
    payload: serde_json::Value,
) -> Result<Response, ApiError> {
    let payload_json = serde_json::to_string(&payload).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;
    let now = state.now();
    let store = state.store.lock().map_err(|_| lock_err())?;
    let review = store
        .create_pending_review(
            &session.operator.id,
            &session.session_id,
            action,
            "operator_admin",
            target_id,
            summary,
            &payload_json,
            DEFAULT_REVIEW_TTL_SECS,
            now,
        )
        .map_err(ApiError::from_store)?;
    let requires_passkey_step_up = store.count_passkeys(&session.operator.id).unwrap_or(0) > 0
        || session.operator.passkey_required;
    let _ = store.record_audit(
        &session.operator.id,
        "review.create",
        "operator",
        target_id,
        "ok",
        summary,
        now,
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "review_token": review.token,
            "action": review.action,
            "summary": review.summary,
            "requires_passkey_step_up": requires_passkey_step_up,
            "step_up_active": session.has_fresh_step_up(now),
            "expires_at": review.expires_at,
            "confirm_url": "/api/v1/reviews/confirm",
        })),
    )
        .into_response())
}

/// POST /api/v1/operators — stages a two-step review for operator creation.
pub(crate) async fn api_operators_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateOperatorReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_admin(&state, &session, "operator.create")?;
    validate_username(&req.username).map_err(ApiError::from_store)?;
    let display_name = req
        .display_name
        .clone()
        .unwrap_or_else(|| req.username.clone());
    if display_name.trim().is_empty() || display_name.len() > 128 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "display_name must be 1..=128 characters",
        ));
    }
    validate_password_policy(&req.password).map_err(ApiError::from_store)?;
    let caps =
        normalize_capabilities(req.access_level, req.capabilities).map_err(ApiError::from_store)?;
    {
        let store = state.store.lock().map_err(|_| lock_err())?;
        if store.get_operator_by_username(&req.username).is_ok() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "username already exists",
            ));
        }
    }
    let summary = format!(
        "Create operator {} ({}) with caps={caps}",
        req.username,
        req.access_level.as_str()
    );
    let payload = json!({
        "kind": "create",
        "username": req.username,
        "display_name": display_name,
        "password": req.password,
        "access_level": req.access_level,
        "capabilities": caps,
        "must_change_password": req.must_change_password,
    });
    stage_review(
        &state,
        &session,
        "operator.create",
        &req.username,
        &summary,
        payload,
    )
    .await
}

#[derive(Deserialize)]
pub(crate) struct StatusReq {
    pub enabled: bool,
}

/// POST /api/v1/operators/{id}/status — stages enable/disable via two-step review.
pub(crate) async fn api_operator_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<StatusReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_admin(&state, &session, "operator.set_status")?;
    let target = {
        let store = state.store.lock().map_err(|_| lock_err())?;
        store
            .get_operator_by_id(&id)
            .map_err(ApiError::from_store)?
    };
    if !req.enabled && target.enabled && target.access_level == OperatorLevel::Admin {
        let store = state.store.lock().map_err(|_| lock_err())?;
        let admins = store
            .list_operators()
            .map_err(ApiError::from_store)?
            .into_iter()
            .filter(|o| o.enabled && o.access_level == OperatorLevel::Admin)
            .count();
        if admins <= 1 {
            drop(store);
            audit_denied(
                &state,
                &session.operator.id,
                "operator.set_status",
                &id,
                "refused: last enabled admin cannot be disabled",
            );
            return Err(ApiError::from_store(StoreError::LastAdminProtected));
        }
    }
    let summary = format!(
        "{} operator {} ({})",
        if req.enabled { "Enable" } else { "Disable" },
        target.username,
        target.access_level.as_str()
    );
    let payload = json!({
        "kind": "status",
        "operator_id": target.id,
        "enabled": req.enabled,
    });
    stage_review(
        &state,
        &session,
        "operator.set_status",
        &target.id,
        &summary,
        payload,
    )
    .await
}

#[derive(Deserialize)]
pub(crate) struct RoleReq {
    pub access_level: OperatorLevel,
    #[serde(default)]
    pub capabilities: u32,
}

/// POST /api/v1/operators/{id}/role — stages role/capability change via review.
pub(crate) async fn api_operator_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<RoleReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_admin(&state, &session, "operator.set_role")?;
    let caps =
        normalize_capabilities(req.access_level, req.capabilities).map_err(ApiError::from_store)?;
    let target = {
        let store = state.store.lock().map_err(|_| lock_err())?;
        store
            .get_operator_by_id(&id)
            .map_err(ApiError::from_store)?
    };
    if target.enabled
        && target.access_level == OperatorLevel::Admin
        && req.access_level != OperatorLevel::Admin
    {
        let store = state.store.lock().map_err(|_| lock_err())?;
        let admins = store
            .list_operators()
            .map_err(ApiError::from_store)?
            .into_iter()
            .filter(|o| o.enabled && o.access_level == OperatorLevel::Admin)
            .count();
        if admins <= 1 {
            drop(store);
            audit_denied(
                &state,
                &session.operator.id,
                "operator.set_role",
                &id,
                "refused: last enabled admin cannot be demoted",
            );
            return Err(ApiError::from_store(StoreError::LastAdminProtected));
        }
    }
    let summary = format!(
        "Change role of {} from {} to {} (caps={caps})",
        target.username,
        target.access_level.as_str(),
        req.access_level.as_str()
    );
    let payload = json!({
        "kind": "role",
        "operator_id": target.id,
        "access_level": req.access_level,
        "capabilities": caps,
    });
    stage_review(
        &state,
        &session,
        "operator.set_role",
        &target.id,
        &summary,
        payload,
    )
    .await
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AdminMutation {
    Create {
        username: String,
        display_name: String,
        password: String,
        access_level: OperatorLevel,
        capabilities: u32,
        #[serde(default)]
        must_change_password: bool,
    },
    Status {
        operator_id: String,
        enabled: bool,
    },
    Role {
        operator_id: String,
        access_level: OperatorLevel,
        capabilities: u32,
    },
}

/// Executes a confirmed operator-admin review (target_type = "operator_admin").
pub(crate) async fn execute_operator_admin_review(
    state: &AppState,
    session: &subgrid_store::auth::ActiveSession,
    review: &subgrid_store::auth::PendingReview,
    now: i64,
) -> Result<Response, ApiError> {
    require_admin(state, session, "review.confirm")?;
    let mutation: AdminMutation = serde_json::from_str(&review.payload_json).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;
    let mut store = state.store.lock().map_err(|_| lock_err())?;
    let result: Result<OperatorRecord, StoreError> = match mutation {
        AdminMutation::Create {
            username,
            display_name,
            password,
            access_level,
            capabilities,
            must_change_password,
        } => store.create_operator(
            NewOperator {
                id: None,
                username,
                display_name,
                password,
                access_level,
                capabilities,
                passkey_required: false,
                must_change_password,
            },
            now,
        ),
        AdminMutation::Status {
            operator_id,
            enabled,
        } => store.set_operator_enabled(&operator_id, enabled, now),
        AdminMutation::Role {
            operator_id,
            access_level,
            capabilities,
        } => store.set_operator_role(&operator_id, access_level, capabilities, now),
    };
    match result {
        Ok(record) => {
            let _ = store.record_audit(
                &session.operator.id,
                &review.action,
                "operator",
                &record.id,
                "ok",
                &review.summary,
                now,
            );
            Ok(Json(json!({
                "ok": true,
                "action": review.action,
                "operator": record,
            }))
            .into_response())
        }
        Err(err) => {
            let outcome = if matches!(err, StoreError::LastAdminProtected) {
                "denied"
            } else {
                "failed"
            };
            let _ = store.record_audit(
                &session.operator.id,
                &review.action,
                "operator",
                &review.target_id,
                outcome,
                &err.to_string(),
                now,
            );
            Err(ApiError::from_store(err))
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct SessionsQuery {
    pub operator_id: Option<String>,
}

/// GET /api/v1/operators/sessions — admins see all (or filtered); others see own.
pub(crate) async fn api_sessions_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SessionsQuery>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    let admin = is_admin(session.operator.access_level);
    let filter: Option<String> = if admin {
        q.operator_id.filter(|s| !s.is_empty())
    } else {
        if let Some(requested) = q.operator_id.as_deref()
            && !requested.is_empty()
            && requested != session.operator.id
        {
            audit_denied(
                &state,
                &session.operator.id,
                "operator.sessions.list",
                requested,
                "non-admin requested another operator's sessions",
            );
            return Err(forbidden(
                "admin role required to view other operators' sessions",
            ));
        }
        Some(session.operator.id.clone())
    };
    let now = state.now();
    let store = state.store.lock().map_err(|_| lock_err())?;
    let sessions = store
        .list_active_sessions(filter.as_deref(), now)
        .map_err(ApiError::from_store)?;
    let sessions: Vec<serde_json::Value> = sessions
        .into_iter()
        .map(|s| {
            json!({
                "session_id": s.session_id,
                "session_id_prefix": s.session_id_prefix,
                "operator_id": s.operator_id,
                "username": s.username,
                "auth_method": s.auth_method,
                "created_at": s.created_at,
                "expires_at": s.expires_at,
                "step_up_active": s.step_up_active,
                "current": s.session_id == session.session_id,
            })
        })
        .collect();
    Ok(Json(json!({ "sessions": sessions })).into_response())
}

#[derive(Deserialize, Default)]
pub(crate) struct RevokeReq {
    /// When true, revoke every session of the session's operator (bumps revision).
    #[serde(default)]
    pub all: bool,
}

/// POST /api/v1/operators/sessions/{id}/revoke
pub(crate) async fn api_session_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<RevokeReq>>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let all = body.map(|Json(b)| b.all).unwrap_or(false);
    let now = state.now();
    let mut store = state.store.lock().map_err(|_| lock_err())?;
    let (session_id, owner) = store
        .find_session_owner(&id)
        .map_err(ApiError::from_store)?;
    if owner != session.operator.id && !is_admin(session.operator.access_level) {
        let _ = store.record_audit(
            &session.operator.id,
            "operator.session.revoke",
            "session",
            &session_id.chars().take(12).collect::<String>(),
            "denied",
            "non-admin attempted to revoke another operator's session",
            now,
        );
        return Err(forbidden(
            "admin role required to revoke another operator's session",
        ));
    }
    if all {
        let revoked = store
            .revoke_all_operator_sessions(&owner, now)
            .map_err(ApiError::from_store)?;
        let _ = store.record_audit(
            &session.operator.id,
            "operator.sessions.revoke_all",
            "operator",
            &owner,
            "ok",
            &format!("revoked {revoked} session(s); operator revision bumped"),
            now,
        );
        return Ok(Json(json!({
            "ok": true,
            "operator_id": owner,
            "revoked_count": revoked,
            "includes_current": owner == session.operator.id,
        }))
        .into_response());
    }
    let (session_id, owner) = store
        .revoke_session_by_id(&session_id, now)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "operator.session.revoke",
        "session",
        &session_id.chars().take(12).collect::<String>(),
        "ok",
        &format!("owner={owner}"),
        now,
    );
    Ok(Json(json!({
        "ok": true,
        "session_id": session_id,
        "operator_id": owner,
        "was_current": session_id == session.session_id,
    }))
    .into_response())
}

fn authorize_passkey_scope(
    state: &AppState,
    session: &subgrid_store::auth::ActiveSession,
    target: &str,
    action: &str,
) -> Result<(), ApiError> {
    if target == session.operator.id || is_admin(session.operator.access_level) {
        return Ok(());
    }
    audit_denied(
        state,
        &session.operator.id,
        action,
        target,
        "non-admin attempted to manage another operator's passkeys",
    );
    Err(forbidden(
        "admin role required to manage another operator's passkeys",
    ))
}

/// GET /api/v1/operators/{id}/passkeys
pub(crate) async fn api_operator_passkeys_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    let id = resolve_self(&session, &id);
    authorize_passkey_scope(&state, &session, &id, "operator.passkeys.list")?;
    let store = state.store.lock().map_err(|_| lock_err())?;
    let passkeys = store
        .list_passkeys_admin(&id)
        .map_err(ApiError::from_store)?;
    Ok(Json(json!({ "operator_id": id, "passkeys": passkeys })).into_response())
}

fn resolve_self(session: &subgrid_store::auth::ActiveSession, id: &str) -> String {
    if id == "me" || id == "self" {
        session.operator.id.clone()
    } else {
        id.to_owned()
    }
}

#[derive(Deserialize)]
pub(crate) struct RenameReq {
    pub label: String,
}

/// POST /api/v1/operators/{id}/passkeys/{cred_id}/rename
pub(crate) async fn api_operator_passkey_rename(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((id, cred_id_b64)): AxumPath<(String, String)>,
    Json(req): Json<RenameReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let id = resolve_self(&session, &id);
    authorize_passkey_scope(&state, &session, &id, "operator.passkey.rename")?;
    let cred_id = crate::webauthn::decode_b64url(&cred_id_b64, "credential_id")
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_input", e.to_string()))?;
    let now = state.now();
    let store = state.store.lock().map_err(|_| lock_err())?;
    let renamed = store
        .rename_passkey(&id, &cred_id, &req.label)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "operator.passkey.rename",
        "passkey",
        &cred_id_b64.chars().take(32).collect::<String>(),
        "ok",
        &format!("operator={id} label={}", renamed.label),
        now,
    );
    Ok(Json(json!({ "ok": true, "passkey": renamed })).into_response())
}

/// DELETE /api/v1/operators/{id}/passkeys/{cred_id}
pub(crate) async fn api_operator_passkey_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((id, cred_id_b64)): AxumPath<(String, String)>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let id = resolve_self(&session, &id);
    authorize_passkey_scope(&state, &session, &id, "operator.passkey.delete")?;
    let cred_id = crate::webauthn::decode_b64url(&cred_id_b64, "credential_id")
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_input", e.to_string()))?;
    let now = state.now();
    let mut store = state.store.lock().map_err(|_| lock_err())?;
    store
        .delete_passkey(&id, &cred_id)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "operator.passkey.delete",
        "passkey",
        &cred_id_b64.chars().take(32).collect::<String>(),
        "ok",
        &format!("operator={id}"),
        now,
    );
    Ok(Json(json!({ "ok": true })).into_response())
}

/// GET /console/operators — bilingual management view.
pub(crate) async fn console_operators_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LangQuery>,
) -> Response {
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to("/console/login").into_response();
    };
    let locale = Locale::parse(q.lang.as_deref(), &state.cfg.server.default_locale);
    let now = state.now();
    let admin = is_admin(session.operator.access_level);
    let Ok(store) = state.store.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let my_pks = store
        .list_passkeys(&session.operator.id)
        .unwrap_or_default();
    let operators = if admin {
        store.list_operators_admin(now).unwrap_or_default()
    } else {
        Vec::new()
    };
    let sessions = store
        .list_active_sessions(
            if admin {
                None
            } else {
                Some(session.operator.id.as_str())
            },
            now,
        )
        .unwrap_or_default();
    let mut passkeys = Vec::new();
    if admin {
        for op in &operators {
            passkeys.extend(
                store
                    .list_passkeys_admin(&op.operator.id)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|pk| (op.operator.username.clone(), pk)),
            );
        }
    } else {
        passkeys.extend(
            store
                .list_passkeys_admin(&session.operator.id)
                .unwrap_or_default()
                .into_iter()
                .map(|pk| (session.operator.username.clone(), pk)),
        );
    }
    drop(store);
    let key_status = if admin {
        crate::http_v02::collect_key_status(&state).ok()
    } else {
        None
    };
    Html(console::render_operators_admin(
        state.version,
        locale,
        &session.operator,
        &session.csrf_token,
        &session.session_id,
        &my_pks,
        &operators,
        &sessions,
        &passkeys,
        key_status.as_ref(),
        q.tab.as_deref(),
    ))
    .into_response()
}

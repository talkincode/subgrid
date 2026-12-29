//! Axum HTTP/HTTPS router for Subgrid M1: operator authentication (Argon2id +
//! WebAuthn Passkeys), session revision invalidation, CSRF protection, RBAC
//! capability guards, two-step review confirmation, audit trail, and SSR console.

use crate::config::AppConfig;
use crate::console::{self, Locale};
use crate::http_m2;
use crate::http_m3;
use crate::http_m4;
use crate::http_m5;
use crate::security::{RateLimiter, rate_limit_middleware, security_headers_middleware};
use crate::webauthn::{self, StoredPasskeyMaterial};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{Arc, Mutex};
use subgrid_core::crypto::MasterKey;
use subgrid_core::signing::HubSigningKey;
use subgrid_store::auth::{
    ActiveSession, ChallengePurpose, DEFAULT_CHALLENGE_TTL_SECS, DEFAULT_REVIEW_TTL_SECS,
    DEFAULT_STEP_UP_TTL_SECS, NewOperator, OperatorRecord, constant_time_eq_str,
    normalize_capabilities, validate_password_policy, validate_username,
};
use subgrid_store::{OperatorCapability, OperatorLevel, Store, StoreError, now_unix};

pub const SESSION_COOKIE_NAME: &str = "subgrid_session";

pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

#[derive(Clone)]
pub struct AppState {
    pub cfg: AppConfig,
    pub store: Arc<Mutex<Store>>,
    pub master_key: MasterKey,
    pub signing_key: HubSigningKey,
    /// Previous signing key (rollover overlap); only its public half is published.
    pub previous_signing_key: Option<HubSigningKey>,
    pub version: &'static str,
    pub clock: ClockFn,
    pub rate_limiter: RateLimiter,
    pub background_stats: Arc<crate::scheduler::BackgroundStats>,
    /// Optional static bearer token accepted by `GET /metrics` from non-loopback scrapers.
    pub metrics_bearer_token: Option<Arc<String>>,
    /// Webhook alert dispatcher (v0.2 Wave 4); unconfigured dispatchers are no-ops.
    pub alerts: Arc<crate::alerts::AlertDispatcher>,
    /// Optional SHA-256 hex fingerprint of the console TLS leaf certificate (for SubLink QR pinning).
    pub tls_cert_sha256: Option<String>,
    /// In-memory RFC 8628 Operator Device Flow requests for SubLink Console authorization.
    pub operator_device_flows: Arc<Mutex<crate::http_sublink::OperatorDeviceFlowStore>>,
    #[cfg(test)]
    pub probe_loopback_target_for_tests: bool,
}

impl AppState {
    #[allow(dead_code)]
    pub fn new(cfg: AppConfig, store: Store, version: &'static str) -> Self {
        Self::with_keys(
            cfg,
            store,
            MasterKey::generate(),
            HubSigningKey::generate(),
            version,
        )
    }

    #[allow(dead_code)]
    pub fn with_master_key(
        cfg: AppConfig,
        store: Store,
        master_key: MasterKey,
        version: &'static str,
    ) -> Self {
        Self::with_keys(cfg, store, master_key, HubSigningKey::generate(), version)
    }

    pub fn with_keys(
        cfg: AppConfig,
        store: Store,
        master_key: MasterKey,
        signing_key: HubSigningKey,
        version: &'static str,
    ) -> Self {
        let mut state = Self {
            cfg,
            store: Arc::new(Mutex::new(store)),
            master_key,
            signing_key,
            previous_signing_key: None,
            version,
            clock: Arc::new(now_unix),
            rate_limiter: RateLimiter::default_limiter(),
            background_stats: Arc::new(crate::scheduler::BackgroundStats::default()),
            metrics_bearer_token: None,
            alerts: Arc::new(crate::alerts::AlertDispatcher::default()),
            tls_cert_sha256: None,
            operator_device_flows: Arc::new(Mutex::new(
                crate::http_sublink::OperatorDeviceFlowStore::default(),
            )),
            #[cfg(test)]
            probe_loopback_target_for_tests: false,
        };
        state.alerts = Arc::new(crate::alerts::AlertDispatcher::from_config(
            &state.cfg.server,
            None,
        ));
        state
    }

    #[cfg(test)]
    pub fn with_clock(cfg: AppConfig, store: Store, version: &'static str, clock: ClockFn) -> Self {
        let mut state = Self {
            cfg,
            store: Arc::new(Mutex::new(store)),
            master_key: MasterKey::generate(),
            signing_key: HubSigningKey::generate(),
            previous_signing_key: None,
            version,
            clock,
            rate_limiter: RateLimiter::default_limiter(),
            background_stats: Arc::new(crate::scheduler::BackgroundStats::default()),
            metrics_bearer_token: None,
            alerts: Arc::new(crate::alerts::AlertDispatcher::default()),
            tls_cert_sha256: None,
            operator_device_flows: Arc::new(Mutex::new(
                crate::http_sublink::OperatorDeviceFlowStore::default(),
            )),
            #[cfg(test)]
            probe_loopback_target_for_tests: false,
        };
        state.alerts = Arc::new(crate::alerts::AlertDispatcher::from_config(
            &state.cfg.server,
            None,
        ));
        state
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(crate::http_v02::metrics))
        .route("/api/v1/keys/status", get(crate::http_v02::api_keys_status))
        .route("/", get(root_redirect))
        .route("/console/login", get(console_login))
        .route("/console", get(console_overview))
        .route("/console/", get(console_overview))
        .route("/console/nodes", get(http_m2::console_nodes))
        .route("/console/hub", get(http_m2::console_hub))
        .route("/console/applications", get(http_m3::console_applications))
        .route("/console/onboarding", get(http_m3::console_onboarding))
        .route("/api/v1/service-enrollment", get(crate::enrollment::list))
        .route(
            "/api/v1/service-enrollment/review",
            post(crate::enrollment::review),
        )
        .route(
            "/console/sublink",
            get(crate::http_sublink::console_sublink),
        )
        .route(
            "/console/sublink/qr",
            post(crate::http_sublink::console_sublink_generate_qr),
        )
        .route(
            "/console/sublink/device/{user_code}/approve",
            post(crate::http_sublink::console_sublink_device_approve),
        )
        .route(
            "/console/sublink/device/{user_code}/deny",
            post(crate::http_sublink::console_sublink_device_deny),
        )
        .route("/console/security", get(crate::posture::page))
        .route("/api/v1/security", get(crate::posture::api))
        .route("/console/diagnostics", get(http_m4::console_diagnostics))
        .route(
            "/console/topology",
            get(crate::http_wave4::console_topology),
        )
        .route(
            "/console/diagnostics/alerts/test",
            post(crate::http_wave4::console_alerts_test),
        )
        .route("/api/v1/topology", get(crate::http_wave4::api_topology))
        .route(
            "/api/v1/alerts/test",
            post(crate::http_wave4::api_alerts_test),
        )
        .route("/console/cluster", get(http_m5::console_cluster))
        .route(
            "/console/operators",
            get(crate::http_operators::console_operators_admin),
        )
        .route(
            "/console/audit",
            get(crate::http_v02::console_audit_browser),
        )
        .route("/console/assets/{*path}", get(console_asset))
        // Auth API
        .route("/api/v1/auth/login", post(api_login))
        .route("/api/v1/auth/logout", post(api_logout))
        .route("/api/v1/auth/me", get(api_me))
        .route("/api/v1/auth/password", post(api_change_password))
        .route(
            "/api/v1/auth/passkey/login/start",
            post(api_passkey_login_start),
        )
        .route(
            "/api/v1/auth/passkey/login/finish",
            post(api_passkey_login_finish),
        )
        .route(
            "/api/v1/auth/passkey/register/start",
            post(api_passkey_register_start),
        )
        .route(
            "/api/v1/auth/passkey/register/finish",
            post(api_passkey_register_finish),
        )
        .route("/api/v1/auth/passkey/{cred_id}", delete(api_passkey_delete))
        .route("/api/v1/auth/step-up/start", post(api_step_up_start))
        .route("/api/v1/auth/step-up/finish", post(api_step_up_finish))
        .route("/api/v1/auth/step-up/password", post(api_step_up_password))
        // SubLink Operator Device Flow (RFC 8628) & Encrypted Spoke QR Bundle
        .route(
            "/api/v1/auth/device/start",
            post(crate::http_sublink::api_auth_device_start),
        )
        .route(
            "/api/v1/auth/device/poll",
            post(crate::http_sublink::api_auth_device_poll),
        )
        .route(
            "/api/v1/auth/device/requests",
            get(crate::http_sublink::api_auth_device_list),
        )
        .route(
            "/api/v1/auth/device/{user_code}/approve",
            post(crate::http_sublink::api_auth_device_approve),
        )
        .route(
            "/api/v1/auth/device/{user_code}/deny",
            post(crate::http_sublink::api_auth_device_deny),
        )
        .route(
            "/api/v1/nodes/{id}/sublink-bundle",
            post(crate::http_sublink::api_node_sublink_bundle),
        )
        // RBAC & Admin API
        .route("/api/v1/diagnostics/summary", get(api_diagnostics_summary))
        .route("/api/v1/audit", get(crate::http_v02::api_audit_query))
        .route(
            "/api/v1/operators",
            get(crate::http_operators::api_operators_list_admin)
                .post(crate::http_operators::api_operators_create),
        )
        .route(
            "/api/v1/operators/sessions",
            get(crate::http_operators::api_sessions_list),
        )
        .route(
            "/api/v1/operators/sessions/{id}/revoke",
            post(crate::http_operators::api_session_revoke),
        )
        .route(
            "/api/v1/operators/{id}/status",
            post(crate::http_operators::api_operator_status),
        )
        .route(
            "/api/v1/operators/{id}/role",
            post(crate::http_operators::api_operator_role),
        )
        .route(
            "/api/v1/operators/{id}/passkeys",
            get(crate::http_operators::api_operator_passkeys_list),
        )
        .route(
            "/api/v1/operators/{id}/passkeys/{cred_id}/rename",
            post(crate::http_operators::api_operator_passkey_rename),
        )
        .route(
            "/api/v1/operators/{id}/passkeys/{cred_id}",
            delete(crate::http_operators::api_operator_passkey_delete),
        )
        .route("/api/v1/operators/review", post(api_operators_review))
        .route("/api/v1/reviews/confirm", post(api_reviews_confirm))
        // M2 Nodes, LAN Groups, Atomic Hub Reload & Offline Bundles
        .route(
            "/api/v1/nodes",
            get(http_m2::api_nodes_list).post(http_m2::api_nodes_create),
        )
        .route("/api/v1/nodes/{id}/management", get(crate::guard::download))
        .route("/api/v1/nodes/review", post(http_m2::api_nodes_review))
        .route(
            "/api/v1/nodes/{id}",
            get(http_m2::api_nodes_get)
                .patch(http_m2::api_nodes_update)
                .delete(http_m2::api_nodes_delete),
        )
        .route(
            "/api/v1/nodes/{id}/bundles",
            post(http_m2::api_bundles_create),
        )
        .route(
            "/api/v1/lan-groups",
            get(http_m2::api_lan_groups_list).post(http_m2::api_lan_groups_create),
        )
        .route(
            "/api/v1/lan-groups/{id}",
            patch(http_m2::api_lan_groups_update).delete(http_m2::api_lan_groups_delete),
        )
        .route(
            "/api/v1/hub/reload/status",
            get(http_m2::api_hub_reload_status),
        )
        .route("/api/v1/hub/reload", post(http_m2::api_hub_reload))
        .route(
            "/api/v1/hub/reload/review",
            post(http_m2::api_hub_reload_review),
        )
        .route("/api/v1/bundles", get(http_m2::api_bundles_list))
        .route(
            "/api/v1/bundles/download/{token}",
            get(http_m2::api_bundles_download),
        )
        // M3 RFC 8628 Device Flow, Scoped Pre-Auth Tokens & Ed25519 Signed Sync
        .route(
            "/api/v1/device-flow/start",
            post(http_m3::api_device_flow_start),
        )
        .route(
            "/api/v1/device-flow/poll",
            post(http_m3::api_device_flow_poll),
        )
        .route(
            "/api/v1/device-flow/requests",
            get(http_m3::api_device_flow_list),
        )
        .route(
            "/api/v1/device-flow/requests/{user_code}/approve",
            post(http_m3::api_device_flow_approve),
        )
        .route(
            "/api/v1/device-flow/requests/{user_code}/deny",
            post(http_m3::api_device_flow_deny),
        )
        .route(
            "/api/v1/enrollment-tokens",
            get(http_m3::api_enrollment_tokens_list).post(http_m3::api_enrollment_tokens_create),
        )
        .route(
            "/api/v1/enrollment-tokens/{id}/revoke",
            post(http_m3::api_enrollment_tokens_revoke),
        )
        .route("/api/v1/enroll", post(http_m3::api_preauth_enroll))
        .route("/api/v1/sync/public-key", get(http_m3::api_sync_public_key))
        .route("/api/v1/sync/config", get(http_m3::api_sync_config))
        // M4 Passive & Active Diagnostics
        .route(
            "/api/v1/diagnostics/overview",
            get(http_m4::api_diagnostics_overview),
        )
        .route(
            "/api/v1/diagnostics/nodes/{id}",
            get(http_m4::api_diagnostics_node_detail),
        )
        .route(
            "/api/v1/diagnostics/poll",
            post(http_m4::api_diagnostics_poll),
        )
        .route(
            "/api/v1/diagnostics/nodes/{id}/probe",
            post(http_m4::api_diagnostics_node_probe),
        )
        // M5 Cluster & Backup API
        .route(
            "/api/v1/cluster/hubs",
            get(http_m5::api_cluster_hubs_list).post(http_m5::api_cluster_hubs_register),
        )
        .route(
            "/api/v1/cluster/hubs/{id}",
            delete(http_m5::api_cluster_hubs_delete),
        )
        .route(
            "/api/v1/cluster/epoch/bump",
            post(http_m5::api_cluster_epoch_bump),
        )
        .route(
            "/api/v1/cluster/agent/sync",
            get(http_m5::api_cluster_agent_sync),
        )
        .route(
            "/api/v1/cluster/agent/heartbeat",
            post(http_m5::api_cluster_agent_heartbeat),
        )
        .route(
            "/api/v1/backups",
            get(http_m5::api_backups_list).post(http_m5::api_backups_create),
        )
        .route("/api/v1/backups/verify", post(http_m5::api_backups_verify))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .with_state(state)
}

#[derive(Debug)]
pub(crate) struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    pub(crate) fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub(crate) fn from_store(err: StoreError) -> Self {
        match err {
            StoreError::InvalidInput(msg) => {
                Self::new(StatusCode::BAD_REQUEST, "invalid_input", msg)
            }
            StoreError::NotFound => {
                Self::new(StatusCode::NOT_FOUND, "not_found", "record not found")
            }
            StoreError::InvalidCredentials => Self::new(
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "invalid username or password",
            ),
            StoreError::OperatorDisabled => Self::new(
                StatusCode::FORBIDDEN,
                "operator_disabled",
                "operator account is disabled",
            ),
            StoreError::PasskeyRequired => Self::new(
                StatusCode::FORBIDDEN,
                "passkey_required",
                "passkey login is required",
            ),
            StoreError::InvalidSession => Self::new(
                StatusCode::UNAUTHORIZED,
                "invalid_session",
                "authentication required",
            ),
            StoreError::SessionExpired => Self::new(
                StatusCode::UNAUTHORIZED,
                "session_expired",
                "session expired",
            ),
            StoreError::StaleSessionRevision => Self::new(
                StatusCode::UNAUTHORIZED,
                "stale_session_revision",
                "session invalidated due to operator access change",
            ),
            StoreError::ChallengeInvalid => Self::new(
                StatusCode::BAD_REQUEST,
                "challenge_invalid",
                "invalid or replayed challenge",
            ),
            StoreError::ChallengeExpired => Self::new(
                StatusCode::BAD_REQUEST,
                "challenge_expired",
                "challenge expired",
            ),
            StoreError::ReviewInvalid => Self::new(
                StatusCode::BAD_REQUEST,
                "review_invalid",
                "invalid or already used review token",
            ),
            StoreError::ReviewExpired => Self::new(
                StatusCode::BAD_REQUEST,
                "review_expired",
                "review confirmation expired",
            ),
            StoreError::LastAdminProtected => Self::new(
                StatusCode::CONFLICT,
                "last_admin_protected",
                "cannot disable or demote the last enabled admin",
            ),
            StoreError::Conflict(msg) => Self::new(StatusCode::CONFLICT, "conflict", msg),
            StoreError::BundleExpired => Self::new(
                StatusCode::GONE,
                "bundle_expired",
                "offline bundle token has expired",
            ),
            StoreError::BundleConsumed => Self::new(
                StatusCode::GONE,
                "bundle_consumed",
                "offline bundle token has already been consumed",
            ),
            StoreError::DeviceFlowPending => Self::new(
                StatusCode::BAD_REQUEST,
                "authorization_pending",
                "device authorization is still pending",
            ),
            StoreError::DeviceFlowExpired => Self::new(
                StatusCode::BAD_REQUEST,
                "expired_token",
                "device authorization request has expired",
            ),
            StoreError::DeviceFlowDenied => Self::new(
                StatusCode::FORBIDDEN,
                "access_denied",
                "device authorization request was denied",
            ),
            StoreError::DeviceFlowConsumed => Self::new(
                StatusCode::GONE,
                "device_flow_consumed",
                "device authorization code has already been consumed",
            ),
            StoreError::TokenInvalid => Self::new(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "invalid authentication token",
            ),
            StoreError::TokenRevoked => Self::new(
                StatusCode::UNAUTHORIZED,
                "token_revoked",
                "token has been revoked",
            ),
            StoreError::TokenExpired => Self::new(
                StatusCode::UNAUTHORIZED,
                "token_expired",
                "token has expired",
            ),
            StoreError::TokenExhausted => Self::new(
                StatusCode::FORBIDDEN,
                "token_exhausted",
                "enrollment token has reached its maximum uses",
            ),
            StoreError::TokenScopeMismatch(msg) => {
                Self::new(StatusCode::FORBIDDEN, "token_scope_mismatch", msg)
            }
            StoreError::NodeDisabled => Self::new(
                StatusCode::FORBIDDEN,
                "node_disabled",
                "node is disabled or suspended",
            ),
            StoreError::Sql(e) => {
                let msg = e.to_string();
                if msg.contains("UNIQUE constraint failed") {
                    Self::new(StatusCode::CONFLICT, "conflict", "duplicate record")
                } else {
                    Self::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "database error",
                    )
                }
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({ "error": self.message, "code": self.code })),
        )
            .into_response()
    }
}

fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    let cookie_hdr = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_hdr.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
            && !val.is_empty()
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn session_cookie_header(token: &str, max_age: i64, secure: bool) -> HeaderValue {
    let secure_attr = if secure { "; Secure" } else { "" };
    let val = format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure_attr}"
    );
    HeaderValue::from_str(&val).unwrap_or_else(|_| {
        HeaderValue::from_static("subgrid_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    })
}

fn clear_cookie_header(secure: bool) -> HeaderValue {
    if secure {
        HeaderValue::from_static(
            "subgrid_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure",
        )
    } else {
        HeaderValue::from_static("subgrid_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    }
}

pub(crate) fn require_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<ActiveSession, ApiError> {
    let Some(token) = extract_session_token(headers) else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "authentication required",
        ));
    };
    let now = state.now();
    let store = state.store.lock().expect("store lock");
    store
        .validate_session(&token, now)
        .map_err(ApiError::from_store)
}

pub(crate) fn verify_csrf(
    state: &AppState,
    session: &ActiveSession,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let provided = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !constant_time_eq_str(provided, &session.csrf_token) {
        let now = state.now();
        let store = state.store.lock().expect("store lock");
        let _ = store.record_audit(
            &session.operator.id,
            "auth.csrf_denied",
            "session",
            &session.session_id,
            "denied",
            "missing or mismatched X-CSRF-Token",
            now,
        );
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "csrf_mismatch",
            "missing or invalid CSRF token",
        ));
    }
    Ok(())
}

pub(crate) fn require_capability(
    state: &AppState,
    session: &ActiveSession,
    cap: OperatorCapability,
    action: &str,
) -> Result<(), ApiError> {
    if session.operator.access().allows(cap) {
        return Ok(());
    }
    let now = state.now();
    let store = state.store.lock().expect("store lock");
    let _ = store.record_audit(
        &session.operator.id,
        "auth.denied",
        "capability",
        action,
        "denied",
        &format!(
            "role={} caps={} lacks {:?}",
            session.operator.access_level.as_str(),
            session.operator.capabilities,
            cap
        ),
        now,
    );
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "forbidden",
        "insufficient operator capability",
    ))
}

pub(crate) fn extract_locale(state: &AppState, lang: Option<&str>) -> Locale {
    Locale::parse(lang, &state.cfg.server.default_locale)
}

pub(crate) fn require_step_up_if_enrolled(
    store: &Store,
    session: &ActiveSession,
    action: &str,
    target_id: &str,
    now: i64,
) -> Result<(), ApiError> {
    let needs_step_up = store
        .count_passkeys(&session.operator.id)
        .map_err(ApiError::from_store)?
        > 0
        || session.operator.passkey_required;
    if needs_step_up && !session.has_fresh_step_up(now) {
        let _ = store.record_audit(
            &session.operator.id,
            action,
            "step_up",
            &target_id.chars().take(32).collect::<String>(),
            "denied",
            "fresh passkey step-up required",
            now,
        );
        return Err(ApiError::new(
            StatusCode::PRECONDITION_REQUIRED,
            "step_up_required",
            "fresh passkey step-up verification is required before confirming this action",
        ));
    }
    Ok(())
}

pub(crate) fn require_admin(
    state: &AppState,
    session: &ActiveSession,
    action: &str,
) -> Result<(), ApiError> {
    if session.operator.access_level == OperatorLevel::Admin {
        return Ok(());
    }
    let now = state.now();
    let store = state.store.lock().expect("store lock");
    let _ = store.record_audit(
        &session.operator.id,
        "auth.denied",
        "admin_action",
        action,
        "denied",
        &format!(
            "role={} is not admin",
            session.operator.access_level.as_str()
        ),
        now,
    );
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "forbidden",
        "admin role required",
    ))
}

// ---------------------------------------------------------------------------
// Public & SSR routes
// ---------------------------------------------------------------------------

async fn healthz(State(state): State<AppState>) -> impl IntoResponse {
    let schema = state
        .store
        .lock()
        .expect("store lock")
        .schema_version()
        .unwrap_or(0);
    Json(json!({
        "ok": true,
        "version": state.version,
        "schema": schema,
        "tls": state.cfg.server.tls_enabled(),
    }))
}

async fn root_redirect() -> Redirect {
    Redirect::to("/console/")
}

async fn console_asset(AxumPath(path): AxumPath<String>) -> Response {
    match path.as_str() {
        "console.css" => (
            [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
            console::CSS,
        )
            .into_response(),
        "console.js" => (
            [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
            console::JS,
        )
            .into_response(),
        "logo.svg" => {
            ([(header::CONTENT_TYPE, "image/svg+xml")], console::LOGO_SVG).into_response()
        }
        "favicon.svg" => (
            [(header::CONTENT_TYPE, "image/svg+xml")],
            console::FAVICON_SVG,
        )
            .into_response(),
        _ => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct LangQuery {
    pub(crate) lang: Option<String>,
    pub(crate) tab: Option<String>,
}

async fn console_login(State(state): State<AppState>, Query(q): Query<LangQuery>) -> Html<String> {
    let locale = Locale::parse(q.lang.as_deref(), &state.cfg.server.default_locale);
    let has_ops = state
        .store
        .lock()
        .expect("store lock")
        .count_operators()
        .unwrap_or(0)
        > 0;
    Html(console::render_login(
        locale,
        state.version,
        state.cfg.server.tls_enabled(),
        has_ops,
    ))
}

async fn console_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LangQuery>,
) -> Response {
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to("/console/login").into_response();
    };
    let locale = Locale::parse(q.lang.as_deref(), &state.cfg.server.default_locale);
    let store = state.store.lock().expect("store lock");
    let mut summary = store
        .dashboard_summary()
        .unwrap_or(subgrid_store::DashboardSummary {
            hub_count: 0,
            node_count: 0,
            online_nodes: 0,
            operator_count: 0,
            passkey_count: 0,
            pending_device_flows: 0,
            audit_event_count: 0,
        });
    let schema_version = store.schema_version().unwrap_or(0);
    let recent_audit = if session.operator.access().allows(OperatorCapability::Audit) {
        store.list_audit_events(8, None).unwrap_or_default()
    } else {
        Vec::new()
    };
    // "Online" reflects passive liveness (same source as Diagnostics/Topology),
    // not the provisioning status column.
    drop(store);
    let overview = crate::http_m4::build_overview_items(&state).ok();
    if let Some((_, counts, _)) = &overview {
        summary.online_nodes = counts.online as i64;
    }
    Html(console::render_overview(
        &state.cfg,
        &summary,
        schema_version,
        state.version,
        locale,
        &session.operator,
        &session.csrf_token,
        &recent_audit,
        overview.as_ref().map(|(items, _, _)| items.as_slice()),
    ))
    .into_response()
}

#[allow(dead_code)]
async fn console_operators(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LangQuery>,
) -> Response {
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to("/console/login").into_response();
    };
    let locale = Locale::parse(q.lang.as_deref(), &state.cfg.server.default_locale);
    let store = state.store.lock().expect("store lock");
    let my_pks = store
        .list_passkeys(&session.operator.id)
        .unwrap_or_default();
    let all_ops = if session.operator.access_level == OperatorLevel::Admin {
        Some(store.list_operators().unwrap_or_default())
    } else {
        None
    };
    Html(console::render_operators(
        state.version,
        locale,
        &session.operator,
        &session.csrf_token,
        &my_pks,
        all_ops.as_deref(),
    ))
    .into_response()
}

// ---------------------------------------------------------------------------
// Auth API
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn api_login(
    State(state): State<AppState>,
    Json(req): Json<LoginReq>,
) -> Result<Response, ApiError> {
    let now = state.now();
    let username = req.username.trim().to_lowercase();
    let store = state.store.lock().expect("store lock");

    let operator = match store.authenticate_password(&username, &req.password) {
        Ok(op) => op,
        Err(err) => {
            let _ = store.record_audit(
                &username,
                "auth.login",
                "operator",
                &username,
                "denied",
                &err.to_string(),
                now,
            );
            return Err(ApiError::from_store(err));
        }
    };

    let issued = store
        .create_session(
            &operator,
            "password",
            state.cfg.server.session_ttl_secs,
            now,
        )
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &operator.id,
        "auth.login",
        "session",
        &issued.session_id,
        "ok",
        "password login",
        now,
    );

    let mut resp = Json(json!({
        "operator": issued.operator,
        "csrf_token": issued.csrf_token,
        "expires_at": issued.expires_at,
    }))
    .into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie_header(
            &issued.raw_token,
            state.cfg.server.session_ttl_secs,
            state.cfg.server.tls_enabled(),
        ),
    );
    Ok(resp)
}

async fn api_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let now = state.now();
    let store = state.store.lock().expect("store lock");
    store
        .revoke_session(&session.session_id, now)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "auth.logout",
        "session",
        &session.session_id,
        "ok",
        "operator signed out",
        now,
    );
    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        clear_cookie_header(state.cfg.server.tls_enabled()),
    );
    Ok(resp)
}

async fn api_me(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    let now = state.now();
    let store = state.store.lock().expect("store lock");
    let pk_count = store.count_passkeys(&session.operator.id).unwrap_or(0);
    Ok(Json(json!({
        "operator": session.operator,
        "csrf_token": session.csrf_token,
        "auth_method": session.auth_method,
        "has_passkey": pk_count > 0,
        "step_up_active": session.has_fresh_step_up(now),
        "expires_at": session.expires_at,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

async fn api_change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let now = state.now();
    let mut store = state.store.lock().expect("store lock");

    // Verify current password (allow even if passkey_required is enabled, by checking hash directly).
    match store.authenticate_password(&session.operator.username, &req.current_password) {
        Ok(_) | Err(StoreError::PasskeyRequired) => {}
        Err(err) => {
            let _ = store.record_audit(
                &session.operator.id,
                "auth.password_change",
                "operator",
                &session.operator.id,
                "denied",
                "current password mismatch",
                now,
            );
            return Err(ApiError::from_store(err));
        }
    }

    let updated = store
        .change_operator_password(&session.operator.id, &req.new_password, true, now)
        .map_err(ApiError::from_store)?;
    let issued = store
        .create_session(
            &updated,
            &session.auth_method,
            state.cfg.server.session_ttl_secs,
            now,
        )
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &updated.id,
        "auth.password_change",
        "operator",
        &updated.id,
        "ok",
        &format!("revision bumped to {}", updated.revision),
        now,
    );

    let mut resp = Json(json!({
        "operator": issued.operator,
        "csrf_token": issued.csrf_token,
        "expires_at": issued.expires_at,
    }))
    .into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie_header(
            &issued.raw_token,
            state.cfg.server.session_ttl_secs,
            state.cfg.server.tls_enabled(),
        ),
    );
    Ok(resp)
}

// ---------------------------------------------------------------------------
// WebAuthn Passkey Registration, Login & Step-Up
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct PasskeyRegisterStartReq {
    #[serde(default)]
    current_password: String,
}

/// POST /api/v1/auth/passkey/register/start.
///
/// Registering a passkey adds a new login credential, so the signed-in operator must
/// re-enter the current password. A missing/empty password is rejected with 400 and a
/// wrong password with 401 (invalid_current_password); both are audited as
/// auth.passkey.register_denied and no WebAuthn challenge is issued.
async fn api_passkey_register_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let now = state.now();
    let req: PasskeyRegisterStartReq = if body.iter().all(u8::is_ascii_whitespace) {
        PasskeyRegisterStartReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "request body must be JSON with current_password",
            )
        })?
    };
    let deny = |store: &Store, reason: &str| {
        let _ = store.record_audit(
            &session.operator.id,
            "auth.passkey.register_denied",
            "operator",
            &session.operator.id,
            "denied",
            reason,
            now,
        );
    };
    if req.current_password.is_empty() {
        let store = state.store.lock().map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "store lock poisoned",
            )
        })?;
        deny(&store, "invalid_current_password: current password missing");
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_current_password",
            "current password is required to register a passkey",
        ));
    }
    let store = state.store.lock().map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "store lock poisoned",
        )
    })?;
    let verified = store
        .operator_password_hash(&session.operator.id)
        .map(|hash| subgrid_store::auth::verify_password(&req.current_password, &hash))
        .unwrap_or(false);
    if !verified {
        deny(
            &store,
            "invalid_current_password: current password mismatch",
        );
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_current_password",
            "current password is incorrect",
        ));
    }
    let chg = store
        .create_auth_challenge(
            ChallengePurpose::PasskeyRegister,
            Some(&session.operator.id),
            Some(&session.session_id),
            DEFAULT_CHALLENGE_TTL_SECS,
            now,
        )
        .map_err(ApiError::from_store)?;

    Ok(Json(json!({
        "challenge": webauthn::encode_b64url(&chg.challenge),
        "rp_id": state.cfg.server.effective_rp_id(),
        "user_id": session.operator.id,
        "username": session.operator.username,
        "display_name": session.operator.display_name,
        "expires_at": chg.expires_at,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct PasskeyRegisterFinishReq {
    label: String,
    client_data_json: String,
    attestation_object: String,
}

async fn api_passkey_register_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PasskeyRegisterFinishReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let now = state.now();

    let challenge_bytes = extract_challenge_from_client_data(&req.client_data_json)?;
    let mut store = state.store.lock().expect("store lock");
    let chg = store
        .consume_auth_challenge(
            &challenge_bytes,
            ChallengePurpose::PasskeyRegister,
            Some(&session.session_id),
            now,
        )
        .map_err(ApiError::from_store)?;

    let verified = webauthn::verify_registration(
        &state.cfg.server.effective_rp_id(),
        &state.cfg.server.effective_rp_origin(),
        &chg.challenge,
        &req.client_data_json,
        &req.attestation_object,
    )
    .map_err(|e| {
        let _ = store.record_audit(
            &session.operator.id,
            "auth.passkey_register",
            "operator",
            &session.operator.id,
            "denied",
            &e.to_string(),
            now,
        );
        ApiError::new(StatusCode::BAD_REQUEST, "webauthn_invalid", e.to_string())
    })?;

    let material_json = serde_json::to_string(&verified.material).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;
    store
        .store_passkey(
            &verified.credential_id,
            &session.operator.id,
            &req.label,
            &material_json,
            now,
        )
        .map_err(ApiError::from_store)?;

    let cred_b64 = webauthn::encode_b64url(&verified.credential_id);
    let _ = store.record_audit(
        &session.operator.id,
        "auth.passkey_register",
        "passkey",
        &cred_b64.chars().take(32).collect::<String>(),
        "ok",
        &format!("label={}", req.label.trim()),
        now,
    );

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "credential_id": cred_b64,
            "label": req.label.trim(),
        })),
    )
        .into_response())
}

async fn api_passkey_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(cred_id_b64): AxumPath<String>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let cred_id = webauthn::decode_b64url(&cred_id_b64, "credential_id")
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_input", e.to_string()))?;
    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    store
        .delete_passkey(&session.operator.id, &cred_id)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "auth.passkey_delete",
        "passkey",
        &cred_id_b64.chars().take(32).collect::<String>(),
        "ok",
        "removed passkey",
        now,
    );
    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Deserialize)]
struct PasskeyLoginStartReq {
    username: Option<String>,
}

async fn api_passkey_login_start(
    State(state): State<AppState>,
    Json(req): Json<PasskeyLoginStartReq>,
) -> Result<Response, ApiError> {
    let now = state.now();
    let store = state.store.lock().expect("store lock");

    let mut operator_id: Option<String> = None;
    let mut allow_credentials: Vec<String> = Vec::new();
    if let Some(username) = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(op) = store.get_operator_by_username(&username.to_lowercase())
    {
        operator_id = Some(op.id.clone());
        if let Ok(pks) = store.list_passkeys(&op.id) {
            allow_credentials = pks
                .into_iter()
                .map(|pk| webauthn::encode_b64url(&pk.credential_id))
                .collect();
        }
    }

    let chg = store
        .create_auth_challenge(
            ChallengePurpose::PasskeyLogin,
            operator_id.as_deref(),
            None,
            DEFAULT_CHALLENGE_TTL_SECS,
            now,
        )
        .map_err(ApiError::from_store)?;

    Ok(Json(json!({
        "challenge": webauthn::encode_b64url(&chg.challenge),
        "rp_id": state.cfg.server.effective_rp_id(),
        "allow_credentials": allow_credentials,
        "expires_at": chg.expires_at,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct PasskeyAssertionReq {
    credential_id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
}

async fn api_passkey_login_finish(
    State(state): State<AppState>,
    Json(req): Json<PasskeyAssertionReq>,
) -> Result<Response, ApiError> {
    let now = state.now();
    let challenge_bytes = extract_challenge_from_client_data(&req.client_data_json)?;
    let cred_id = webauthn::decode_b64url(&req.credential_id, "credential_id")
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_input", e.to_string()))?;

    let mut store = state.store.lock().expect("store lock");
    let chg = store
        .consume_auth_challenge(&challenge_bytes, ChallengePurpose::PasskeyLogin, None, now)
        .map_err(ApiError::from_store)?;

    let pk = store.get_passkey(&cred_id).map_err(|_| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unknown_passkey",
            "unknown passkey credential",
        )
    })?;
    if let Some(expected_op) = chg.operator_id.as_deref()
        && expected_op != pk.operator_id
    {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "passkey_owner_mismatch",
            "passkey does not belong to requested operator",
        ));
    }

    let operator = store
        .get_operator_by_id(&pk.operator_id)
        .map_err(ApiError::from_store)?;
    if !operator.enabled {
        let _ = store.record_audit(
            &operator.id,
            "auth.passkey_login",
            "operator",
            &operator.id,
            "denied",
            "operator disabled",
            now,
        );
        return Err(ApiError::from_store(StoreError::OperatorDisabled));
    }

    let mut material: StoredPasskeyMaterial = serde_json::from_str(&pk.material).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "corrupt_passkey",
            "stored passkey material is invalid",
        )
    })?;

    let next_sc = webauthn::verify_assertion(
        &state.cfg.server.effective_rp_id(),
        &state.cfg.server.effective_rp_origin(),
        &chg.challenge,
        &material,
        &req.client_data_json,
        &req.authenticator_data,
        &req.signature,
        true,
    )
    .map_err(|e| {
        let _ = store.record_audit(
            &operator.id,
            "auth.passkey_login",
            "operator",
            &operator.id,
            "denied",
            &e.to_string(),
            now,
        );
        ApiError::new(StatusCode::UNAUTHORIZED, "webauthn_failed", e.to_string())
    })?;

    material.sign_count = next_sc;
    let updated_mat = serde_json::to_string(&material).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;
    store
        .update_passkey_material(&cred_id, &updated_mat)
        .map_err(ApiError::from_store)?;

    let issued = store
        .create_session(&operator, "passkey", state.cfg.server.session_ttl_secs, now)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &operator.id,
        "auth.passkey_login",
        "session",
        &issued.session_id,
        "ok",
        &format!("sign_count={next_sc}"),
        now,
    );

    let mut resp = Json(json!({
        "operator": issued.operator,
        "csrf_token": issued.csrf_token,
        "expires_at": issued.expires_at,
    }))
    .into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie_header(
            &issued.raw_token,
            state.cfg.server.session_ttl_secs,
            state.cfg.server.tls_enabled(),
        ),
    );
    Ok(resp)
}

async fn api_step_up_start(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let now = state.now();
    let store = state.store.lock().expect("store lock");
    let pks = store
        .list_passkeys(&session.operator.id)
        .map_err(ApiError::from_store)?;
    if pks.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "no_passkey",
            "no passkey enrolled; use password step-up instead",
        ));
    }
    let chg = store
        .create_auth_challenge(
            ChallengePurpose::PasskeyStepUp,
            Some(&session.operator.id),
            Some(&session.session_id),
            DEFAULT_CHALLENGE_TTL_SECS,
            now,
        )
        .map_err(ApiError::from_store)?;
    let allow_credentials: Vec<String> = pks
        .into_iter()
        .map(|pk| webauthn::encode_b64url(&pk.credential_id))
        .collect();
    Ok(Json(json!({
        "challenge": webauthn::encode_b64url(&chg.challenge),
        "rp_id": state.cfg.server.effective_rp_id(),
        "allow_credentials": allow_credentials,
        "expires_at": chg.expires_at,
    }))
    .into_response())
}

async fn api_step_up_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PasskeyAssertionReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let now = state.now();
    let challenge_bytes = extract_challenge_from_client_data(&req.client_data_json)?;
    let cred_id = webauthn::decode_b64url(&req.credential_id, "credential_id")
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_input", e.to_string()))?;

    let mut store = state.store.lock().expect("store lock");
    let chg = store
        .consume_auth_challenge(
            &challenge_bytes,
            ChallengePurpose::PasskeyStepUp,
            Some(&session.session_id),
            now,
        )
        .map_err(ApiError::from_store)?;

    let pk = store.get_passkey(&cred_id).map_err(|_| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unknown_passkey",
            "unknown passkey",
        )
    })?;
    if pk.operator_id != session.operator.id {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "passkey_owner_mismatch",
            "passkey does not belong to current operator",
        ));
    }

    let mut material: StoredPasskeyMaterial = serde_json::from_str(&pk.material).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "corrupt_passkey",
            "corrupt passkey",
        )
    })?;

    let next_sc = webauthn::verify_assertion(
        &state.cfg.server.effective_rp_id(),
        &state.cfg.server.effective_rp_origin(),
        &chg.challenge,
        &material,
        &req.client_data_json,
        &req.authenticator_data,
        &req.signature,
        true,
    )
    .map_err(|e| {
        let _ = store.record_audit(
            &session.operator.id,
            "auth.step_up",
            "session",
            &session.session_id,
            "denied",
            &e.to_string(),
            now,
        );
        ApiError::new(StatusCode::UNAUTHORIZED, "webauthn_failed", e.to_string())
    })?;

    material.sign_count = next_sc;
    let updated_mat = serde_json::to_string(&material).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;
    store
        .update_passkey_material(&cred_id, &updated_mat)
        .map_err(ApiError::from_store)?;

    let until = now + DEFAULT_STEP_UP_TTL_SECS;
    store
        .mark_session_step_up(&session.session_id, until)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "auth.step_up",
        "session",
        &session.session_id,
        "ok",
        "passkey step-up verified",
        now,
    );

    Ok(Json(json!({ "ok": true, "step_up_until": until })).into_response())
}

#[derive(Deserialize)]
struct PasswordStepUpReq {
    password: String,
}

async fn api_step_up_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PasswordStepUpReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    let now = state.now();
    let store = state.store.lock().expect("store lock");
    if store.count_passkeys(&session.operator.id).unwrap_or(0) > 0 {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "passkey_step_up_required",
            "operators with enrolled passkeys must complete passkey step-up",
        ));
    }
    store
        .authenticate_password(&session.operator.username, &req.password)
        .map_err(ApiError::from_store)?;
    let until = now + DEFAULT_STEP_UP_TTL_SECS;
    store
        .mark_session_step_up(&session.session_id, until)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "auth.step_up",
        "session",
        &session.session_id,
        "ok",
        "password step-up verified",
        now,
    );
    Ok(Json(json!({ "ok": true, "step_up_until": until })).into_response())
}

// ---------------------------------------------------------------------------
// RBAC-guarded Diagnostics, Audit, Operator CRUD & Two-Step Review
// ---------------------------------------------------------------------------

async fn api_diagnostics_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "diagnostics.summary",
    )?;
    let store = state.store.lock().expect("store lock");
    let summary = store.dashboard_summary().map_err(ApiError::from_store)?;
    Ok(Json(summary).into_response())
}

#[allow(dead_code)]
async fn api_operators_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_admin(&state, &session, "operator.list")?;
    let store = state.store.lock().expect("store lock");
    let operators = store.list_operators().map_err(ApiError::from_store)?;
    Ok(Json(json!({ "operators": operators })).into_response())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum OperatorMutation {
    Create {
        username: String,
        display_name: String,
        password: String,
        access_level: OperatorLevel,
        capabilities: u32,
        #[serde(default)]
        must_change_password: bool,
    },
    UpdateAccess {
        operator_id: String,
        access_level: OperatorLevel,
        capabilities: u32,
        enabled: bool,
        passkey_required: bool,
    },
}

async fn api_operators_review(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mutation): Json<OperatorMutation>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_admin(&state, &session, "operator.review")?;

    let (action, target_id, summary) = match &mutation {
        OperatorMutation::Create {
            username,
            display_name,
            password,
            access_level,
            capabilities,
            ..
        } => {
            validate_username(username).map_err(ApiError::from_store)?;
            if display_name.trim().is_empty() || display_name.len() > 128 {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_input",
                    "display_name must be 1..=128 characters",
                ));
            }
            validate_password_policy(password).map_err(ApiError::from_store)?;
            let caps = normalize_capabilities(*access_level, *capabilities)
                .map_err(ApiError::from_store)?;
            (
                "operator.create",
                username.clone(),
                format!(
                    "Create {} ({}) with caps={}",
                    username,
                    access_level.as_str(),
                    caps
                ),
            )
        }
        OperatorMutation::UpdateAccess {
            operator_id,
            access_level,
            capabilities,
            enabled,
            passkey_required,
        } => {
            let caps = normalize_capabilities(*access_level, *capabilities)
                .map_err(ApiError::from_store)?;
            (
                "operator.update_access",
                operator_id.clone(),
                format!(
                    "Update {operator_id}: role={} caps={caps} enabled={enabled} passkey_required={passkey_required}",
                    access_level.as_str()
                ),
            )
        }
    };

    let payload_json = serde_json::to_string(&mutation).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;
    let now = state.now();
    let store = state.store.lock().expect("store lock");
    let review = store
        .create_pending_review(
            &session.operator.id,
            &session.session_id,
            action,
            "operator",
            &target_id,
            &summary,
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
        &target_id,
        "ok",
        &summary,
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
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
struct ConfirmReviewReq {
    review_token: String,
}

async fn api_reviews_confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ConfirmReviewReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;

    let now = state.now();
    let review = {
        let mut store = state.store.lock().expect("store lock");
        require_step_up_if_enrolled(
            &store,
            &session,
            "review.confirm",
            &req.review_token.chars().take(16).collect::<String>(),
            now,
        )?;
        store
            .consume_pending_review(
                &req.review_token,
                &session.operator.id,
                &session.session_id,
                now,
            )
            .map_err(ApiError::from_store)?
    };

    if review.target_type == "service_enrollment" {
        return crate::enrollment::execute(&state, &session, &review, now).await;
    }
    if review.target_type == "operator_admin" {
        return crate::http_operators::execute_operator_admin_review(
            &state, &session, &review, now,
        )
        .await;
    }
    if review.target_type == "cluster" {
        return http_m5::execute_m5_review(&state, &session, &review, now).await;
    }
    if review.target_type != "operator" {
        return http_m2::execute_m2_review(&state, &session, &review, now).await;
    }

    require_admin(&state, &session, "review.confirm")?;
    let mut store = state.store.lock().expect("store lock");

    let mutation: OperatorMutation = serde_json::from_str(&review.payload_json).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;

    let result: Result<OperatorRecord, StoreError> = match mutation {
        OperatorMutation::Create {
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
        OperatorMutation::UpdateAccess {
            operator_id,
            access_level,
            capabilities,
            enabled,
            passkey_required,
        } => store.update_operator_access(
            &operator_id,
            access_level,
            capabilities,
            enabled,
            passkey_required,
            now,
        ),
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
            let _ = store.record_audit(
                &session.operator.id,
                &review.action,
                "operator",
                &review.target_id,
                "failed",
                &err.to_string(),
                now,
            );
            Err(ApiError::from_store(err))
        }
    }
}

fn extract_challenge_from_client_data(client_data_b64: &str) -> Result<[u8; 32], ApiError> {
    let raw = webauthn::decode_b64url(client_data_b64, "clientDataJSON")
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "webauthn_invalid", e.to_string()))?;
    #[derive(Deserialize)]
    struct OnlyChallenge {
        challenge: String,
    }
    let parsed: OnlyChallenge = serde_json::from_slice(&raw)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "webauthn_invalid", e.to_string()))?;
    let bytes = webauthn::decode_b64url(&parsed.challenge, "challenge")
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "webauthn_invalid", e.to_string()))?;
    if bytes.len() != 32 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "challenge_invalid",
            "expected 32-byte WebAuthn challenge",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

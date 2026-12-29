//! M3 HTTP handlers:
//! - RFC 8628 Device Flow zero-paste onboarding (start, poll, list, approve, deny)
//! - Scoped Pre-Auth Enrollment Tokens (create, list, revoke, enroll)
//! - Ed25519-signed node config sync (public-key, sync/config)
//! - Bilingual SSR console page (/console/onboarding)

use crate::console::{self, Locale};
use crate::http::{ApiError, AppState, require_capability, require_session, verify_csrf};
use crate::http_m2::ConsoleLangQuery;
use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::json;
use subgrid_core::crypto::decrypt_psk;
use subgrid_core::signing::{SignedSyncEnvelope, SyncEnvelopeInput};
use subgrid_core::{Ipv4Cidr, NodeType, SpokeBundleInput, build_spoke_config};
use subgrid_store::nodes::NodeWithSecret;
use subgrid_store::onboarding::{
    DEFAULT_DEVICE_FLOW_TTL_SECS, NewDeviceFlowRequest, NewEnrollmentToken, PreAuthEnrollRequest,
};
use subgrid_store::{OperatorCapability, Store, StoreError};

const SYNC_ENVELOPE_TTL_SECS: i64 = 3600;

fn parse_node_type(raw: &str) -> Result<NodeType, ApiError> {
    NodeType::parse(raw).ok_or_else(|| {
        let choices = NodeType::ALL.map(NodeType::as_str).join(", ");
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_node_type",
            format!("node_type must be one of: {choices}"),
        )
    })
}

fn no_store_json(status: StatusCode, body: serde_json::Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    resp
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let trimmed = token.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn client_source_ip(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next().map(str::trim)
        && first.len() >= 3
        && first.len() <= 64
    {
        return first.to_owned();
    }
    "127.0.0.1".to_owned()
}

fn compile_and_sign_spoke_config(
    state: &AppState,
    store: &Store,
    nws: &NodeWithSecret,
    now: i64,
) -> Result<SignedSyncEnvelope, ApiError> {
    let hub = store
        .get_hub(&nws.node.hub_id)
        .map_err(ApiError::from_store)?;
    let virtual_subnet = Ipv4Cidr::parse_rfc1918(&hub.management_subnet).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "hub_config_invalid",
            e.to_string(),
        )
    })?;
    let overlay_ip = Ipv4Cidr::parse_rfc1918(&nws.node.overlay_ip).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "node_ip_invalid",
            e.to_string(),
        )
    })?;
    let psk = decrypt_psk(
        &state.master_key,
        &hub.id,
        nws.node.peer_id,
        nws.node.psk_version,
        &nws.psk_ciphertext,
    )
    .map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "psk_decrypt_failed",
            e.to_string(),
        )
    })?;
    let remote_routes = store
        .remote_exports_for_node(&nws.node.id)
        .map_err(ApiError::from_store)?;

    let spoke_cfg = build_spoke_config(&SpokeBundleInput {
        hub_id: hub.id.clone(),
        hub_local_id: hub.local_id,
        hub_endpoint: hub.endpoint.clone(),
        virtual_subnet,
        obfuscate: hub.obfuscate,
        node_name: nws.node.name.clone(),
        node_type: nws.node.node_type,
        peer_id: nws.node.peer_id,
        overlay_ip,
        mtu: nws.node.mtu,
        psk,
        local_routes: nws.node.exports.clone(),
        remote_routes,
    })
    .map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "config_compile_failed",
            e.to_string(),
        )
    })?;

    state
        .signing_key
        .sign_sync_envelope(SyncEnvelopeInput {
            hub_id: hub.id,
            peer_id: nws.node.peer_id,
            node_id: nws.node.id.clone(),
            node_name: nws.node.name.clone(),
            config_version: nws.node.config_version,
            hub_revision: hub.config_revision,
            issued_at: now,
            expires_at: now + SYNC_ENVELOPE_TTL_SECS,
            config: spoke_cfg,
        })
        .map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "config_sign_failed",
                e.to_string(),
            )
        })
}

// ============================================================================
// RFC 8628 Device Flow Endpoints
// ============================================================================

#[derive(Deserialize)]
pub struct DeviceFlowStartReq {
    pub requested_name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub node_type: Option<String>,
    #[serde(default)]
    pub hub_id: Option<String>,
    #[serde(default)]
    pub lan_group_id: Option<String>,
    #[serde(default)]
    pub exported_subnets: Vec<String>,
    #[serde(default)]
    pub underlay_subnets: Vec<String>,
    #[serde(default)]
    pub device_pubkey: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

pub(crate) async fn api_device_flow_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeviceFlowStartReq>,
) -> Result<Response, ApiError> {
    let node_type = req
        .node_type
        .as_deref()
        .map(parse_node_type)
        .transpose()?
        .unwrap_or(NodeType::GeneralHost);
    let hub_id = req
        .hub_id
        .unwrap_or_else(|| state.cfg.default_hub.id.clone());
    let source_ip = client_source_ip(&headers);
    let now = state.now();

    let mut store = state.store.lock().expect("store lock");
    let (record, device_code) = store
        .start_device_flow(
            NewDeviceFlowRequest {
                hub_id,
                requested_name: req.requested_name,
                display_name: req.display_name,
                node_type,
                source_ip,
                lan_group_id: req.lan_group_id,
                requested_exports: req.exported_subnets,
                underlay_subnets: req.underlay_subnets,
                device_pubkey_hex: req.device_pubkey,
                ttl_secs: req.ttl_secs,
            },
            now,
        )
        .map_err(ApiError::from_store)?;

    let _ = store.record_audit(
        "cli",
        "device_flow.start",
        "device_flow",
        &record.id,
        "ok",
        &format!(
            "user_code={} name={} reserved_ip={}",
            record.user_code,
            record.requested_name,
            record.reserved_overlay_ip.as_deref().unwrap_or("")
        ),
        now,
    );

    let verification_uri = format!(
        "{}/console/onboarding?code={}",
        state.cfg.server.effective_rp_origin(),
        record.user_code
    );
    let expires_in = (record.expires_at - now).max(0);
    let _ = DEFAULT_DEVICE_FLOW_TTL_SECS;

    Ok(no_store_json(
        StatusCode::CREATED,
        json!({
            "device_code": device_code,
            "user_code": record.user_code,
            "verification_uri": verification_uri,
            "expires_in": expires_in,
            "interval": record.poll_interval_secs,
            "reserved_overlay_ip": record.reserved_overlay_ip,
            "hub_public_key": state.signing_key.public_key_hex(),
            "hub_key_id": state.signing_key.key_id(),
        }),
    ))
}

#[derive(Deserialize)]
pub struct DeviceFlowPollReq {
    pub device_code: String,
}

pub(crate) async fn api_device_flow_poll(
    State(state): State<AppState>,
    Json(req): Json<DeviceFlowPollReq>,
) -> Result<Response, ApiError> {
    let now = state.now();
    let mut store = state.store.lock().expect("store lock");

    let approved = match store.poll_device_flow(&req.device_code, now) {
        Ok(val) => val,
        Err(StoreError::DeviceFlowPending) => {
            return Ok(no_store_json(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "authorization_pending",
                    "code": "authorization_pending",
                    "interval": 5
                }),
            ));
        }
        Err(StoreError::DeviceFlowExpired) => {
            return Ok(no_store_json(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "expired_token",
                    "code": "expired_token"
                }),
            ));
        }
        Err(StoreError::DeviceFlowDenied) => {
            return Ok(no_store_json(
                StatusCode::FORBIDDEN,
                json!({
                    "error": "access_denied",
                    "code": "access_denied"
                }),
            ));
        }
        Err(StoreError::DeviceFlowConsumed) => {
            let _ = store.record_audit(
                "cli",
                "device_flow.replay_rejected",
                "device_flow",
                "",
                "denied",
                "device_code already consumed",
                now,
            );
            return Err(ApiError::new(
                StatusCode::GONE,
                "device_flow_consumed",
                "device authorization code has already been consumed",
            ));
        }
        Err(other) => return Err(ApiError::from_store(other)),
    };

    let nws = store
        .get_node_with_secret(&approved.node.id)
        .map_err(ApiError::from_store)?;
    let signed_config = compile_and_sign_spoke_config(&state, &store, &nws, now)?;

    let _ = store.record_audit(
        "cli",
        "device_flow.consumed",
        "node",
        &approved.node.id,
        "ok",
        &format!(
            "user_code={} node={} ip={}",
            approved.request.user_code, approved.node.name, approved.node.overlay_ip
        ),
        now,
    );

    Ok(no_store_json(
        StatusCode::OK,
        json!({
            "status": "approved",
            "node": approved.node,
            "sync_token": approved.sync_token,
            "signed_config": signed_config,
        }),
    ))
}

pub(crate) async fn api_device_flow_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Onboarding,
        "device_flow.list",
    )?;
    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    let requests = store
        .list_device_flow_requests(100, now)
        .map_err(ApiError::from_store)?;
    Ok(Json(json!({ "requests": requests })))
}

pub(crate) async fn api_device_flow_approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(user_code): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Onboarding,
        "device_flow.approve",
    )?;

    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    let (request, node) = store
        .approve_device_flow(&state.master_key, &user_code, &session.operator.id, now)
        .map_err(ApiError::from_store)?;

    let _ = store.record_audit(
        &session.operator.id,
        "device_flow.approve",
        "node",
        &node.id,
        "ok",
        &format!(
            "approved user_code={} -> node={} ({})",
            request.user_code, node.name, node.overlay_ip
        ),
        now,
    );

    Ok(Json(json!({
        "request": request,
        "node": node,
    })))
}

pub(crate) async fn api_device_flow_deny(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(user_code): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Onboarding,
        "device_flow.deny",
    )?;

    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    let request = store
        .deny_device_flow(&user_code, now)
        .map_err(ApiError::from_store)?;

    let _ = store.record_audit(
        &session.operator.id,
        "device_flow.deny",
        "device_flow",
        &request.id,
        "ok",
        &format!(
            "denied user_code={} name={}",
            request.user_code, request.requested_name
        ),
        now,
    );

    Ok(Json(json!({ "request": request })))
}

// ============================================================================
// Scoped Pre-Auth Enrollment Token Endpoints
// ============================================================================

#[derive(Deserialize)]
pub struct CreateEnrollmentTokenReq {
    #[serde(default)]
    pub hub_id: Option<String>,
    pub node_type: String,
    #[serde(default)]
    pub lan_group_id: Option<String>,
    #[serde(default)]
    pub description: String,
    pub max_uses: i64,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

pub(crate) async fn api_enrollment_tokens_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Onboarding,
        "enrollment_token.list",
    )?;
    let store = state.store.lock().expect("store lock");
    let tokens = store
        .list_enrollment_tokens(None)
        .map_err(ApiError::from_store)?;
    Ok(Json(json!({ "tokens": tokens })))
}

pub(crate) async fn api_enrollment_tokens_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateEnrollmentTokenReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Onboarding,
        "enrollment_token.create",
    )?;

    let node_type = parse_node_type(&req.node_type)?;
    let hub_id = req
        .hub_id
        .unwrap_or_else(|| state.cfg.default_hub.id.clone());
    let now = state.now();

    let mut store = state.store.lock().expect("store lock");
    let (record, raw_token) = store
        .create_enrollment_token(
            NewEnrollmentToken {
                hub_id,
                node_type,
                lan_group_id: req.lan_group_id,
                description: req.description,
                max_uses: req.max_uses,
                ttl_secs: req.ttl_secs,
                created_by: session.operator.id.clone(),
            },
            now,
        )
        .map_err(ApiError::from_store)?;

    let _ = store.record_audit(
        &session.operator.id,
        "enrollment_token.create",
        "enrollment_token",
        &record.id,
        "ok",
        &format!(
            "scope={} max_uses={} lan_group={}",
            record.node_type.as_str(),
            record.max_uses,
            record.lan_group_id.as_deref().unwrap_or("-")
        ),
        now,
    );

    Ok(no_store_json(
        StatusCode::CREATED,
        json!({
            "token": raw_token,
            "record": record,
        }),
    ))
}

pub(crate) async fn api_enrollment_tokens_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Onboarding,
        "enrollment_token.revoke",
    )?;

    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    let record = store
        .revoke_enrollment_token(&id, now)
        .map_err(ApiError::from_store)?;

    let _ = store.record_audit(
        &session.operator.id,
        "enrollment_token.revoke",
        "enrollment_token",
        &record.id,
        "ok",
        "revoked enrollment token",
        now,
    );

    Ok(Json(json!({ "record": record })))
}

#[derive(Deserialize)]
pub struct PreAuthEnrollHttpReq {
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub node_type: Option<String>,
    #[serde(default)]
    pub lan_group_id: Option<String>,
    #[serde(default)]
    pub exported_subnets: Vec<String>,
    #[serde(default)]
    pub underlay_subnets: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub device_pubkey: Option<String>,
}

pub(crate) async fn api_preauth_enroll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PreAuthEnrollHttpReq>,
) -> Result<Response, ApiError> {
    let Some(raw_token) = extract_bearer_token(&headers) else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing_token",
            "Authorization: Bearer <token> is required",
        ));
    };
    let node_type = req.node_type.as_deref().map(parse_node_type).transpose()?;

    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    let enrolled = store
        .enroll_with_preauth_token(
            &state.master_key,
            PreAuthEnrollRequest {
                raw_token,
                name: req.name,
                display_name: req.display_name,
                node_type,
                lan_group_id: req.lan_group_id,
                exports: req.exported_subnets,
                underlay_subnets: req.underlay_subnets,
                mtu: req.mtu,
                device_pubkey_hex: req.device_pubkey,
            },
            now,
        )
        .map_err(ApiError::from_store)?;

    let nws = store
        .get_node_with_secret(&enrolled.node.id)
        .map_err(ApiError::from_store)?;
    let signed_config = compile_and_sign_spoke_config(&state, &store, &nws, now)?;

    let _ = store.record_audit(
        &format!("token:{}", enrolled.token_id),
        "enrollment.complete",
        "node",
        &enrolled.node.id,
        "ok",
        &format!(
            "enrolled node={} ip={} type={}",
            enrolled.node.name,
            enrolled.node.overlay_ip,
            enrolled.node.node_type.as_str()
        ),
        now,
    );

    Ok(no_store_json(
        StatusCode::CREATED,
        json!({
            "node": enrolled.node,
            "sync_token": enrolled.sync_token,
            "signed_config": signed_config,
        }),
    ))
}

// ============================================================================
// Ed25519 Signed Sync Endpoints
// ============================================================================

pub(crate) async fn api_sync_public_key(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(public_key_document(&state))
}

pub(crate) async fn api_sync_config(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let Some(raw_token) = extract_bearer_token(&headers) else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing_token",
            "Authorization: Bearer <sync_token> is required",
        ));
    };
    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    let nws = match store.authenticate_node_sync_token(&raw_token, now) {
        Ok(val) => val,
        Err(StoreError::NodeDisabled) => {
            let _ = store.record_audit(
                "node_sync",
                "sync.denied_disabled",
                "node",
                "",
                "denied",
                "suspended or disabled node attempted config sync",
                now,
            );
            return Err(ApiError::from_store(StoreError::NodeDisabled));
        }
        Err(err) => return Err(ApiError::from_store(err)),
    };

    let signed_config = compile_and_sign_spoke_config(&state, &store, &nws, now)?;
    Ok(no_store_json(
        StatusCode::OK,
        serde_json::to_value(&signed_config).unwrap_or_else(|_| json!({})),
    ))
}

// ============================================================================
// Bilingual SSR Console: /console/onboarding
// ============================================================================

pub(crate) async fn console_onboarding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ConsoleLangQuery>,
) -> Response {
    let locale = Locale::parse(query.lang.as_deref(), &state.cfg.server.default_locale);
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to(&format!("/console/login?lang={}", locale.html_lang()))
            .into_response();
    };
    let now = state.now();
    let (requests, tokens, lan_groups) = {
        let mut store = state.store.lock().expect("store lock");
        let requests = store.list_device_flow_requests(50, now).unwrap_or_default();
        let tokens = store.list_enrollment_tokens(None).unwrap_or_default();
        let lan_groups = store.list_lan_groups(None).unwrap_or_default();
        (requests, tokens, lan_groups)
    };
    Html(console::render_onboarding(
        locale,
        &session.operator,
        &session.csrf_token,
        &requests,
        &tokens,
        &lan_groups,
        &state.signing_key.key_id(),
        &state.signing_key.public_key_hex(),
        state.cfg.server.enrollment_socket.is_some() || !state.cfg.server.applications.is_empty(),
        &state.cfg.server.applications,
        state.version,
        query.tab.as_deref(),
    ))
    .into_response()
}

/// Builds the public-key document. Legacy fields (hub_id, algorithm, key_id,
/// public_key) always describe the active signing key for backward compatibility.
/// public_keys additionally lists the active key and, during a rollover overlap
/// window, the previous key. Keys are hex, matching the legacy public_key field;
/// public_key_b64 is provided as an alternate encoding.
pub(crate) fn public_key_document(state: &crate::http::AppState) -> serde_json::Value {
    use base64::Engine as _;
    let b64 = |bytes: [u8; 32]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let active = &state.signing_key;
    let mut keys = vec![json!({
        "key_id": active.key_id(),
        "public_key": active.public_key_hex(),
        "public_key_b64": b64(active.public_key_bytes()),
        "status": "active",
    })];
    if let Some(prev) = state.previous_signing_key.as_ref()
        && prev.key_id() != active.key_id()
    {
        keys.push(json!({
            "key_id": prev.key_id(),
            "public_key": prev.public_key_hex(),
            "public_key_b64": b64(prev.public_key_bytes()),
            "status": "previous",
        }));
    }
    json!({
        "hub_id": state.cfg.default_hub.id,
        "algorithm": "Ed25519",
        "key_id": active.key_id(),
        "public_key": active.public_key_hex(),
        "public_key_b64": b64(active.public_key_bytes()),
        "public_keys": keys,
    })
}

pub(crate) async fn console_applications(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ConsoleLangQuery>,
) -> Response {
    let locale = Locale::parse(query.lang.as_deref(), &state.cfg.server.default_locale);
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to(&format!("/console/login?lang={}", locale.html_lang()))
            .into_response();
    };
    if let Err(error) = crate::http::require_capability(
        &state,
        &session,
        OperatorCapability::Onboarding,
        "application.list",
    ) {
        return error.into_response();
    }
    Html(console::applications(
        locale,
        &session.operator,
        &session.csrf_token,
        &state.cfg.server,
        state.version,
    ))
    .into_response()
}

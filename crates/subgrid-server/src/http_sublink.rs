//! SubLink Android Companion Control Plane Support:
//! - RFC 8628 GitHub-style Operator Device Flow (`/api/v1/auth/device/*`)
//! - Password-encrypted SubLink Spoke QR / `.sublink` bundle generation
//!   (PBKDF2-HMAC-SHA256 210k + AES-256-GCM, AAD "sublink-config-v1")
//! - Bilingual frameless SSR page `/console/sublink` with:
//!   1. Console Pairing QR (`subgrid-console://v1/...` with pinned TLS leaf cert SHA-256)
//!   2. Pending SubLink Device Flow approvals (Approve / Deny, zero-JS)
//!   3. Encrypted Mobile Spoke QR generator (zero-JS)

use crate::console::{self, Locale, escape_html};
use crate::http::{
    ApiError, AppState, extract_locale, require_capability, require_session, verify_csrf,
};
use crate::http_m2::ConsoleLangQuery;
use axum::Json;
use axum::extract::{Form, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};
use rand::RngCore;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::num::NonZeroU32;
use subgrid_core::crypto::{decrypt_psk, encode_hex};
use subgrid_core::{Ipv4Cidr, SpokeBundleInput, build_spoke_config};
use subgrid_store::auth::constant_time_eq_str;
use subgrid_store::nodes::NodeRecord;
use subgrid_store::{OperatorCapability, Store};

pub const OPERATOR_DEVICE_FLOW_TTL_SECS: i64 = 300;
pub const OPERATOR_DEVICE_FLOW_INTERVAL_SECS: i64 = 3;
const MAX_PENDING_DEVICE_FLOWS: usize = 64;
const SUBLINK_KDF_ITERATIONS: u32 = 210_000;
const SUBLINK_AAD: &[u8] = b"sublink-config-v1";
const DEVICE_SESSION_TTL_SECS: i64 = 86_400 * 7; // 7 days

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorDeviceFlowStatus {
    Pending,
    Approved {
        session_token: String,
        csrf_token: String,
        operator_username: String,
        operator_role: String,
    },
    Denied,
    Consumed,
}

#[derive(Clone, Debug)]
pub struct OperatorDeviceFlowEntry {
    pub device_code: String,
    pub user_code: String,
    pub client_name: String,
    pub scope: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub status: OperatorDeviceFlowStatus,
}

#[derive(Default)]
pub struct OperatorDeviceFlowStore {
    by_device_code: HashMap<String, OperatorDeviceFlowEntry>,
    device_code_by_user_code: HashMap<String, String>,
}

impl OperatorDeviceFlowStore {
    fn prune_expired(&mut self, now: i64) {
        let expired: Vec<(String, String)> = self
            .by_device_code
            .iter()
            .filter(|(_, e)| {
                now > e.expires_at + 60 || matches!(e.status, OperatorDeviceFlowStatus::Consumed)
            })
            .map(|(dc, e)| (dc.clone(), e.user_code.clone()))
            .collect();
        for (dc, uc) in expired {
            self.by_device_code.remove(&dc);
            self.device_code_by_user_code.remove(&uc);
        }
    }

    pub fn start(
        &mut self,
        client_name: String,
        scope: String,
        now: i64,
    ) -> Result<OperatorDeviceFlowEntry, &'static str> {
        self.prune_expired(now);
        if self.by_device_code.len() >= MAX_PENDING_DEVICE_FLOWS {
            return Err("too many pending device authorization requests");
        }
        let device_code = random_hex_32();
        let user_code = random_user_code();
        let entry = OperatorDeviceFlowEntry {
            device_code: device_code.clone(),
            user_code: user_code.clone(),
            client_name,
            scope,
            created_at: now,
            expires_at: now + OPERATOR_DEVICE_FLOW_TTL_SECS,
            status: OperatorDeviceFlowStatus::Pending,
        };
        self.device_code_by_user_code
            .insert(user_code, device_code.clone());
        self.by_device_code.insert(device_code, entry.clone());
        Ok(entry)
    }

    pub fn list_pending(&mut self, now: i64) -> Vec<OperatorDeviceFlowEntry> {
        self.prune_expired(now);
        let mut out: Vec<OperatorDeviceFlowEntry> = self
            .by_device_code
            .values()
            .filter(|e| {
                matches!(e.status, OperatorDeviceFlowStatus::Pending) && now <= e.expires_at
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        out
    }

    pub fn approve(
        &mut self,
        user_code: &str,
        session_token: String,
        csrf_token: String,
        operator_username: String,
        operator_role: String,
        now: i64,
    ) -> Result<OperatorDeviceFlowEntry, &'static str> {
        self.prune_expired(now);
        let norm = normalize_user_code(user_code);
        let Some(dc) = self.device_code_by_user_code.get(&norm).cloned() else {
            return Err("device_flow_not_found");
        };
        let Some(entry) = self.by_device_code.get_mut(&dc) else {
            return Err("device_flow_not_found");
        };
        if now > entry.expires_at {
            return Err("expired_token");
        }
        if !matches!(entry.status, OperatorDeviceFlowStatus::Pending) {
            return Err("device_flow_not_pending");
        }
        entry.status = OperatorDeviceFlowStatus::Approved {
            session_token,
            csrf_token,
            operator_username,
            operator_role,
        };
        Ok(entry.clone())
    }

    pub fn deny(
        &mut self,
        user_code: &str,
        now: i64,
    ) -> Result<OperatorDeviceFlowEntry, &'static str> {
        self.prune_expired(now);
        let norm = normalize_user_code(user_code);
        let Some(dc) = self.device_code_by_user_code.get(&norm).cloned() else {
            return Err("device_flow_not_found");
        };
        let Some(entry) = self.by_device_code.get_mut(&dc) else {
            return Err("device_flow_not_found");
        };
        if now > entry.expires_at {
            return Err("expired_token");
        }
        if !matches!(entry.status, OperatorDeviceFlowStatus::Pending) {
            return Err("device_flow_not_pending");
        }
        entry.status = OperatorDeviceFlowStatus::Denied;
        Ok(entry.clone())
    }

    pub fn poll(&mut self, device_code: &str, now: i64) -> PollState {
        self.prune_expired(now);
        let Some(entry) = self.by_device_code.get_mut(device_code) else {
            return PollState::Expired;
        };
        if now > entry.expires_at {
            return PollState::Expired;
        }
        match &entry.status {
            OperatorDeviceFlowStatus::Pending => PollState::Pending,
            OperatorDeviceFlowStatus::Denied => PollState::Denied,
            OperatorDeviceFlowStatus::Consumed => PollState::Expired,
            OperatorDeviceFlowStatus::Approved {
                session_token,
                csrf_token,
                operator_username,
                operator_role,
            } => {
                let out = PollState::Approved {
                    session_token: session_token.clone(),
                    csrf_token: csrf_token.clone(),
                    operator_username: operator_username.clone(),
                    operator_role: operator_role.clone(),
                };
                entry.status = OperatorDeviceFlowStatus::Consumed;
                out
            }
        }
    }
}

pub enum PollState {
    Pending,
    Denied,
    Expired,
    Approved {
        session_token: String,
        csrf_token: String,
        operator_username: String,
        operator_role: String,
    },
}

fn random_hex_32() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    encode_hex(&bytes)
}

fn random_user_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(9);
    for (idx, b) in bytes.iter().enumerate() {
        if idx == 4 {
            out.push('-');
        }
        out.push(ALPHABET[(*b as usize) % ALPHABET.len()] as char);
    }
    out
}

fn normalize_user_code(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if clean.len() == 8 {
        format!("{}-{}", &clean[..4], &clean[4..])
    } else {
        raw.trim().to_ascii_uppercase()
    }
}

fn no_store_json(status: StatusCode, body: serde_json::Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    resp
}

// ============================================================================
// RFC 8628 Operator Device Flow API Endpoints
// ============================================================================

#[derive(Deserialize)]
pub struct OperatorDeviceStartReq {
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

pub async fn api_auth_device_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<OperatorDeviceStartReq>,
) -> Result<Response, ApiError> {
    let client_name = body
        .client_name
        .unwrap_or_else(|| "SubLink".to_owned())
        .trim()
        .chars()
        .take(64)
        .collect::<String>();
    let client_name = if client_name.is_empty() {
        "SubLink".to_owned()
    } else {
        client_name
    };
    let scope = body
        .scope
        .unwrap_or_else(|| "diagnostics".to_owned())
        .trim()
        .chars()
        .take(32)
        .collect::<String>();

    let now = state.now();
    let entry = {
        let mut df = state
            .operator_device_flows
            .lock()
            .expect("device flow lock");
        df.start(client_name, scope, now)
            .map_err(|msg| ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too_many_requests", msg))?
    };

    let base_url = detect_console_base_url(&state, &headers);
    let verification_uri = format!("{base_url}/console/sublink");

    Ok(no_store_json(
        StatusCode::OK,
        json!({
            "device_code": entry.device_code,
            "user_code": entry.user_code,
            "verification_uri": verification_uri,
            "expires_in": OPERATOR_DEVICE_FLOW_TTL_SECS,
            "interval": OPERATOR_DEVICE_FLOW_INTERVAL_SECS,
        }),
    ))
}

#[derive(Deserialize)]
pub struct OperatorDevicePollReq {
    pub device_code: String,
}

pub async fn api_auth_device_poll(
    State(state): State<AppState>,
    Json(body): Json<OperatorDevicePollReq>,
) -> Response {
    let now = state.now();
    let poll_state = {
        let mut df = state
            .operator_device_flows
            .lock()
            .expect("device flow lock");
        df.poll(body.device_code.trim(), now)
    };
    match poll_state {
        PollState::Pending => no_store_json(
            StatusCode::BAD_REQUEST,
            json!({
                "status": "pending",
                "error": "authorization_pending",
                "message": "waiting for operator approval in Subgrid Console",
            }),
        ),
        PollState::Denied => no_store_json(
            StatusCode::FORBIDDEN,
            json!({
                "status": "denied",
                "error": "access_denied",
                "message": "device authorization was denied",
            }),
        ),
        PollState::Expired => no_store_json(
            StatusCode::GONE,
            json!({
                "status": "expired",
                "error": "expired_token",
                "message": "device code expired or already consumed",
            }),
        ),
        PollState::Approved {
            session_token,
            csrf_token,
            operator_username,
            operator_role,
        } => no_store_json(
            StatusCode::OK,
            json!({
                "status": "approved",
                "session_token": session_token,
                "csrf_token": csrf_token,
                "operator": {
                    "username": operator_username,
                    "role": operator_role,
                },
            }),
        ),
    }
}

pub async fn api_auth_device_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "auth.device_flow.list",
    )?;
    let now = state.now();
    let pending = {
        let mut df = state
            .operator_device_flows
            .lock()
            .expect("device flow lock");
        df.list_pending(now)
    };
    let items: Vec<serde_json::Value> = pending
        .into_iter()
        .map(|e| {
            json!({
                "user_code": e.user_code,
                "client_name": e.client_name,
                "scope": e.scope,
                "created_at": e.created_at,
                "expires_at": e.expires_at,
            })
        })
        .collect();
    Ok(no_store_json(StatusCode::OK, json!({ "requests": items })))
}

pub async fn api_auth_device_approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(user_code): AxumPath<String>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "auth.device_flow.approve",
    )?;

    approve_device_flow_internal(&state, &session, &user_code)?;
    Ok(no_store_json(
        StatusCode::OK,
        json!({ "ok": true, "user_code": normalize_user_code(&user_code), "status": "approved" }),
    ))
}

pub async fn api_auth_device_deny(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(user_code): AxumPath<String>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "auth.device_flow.deny",
    )?;

    deny_device_flow_internal(&state, &session, &user_code)?;
    Ok(no_store_json(
        StatusCode::OK,
        json!({ "ok": true, "user_code": normalize_user_code(&user_code), "status": "denied" }),
    ))
}

fn approve_device_flow_internal(
    state: &AppState,
    session: &subgrid_store::auth::ActiveSession,
    user_code: &str,
) -> Result<(), ApiError> {
    let now = state.now();
    let issued = {
        let store = state.store.lock().expect("store lock");
        store
            .create_session(&session.operator, "password", DEVICE_SESSION_TTL_SECS, now)
            .map_err(ApiError::from_store)?
    };

    let approve_res = {
        let mut df = state
            .operator_device_flows
            .lock()
            .expect("device flow lock");
        df.approve(
            user_code,
            issued.raw_token,
            issued.csrf_token,
            session.operator.username.clone(),
            session.operator.access_level.as_str().to_owned(),
            now,
        )
    };

    match approve_res {
        Ok(entry) => {
            let store = state.store.lock().expect("store lock");
            let _ = store.record_audit(
                &session.operator.id,
                "auth.device_flow.approved",
                "session",
                &issued.session_id,
                "ok",
                &format!(
                    "approved SubLink device flow {} for {}",
                    entry.user_code, entry.client_name
                ),
                now,
            );
            Ok(())
        }
        Err(code) => {
            // Revoke the freshly created session so we never leak an orphan session
            let mut store = state.store.lock().expect("store lock");
            let _ = store.revoke_session_by_id(&issued.session_id, now);
            let status = match code {
                "expired_token" => StatusCode::GONE,
                "device_flow_not_found" => StatusCode::NOT_FOUND,
                _ => StatusCode::CONFLICT,
            };
            Err(ApiError::new(status, code, code))
        }
    }
}

fn deny_device_flow_internal(
    state: &AppState,
    session: &subgrid_store::auth::ActiveSession,
    user_code: &str,
) -> Result<(), ApiError> {
    let now = state.now();
    let res = {
        let mut df = state
            .operator_device_flows
            .lock()
            .expect("device flow lock");
        df.deny(user_code, now)
    };
    match res {
        Ok(entry) => {
            let store = state.store.lock().expect("store lock");
            let _ = store.record_audit(
                &session.operator.id,
                "auth.device_flow.denied",
                "device_flow",
                &entry.user_code,
                "denied",
                &format!(
                    "denied SubLink device flow {} for {}",
                    entry.user_code, entry.client_name
                ),
                now,
            );
            Ok(())
        }
        Err(code) => {
            let status = match code {
                "expired_token" => StatusCode::GONE,
                "device_flow_not_found" => StatusCode::NOT_FOUND,
                _ => StatusCode::CONFLICT,
            };
            Err(ApiError::new(status, code, code))
        }
    }
}

// ============================================================================
// Encrypted SubLink Spoke Config Envelope + QR Generation
// ============================================================================

#[derive(Serialize)]
struct SubLinkConfigPayload {
    name: String,
    local_id: u16,
    hub_id: u16,
    hub_name: String,
    hub_endpoint: String,
    virtual_subnet: String,
    local_tun_ip: String,
    allowed_src: String,
    psk: String,
    obfuscate: bool,
    local_tun_mtu: u16,
    keepalive_secs: u16,
    remote_routes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    console_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    console_cert_sha256: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EncryptedSubLinkEnvelope {
    pub format: String,
    pub kdf: String,
    pub iterations: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

pub fn encrypt_sublink_envelope(
    plaintext_json: &[u8],
    passphrase: &str,
    iterations: u32,
) -> Result<(EncryptedSubLinkEnvelope, String), String> {
    if passphrase.len() < 4 {
        return Err("passphrase must be at least 4 characters".to_owned());
    }
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let mut derived_key = [0u8; 32];
    let iter_nz = NonZeroU32::new(iterations.max(10_000))
        .ok_or_else(|| "invalid iteration count".to_owned())?;
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter_nz,
        &salt,
        passphrase.as_bytes(),
        &mut derived_key,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &derived_key)
        .map_err(|_| "failed to initialize AES-256-GCM key".to_owned())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext_json.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(SUBLINK_AAD), &mut in_out)
        .map_err(|_| "AES-256-GCM encryption failed".to_owned())?;

    let envelope = EncryptedSubLinkEnvelope {
        format: "sublink_config_v1".to_owned(),
        kdf: "pbkdf2-sha256".to_owned(),
        iterations: iter_nz.get(),
        salt: URL_SAFE_NO_PAD.encode(salt),
        nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
        ciphertext: URL_SAFE_NO_PAD.encode(&in_out),
    };
    let env_json = serde_json::to_string(&envelope).map_err(|e| e.to_string())?;
    let uri = format!(
        "sublink://v1/{}",
        URL_SAFE_NO_PAD.encode(env_json.as_bytes())
    );
    Ok((envelope, uri))
}

pub fn render_qr_svg(content: &str) -> Result<String, String> {
    // Use EcLevel::L for long encrypted sublink://v1/... URIs so modules stay
    // larger and dramatically easier for phone cameras to scan off screens.
    let ec = if content.len() > 260 {
        EcLevel::L
    } else {
        EcLevel::M
    };
    let size = if content.len() > 260 { 380 } else { 260 };
    let code = QrCode::with_error_correction_level(content.as_bytes(), ec)
        .map_err(|e| format!("QR encode error: {e}"))?;
    let svg_str = code
        .render::<svg::Color<'_>>()
        .min_dimensions(size, size)
        .max_dimensions(size, size)
        .quiet_zone(true)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(svg_str)
}

fn detect_console_base_url(state: &AppState, headers: &HeaderMap) -> String {
    let scheme = if state.cfg.server.tls_cert.is_some() {
        "https"
    } else {
        "http"
    };
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let host = host.trim();
        if !host.is_empty() {
            return format!("{scheme}://{host}");
        }
    }
    format!("{scheme}://{}", state.cfg.server.console_bind)
}

fn build_console_pairing_uri(state: &AppState, headers: &HeaderMap) -> (String, String) {
    let base_url = detect_console_base_url(state, headers);
    let payload = json!({
        "console_url": base_url,
        "cert_sha256": state.tls_cert_sha256,
    });
    let encoded = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    (base_url, format!("subgrid-console://v1/{encoded}"))
}

fn generate_node_sublink_bundle(
    state: &AppState,
    store: &Store,
    node_id: &str,
    passphrase: &str,
    include_console: bool,
    headers: &HeaderMap,
) -> Result<(NodeRecord, EncryptedSubLinkEnvelope, String, String), ApiError> {
    let nws = store
        .get_node_with_secret(node_id)
        .map_err(ApiError::from_store)?;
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

    // Validate via standard Subnetra spoke compiler first
    let compiled = build_spoke_config(&SpokeBundleInput {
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
        psk: psk.clone(),
        local_routes: nws.node.exports.clone(),
        remote_routes: remote_routes.clone(),
    })
    .map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "config_compile_failed",
            e.to_string(),
        )
    })?;

    let console_url = if include_console {
        Some(detect_console_base_url(state, headers))
    } else {
        None
    };

    let payload = SubLinkConfigPayload {
        name: nws.node.name.clone(),
        local_id: compiled.local_id,
        hub_id: hub.local_id,
        hub_name: hub.id.clone(),
        hub_endpoint: hub.endpoint.clone(),
        virtual_subnet: compiled.virtual_subnet.clone(),
        local_tun_ip: compiled
            .local_tun_ip
            .clone()
            .unwrap_or_else(|| nws.node.overlay_ip.clone()),
        allowed_src: compiled.virtual_subnet.clone(),
        psk,
        obfuscate: compiled.obfuscate,
        local_tun_mtu: compiled.local_tun_mtu,
        keepalive_secs: 20,
        remote_routes,
        console_url,
        console_cert_sha256: if include_console {
            state.tls_cert_sha256.clone()
        } else {
            None
        },
    };
    let payload_bytes = serde_json::to_vec(&payload).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "encode_failed",
            e.to_string(),
        )
    })?;
    let (envelope, uri) =
        encrypt_sublink_envelope(&payload_bytes, passphrase, SUBLINK_KDF_ITERATIONS)
            .map_err(|msg| ApiError::new(StatusCode::BAD_REQUEST, "invalid_passphrase", msg))?;
    let qr_svg = render_qr_svg(&uri)
        .map_err(|msg| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "qr_failed", msg))?;
    Ok((nws.node, envelope, uri, qr_svg))
}

#[derive(Deserialize)]
pub struct CreateSubLinkBundleReq {
    pub passphrase: String,
    #[serde(default = "default_true")]
    pub include_console: bool,
}

fn default_true() -> bool {
    true
}

pub async fn api_node_sublink_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
    Json(body): Json<CreateSubLinkBundleReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Onboarding,
        "sublink.bundle.create",
    )?;

    let (node, envelope, uri, qr_svg) = {
        let store = state.store.lock().expect("store lock");
        let res = generate_node_sublink_bundle(
            &state,
            &store,
            &node_id,
            &body.passphrase,
            body.include_console,
            &headers,
        )?;
        let _ = store.record_audit(
            &session.operator.id,
            "sublink.bundle.create",
            "node",
            &res.0.id,
            "ok",
            &format!(
                "generated encrypted SubLink QR bundle for {} (include_console={})",
                res.0.name, body.include_console
            ),
            state.now(),
        );
        res
    };

    Ok(no_store_json(
        StatusCode::OK,
        json!({
            "node_id": node.id,
            "node_name": node.name,
            "uri": uri,
            "envelope": envelope,
            "qr_svg": qr_svg,
        }),
    ))
}

// ============================================================================
// Bilingual Frameless SSR Console Page: /console/sublink
// ============================================================================

struct GeneratedQrView {
    node_name: String,
    overlay_ip: String,
    uri: String,
    envelope_json: String,
    qr_svg: String,
}

pub async fn console_sublink(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ConsoleLangQuery>,
) -> Response {
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to("/console/login").into_response();
    };
    let locale = extract_locale(&state, q.lang.as_deref());
    render_sublink_console_response(&state, &session, &headers, locale, None, None)
}

#[derive(Deserialize)]
pub struct ConsoleSubLinkQrForm {
    pub _csrf: String,
    pub node_id: String,
    pub passphrase: String,
    pub include_console: Option<String>,
    pub lang: Option<String>,
}

pub async fn console_sublink_generate_qr(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ConsoleSubLinkQrForm>,
) -> Response {
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to("/console/login").into_response();
    };
    let locale = extract_locale(&state, form.lang.as_deref());
    if !constant_time_eq_str(&form._csrf, &session.csrf_token) {
        return render_sublink_console_response(
            &state,
            &session,
            &headers,
            locale,
            None,
            Some("CSRF verification failed; please refresh and try again."),
        );
    }
    if !session
        .operator
        .access()
        .allows(OperatorCapability::Onboarding)
    {
        return render_sublink_console_response(
            &state,
            &session,
            &headers,
            locale,
            None,
            Some("Onboarding capability is required to generate Spoke QR configs."),
        );
    }

    let include_console = form.include_console.is_some();
    let res = {
        let store = state.store.lock().expect("store lock");
        let r = generate_node_sublink_bundle(
            &state,
            &store,
            &form.node_id,
            &form.passphrase,
            include_console,
            &headers,
        );
        if let Ok((ref node, _, _, _)) = r {
            let _ = store.record_audit(
                &session.operator.id,
                "sublink.bundle.create",
                "node",
                &node.id,
                "ok",
                &format!(
                    "generated encrypted SubLink QR bundle in console for {}",
                    node.name
                ),
                state.now(),
            );
        }
        r
    };

    match res {
        Ok((node, envelope, uri, qr_svg)) => {
            let envelope_json = serde_json::to_string_pretty(&envelope).unwrap_or_default();
            let generated = GeneratedQrView {
                node_name: node.name,
                overlay_ip: node.overlay_ip,
                uri,
                envelope_json,
                qr_svg,
            };
            let mut resp = render_sublink_console_response(
                &state,
                &session,
                &headers,
                locale,
                Some(generated),
                None,
            );
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, private"),
            );
            resp
        }
        Err(_) => render_sublink_console_response(
            &state,
            &session,
            &headers,
            locale,
            None,
            Some(
                "Failed to generate encrypted QR bundle; verify passphrase (min 4 chars) and node state.",
            ),
        ),
    }
}

#[derive(Deserialize)]
pub struct ConsoleDeviceActionForm {
    pub _csrf: String,
    pub lang: Option<String>,
}

pub async fn console_sublink_device_approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(user_code): AxumPath<String>,
    Form(form): Form<ConsoleDeviceActionForm>,
) -> Response {
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to("/console/login").into_response();
    };
    let lang = form.lang.as_deref().unwrap_or("zh-CN");
    if constant_time_eq_str(&form._csrf, &session.csrf_token)
        && session
            .operator
            .access()
            .allows(OperatorCapability::Diagnostics)
    {
        let _ = approve_device_flow_internal(&state, &session, &user_code);
    }
    Redirect::to(&format!("/console/sublink?lang={lang}")).into_response()
}

pub async fn console_sublink_device_deny(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(user_code): AxumPath<String>,
    Form(form): Form<ConsoleDeviceActionForm>,
) -> Response {
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to("/console/login").into_response();
    };
    let lang = form.lang.as_deref().unwrap_or("zh-CN");
    if constant_time_eq_str(&form._csrf, &session.csrf_token)
        && session
            .operator
            .access()
            .allows(OperatorCapability::Diagnostics)
    {
        let _ = deny_device_flow_internal(&state, &session, &user_code);
    }
    Redirect::to(&format!("/console/sublink?lang={lang}")).into_response()
}

fn render_sublink_console_response(
    state: &AppState,
    session: &subgrid_store::auth::ActiveSession,
    headers: &HeaderMap,
    locale: Locale,
    generated: Option<GeneratedQrView>,
    error_msg: Option<&str>,
) -> Response {
    let zh = locale == Locale::ZhCn;
    let t = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let lang = locale.html_lang();
    let now = state.now();

    let (console_url, console_qr_uri) = build_console_pairing_uri(state, headers);
    let console_qr_svg = render_qr_svg(&console_qr_uri).unwrap_or_default();

    let pending = {
        let mut df = state
            .operator_device_flows
            .lock()
            .expect("device flow lock");
        df.list_pending(now)
    };
    let nodes = {
        let store = state.store.lock().expect("store lock");
        store
            .list_nodes(Some(&state.cfg.default_hub.id))
            .unwrap_or_default()
    };

    let mut body = String::new();
    body.push_str(&format!(
        r#"<div class="sg-pagehead"><div><h1>{}</h1><p class="sg-sub">{}</p></div></div>"#,
        t("SubLink Mobile Companion", "SubLink 移动端接入"),
        t(
            "Approve mobile monitoring and diagnostics here. To join the network, use an encrypted node code. For access to an application, open Applications.",
            "授权手机监控与诊断网络，或为手机生成加密的网络配置。若要使用应用服务，请前往应用管理。"
        )
    ));

    if let Some(err) = error_msg {
        body.push_str(&format!(
            r#"<div class="sg-alert sg-bad" role="alert">{}</div>"#,
            escape_html(err)
        ));
    }

    // Section 1: Pending Device Flow Approvals
    body.push_str(&format!(
        r#"<section class="sg-card"><h2>{}</h2><p class="sg-muted">{}</p>"#,
        t("Pending Device Authorizations (RFC 8628)", "待审批的移动管理请求"),
        t(
            "Verify the 8-character code displayed on SubLink before approving read-only monitoring & diagnostics access.",
            "请核对 SubLink 手机端显示的 8 位授权码，确认无误后点击批准（授予监控与诊断会话）。"
        )
    ));
    if pending.is_empty() {
        body.push_str(&format!(
            r#"<p class="sg-empty">{}</p>"#,
            t(
                "No pending SubLink device authorization requests. Refresh this page after starting Device Flow on your phone.",
                "暂无待审批请求。请先在手机上申请管理授权，然后刷新本页核对授权码。"
            )
        ));
    } else {
        body.push_str(r#"<div class="sg-table-wrap"><table class="sg-table"><thead><tr>"#);
        body.push_str(&format!(
            "<th>{}</th><th>{}</th><th>{}</th><th>{}</th>",
            t("User Code", "授权码"),
            t("Device", "设备"),
            t("Expires In", "剩余时间"),
            t("Action", "操作")
        ));
        body.push_str("</tr></thead><tbody>");
        for req in &pending {
            let rem = (req.expires_at - now).max(0);
            body.push_str(&format!(
                r#"<tr>
                  <td><strong style="font-family:monospace;font-size:1.15em;letter-spacing:0.12em;">{uc}</strong></td>
                  <td>{client}</td>
                  <td><code>{rem}s</code></td>
                  <td style="display:flex;gap:0.5rem;">
                    <form method="post" action="/console/sublink/device/{uc}/approve">
                      <input type="hidden" name="_csrf" value="{csrf}">
                      <input type="hidden" name="lang" value="{lang}">
                      <button type="submit" class="sg-btn sg-btn-primary">{approve}</button>
                    </form>
                    <form method="post" action="/console/sublink/device/{uc}/deny">
                      <input type="hidden" name="_csrf" value="{csrf}">
                      <input type="hidden" name="lang" value="{lang}">
                      <button type="submit" class="sg-btn sg-btn-danger">{deny}</button>
                    </form>
                  </td>
                </tr>"#,
                uc = escape_html(&req.user_code),
                client = escape_html(&req.client_name),
                csrf = escape_html(&session.csrf_token),
                approve = t("Approve", "批准"),
                deny = t("Deny", "拒绝"),
            ));
        }
        body.push_str("</tbody></table></div>");
    }
    body.push_str("</section>");

    // Section 2: Console Pairing QR Code
    let pin_html = state
        .tls_cert_sha256
        .as_deref()
        .map(|fp| {
            format!(
                r#"<p class="sg-muted" style="word-break:break-all;">TLS SHA-256: <code>{}</code></p>"#,
                escape_html(fp)
            )
        })
        .unwrap_or_default();

    body.push_str(&format!(
        r#"<section class="sg-card">
          <h2>{title}</h2>
          <p class="sg-muted">{desc}</p>
          <div style="display:flex;flex-wrap:wrap;gap:1.5rem;align-items:center;margin-top:1rem;">
            <div style="background:#fff;padding:12px;border-radius:14px;display:inline-block;line-height:0;">{svg}</div>
            <div style="flex:1;min-width:240px;">
              <p><strong>{url_label}:</strong> <code>{url}</code></p>
              {pin_html}
              <p class="sg-muted">{hint}</p>
            </div>
          </div>
        </section>"#,
        title = t("Console Pairing QR (Private Overlay Only)", "管理控制台扫码接入（仅限内网）"),
        desc = t(
            "Open SubLink → Console → Scan Console QR to bind this private control plane and start Device Flow.",
            "打开 SubLink → 控制台 → 扫码接入控制台，即可自动绑定本内网控制面与 TLS 证书指纹并发起管理授权申请。"
        ),
        svg = console_qr_svg,
        url_label = t("Private Console URL", "内网控制台地址"),
        url = escape_html(&console_url),
        hint = t(
            "Includes the server's TLS certificate SHA-256 pin so SubLink trusts self-signed private-overlay TLS 1.3 certificates.",
            "二维码内已包含本机 TLS 证书 SHA-256 指纹，SubLink 可直接校验并信任自签名内网 TLS 1.3 证书。"
        ),
    ));

    // Section 3: Encrypted Mobile Spoke QR Generator
    if session
        .operator
        .access()
        .allows(OperatorCapability::Onboarding)
    {
        let mut options = String::new();
        for n in &nodes {
            options.push_str(&format!(
                r#"<option value="{id}">{name} ({ip})</option>"#,
                id = escape_html(&n.id),
                name = escape_html(&n.name),
                ip = escape_html(&n.overlay_ip),
            ));
        }

        body.push_str(&format!(
            r#"<section class="sg-card">
              <h2>{title}</h2>
              <p class="sg-muted">{desc}</p>
              <form method="post" action="/console/sublink/qr" class="sg-form" style="margin-top:1rem;max-width:520px;">
                <input type="hidden" name="_csrf" value="{csrf}">
                <input type="hidden" name="lang" value="{lang}">
                <label class="sg-field"><span>{node_label}</span>
                  <select name="node_id" required>{options}</select>
                </label>
                <label class="sg-field"><span>{pass_label}</span>
                  <input type="password" name="passphrase" minlength="4" required autocomplete="new-password" placeholder="{pass_ph}">
                </label>
                <label style="display:flex;align-items:center;gap:0.5rem;margin:0.5rem 0;">
                  <input type="checkbox" name="include_console" value="1" checked>
                  <span>{inc_label}</span>
                </label>
                <button type="submit" class="sg-btn sg-btn-primary">{btn}</button>
              </form>"#,
            title = t("Generate Encrypted Spoke QR", "生成手机入网二维码"),
            desc = t(
                "Encrypts the selected node's Subnetra configuration with PBKDF2-HMAC-SHA256 + AES-256-GCM. SubLink will prompt for this passphrase to confirm.",
                "用密码加密所选节点的网络配置。手机扫码或导入时需要输入同一密码，请单独传递密码。"
            ),
            csrf = escape_html(&session.csrf_token),
            node_label = t("Select Spoke Node", "选择网络节点"),
            pass_label = t("Encryption Passphrase", "配置加密密码"),
            pass_ph = t("At least 4 characters", "至少 4 位密码"),
            inc_label = t("Embed private Console URL & TLS fingerprint", "内嵌内网控制台地址与 TLS 证书指纹"),
            btn = t("Generate Encrypted QR", "生成加密二维码"),
        ));

        if let Some(generated_qr) = generated {
            body.push_str(&format!(
                r#"<div style="margin-top:1.5rem;padding-top:1.25rem;border-top:1px solid var(--sg-border, #2a3342);display:flex;flex-wrap:wrap;gap:1.5rem;align-items:flex-start;">
                  <div style="background:#fff;padding:12px;border-radius:14px;display:inline-block;line-height:0;">{svg}</div>
                  <div style="flex:1;min-width:260px;">
                    <p><strong>{node}</strong> <code>{ip}</code></p>
                    <p class="sg-muted">{scan_hint}</p>
                    <details style="margin-top:0.75rem;">
                      <summary>{show_raw}</summary>
                      <p style="margin:0.5rem 0;"><strong>URI:</strong></p>
                      <textarea readonly rows="3" style="width:100%;font-family:monospace;font-size:12px;">{uri}</textarea>
                      <p style="margin:0.5rem 0;"><strong>.sublink JSON:</strong></p>
                      <textarea readonly rows="5" style="width:100%;font-family:monospace;font-size:12px;">{env}</textarea>
                    </details>
                  </div>
                </div>"#,
                svg = generated_qr.qr_svg,
                node = escape_html(&generated_qr.node_name),
                ip = escape_html(&generated_qr.overlay_ip),
                scan_hint = t(
                    "Scan in SubLink (+ → Scan QR) and enter the passphrase you just set.",
                    "在 SubLink 首页点击右上角「+ → 扫码配置」，扫描此二维码并输入刚才设置的密码即可导入。"
                ),
                show_raw = t("Show encrypted URI / .sublink JSON for file import", "展开加密 URI / .sublink JSON（用于文件或文本导入）"),
                uri = escape_html(&generated_qr.uri),
                env = escape_html(&generated_qr.envelope_json),
            ));
        }

        body.push_str("</section>");
    }

    let html = console::render_shell(
        t("SubLink Mobile", "SubLink 移动端"),
        locale,
        state.version,
        "sublink",
        Some(&session.operator),
        Some(&session.csrf_token),
        &body,
    );
    Html(html).into_response()
}

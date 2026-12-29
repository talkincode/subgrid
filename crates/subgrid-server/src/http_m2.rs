//! M2 HTTP/HTTPS API and SSR console handlers:
//! - Node CRUD (preserving /32 IP & encrypted PSK on rename/retype)
//! - LAN Groups CRUD & exported subnet validation
//! - Atomic Hub config.json compile, --check, swap, supervised restart & rollback
//! - Single-use offline onboarding bundles (RouterOS .rsc + JSON)
//! - Two-step review execution for high-risk M2 mutations

use crate::console;
use crate::http::{
    ApiError, AppState, extract_locale, require_capability, require_session,
    require_step_up_if_enrolled, verify_csrf,
};
use crate::reload::{self, ReloadError};
use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subgrid_core::crypto::decrypt_psk;
use subgrid_core::{
    Ipv4Cidr, NodeType, SpokeBundleInput, SpokeScriptPlatform, build_spoke_config,
    render_routeros_rsc, render_spoke_provision_script,
};
use subgrid_store::auth::{ActiveSession, DEFAULT_REVIEW_TTL_SECS, PendingReview};
use subgrid_store::nodes::{
    BundleFormat, DEFAULT_BUNDLE_TTL_SECS, DEFAULT_IP_QUARANTINE_SECS, NewNode, NodeUpdate,
};
use subgrid_store::{OperatorCapability, StoreError};

// ---------------------------------------------------------------------------
// SSR Console Views (M2)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ConsoleLangQuery {
    pub lang: Option<String>,
    pub tab: Option<String>,
}

pub async fn console_nodes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ConsoleLangQuery>,
) -> Response {
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to("/console/login").into_response();
    };
    let locale = extract_locale(&state, q.lang.as_deref());
    let store = state.store.lock().expect("store lock");
    let nodes = store
        .list_nodes(Some(&state.cfg.default_hub.id))
        .unwrap_or_default();
    let groups = store
        .list_lan_groups(Some(&state.cfg.default_hub.id))
        .unwrap_or_default();
    Html(console::render_nodes(
        &state.cfg,
        state.version,
        locale,
        &session.operator,
        &session.csrf_token,
        &nodes,
        &groups,
        q.tab.as_deref(),
    ))
    .into_response()
}

pub async fn console_hub(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ConsoleLangQuery>,
) -> Response {
    let Ok(session) = require_session(&state, &headers) else {
        return Redirect::to("/console/login").into_response();
    };
    let locale = extract_locale(&state, q.lang.as_deref());
    let store = state.store.lock().expect("store lock");
    let hub = store.get_hub(&state.cfg.default_hub.id).ok();
    let compiled =
        reload::compile_hub_config(&store, &state.master_key, &state.cfg.default_hub.id).ok();
    let snapshots = store
        .list_reload_snapshots(&state.cfg.default_hub.id, 20)
        .unwrap_or_default();
    let bundles = store.list_offline_bundles(None, 30).unwrap_or_default();
    let now = state.now();
    Html(console::render_hub(
        &state.cfg,
        state.version,
        locale,
        &session.operator,
        &session.csrf_token,
        hub.as_ref(),
        compiled.as_ref(),
        &snapshots,
        &bundles,
        now,
    ))
    .into_response()
}

// ---------------------------------------------------------------------------
// Node CRUD API
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateNodeReq {
    pub hub_id: Option<String>,
    pub name: String,
    pub display_name: String,
    pub node_type: NodeType,
    pub mtu: Option<u16>,
    #[serde(default)]
    pub exports: Vec<String>,
}

pub async fn api_nodes_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "node.list",
    )?;
    let store = state.store.lock().expect("store lock");
    let nodes = store
        .list_nodes(Some(&state.cfg.default_hub.id))
        .map_err(ApiError::from_store)?;
    Ok(Json(json!({ "nodes": nodes })).into_response())
}

pub async fn api_nodes_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "node.get",
    )?;
    let store = state.store.lock().expect("store lock");
    let node = store.get_node(&node_id).map_err(ApiError::from_store)?;
    Ok(Json(json!({ "node": node })).into_response())
}

pub async fn api_nodes_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateNodeReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Onboarding,
        "node.create",
    )?;
    if !req.exports.is_empty() {
        require_capability(
            &state,
            &session,
            OperatorCapability::Routing,
            "node.create.exports",
        )?;
    }

    let hub_id = req
        .hub_id
        .unwrap_or_else(|| state.cfg.default_hub.id.clone());
    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    let node = store
        .create_node(
            &state.master_key,
            NewNode {
                hub_id,
                name: req.name,
                display_name: req.display_name,
                node_type: req.node_type,
                mtu: req.mtu,
                exports: req.exports,
            },
            now,
        )
        .map_err(|e| {
            let _ = store.record_audit(
                &session.operator.id,
                "node.create",
                "node",
                "",
                "failed",
                &e.to_string(),
                now,
            );
            ApiError::from_store(e)
        })?;

    let _ = store.record_audit(
        &session.operator.id,
        "node.create",
        "node",
        &node.id,
        "ok",
        &format!(
            "name={} type={} peer_id={} ip={}",
            node.name,
            node.node_type.as_str(),
            node.peer_id,
            node.overlay_ip
        ),
        now,
    );
    Ok((StatusCode::CREATED, Json(json!({ "node": node }))).into_response())
}

pub async fn api_nodes_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
    Json(update): Json<NodeUpdate>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::NodeProfile,
        "node.update",
    )?;
    if update.exports.is_some() {
        require_capability(
            &state,
            &session,
            OperatorCapability::Routing,
            "node.update.exports",
        )?;
    }

    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    let node = store.update_node(&node_id, update, now).map_err(|e| {
        let _ = store.record_audit(
            &session.operator.id,
            "node.update",
            "node",
            &node_id,
            "failed",
            &e.to_string(),
            now,
        );
        ApiError::from_store(e)
    })?;

    let _ = store.record_audit(
        &session.operator.id,
        "node.update",
        "node",
        &node.id,
        "ok",
        &format!(
            "name={} type={} status={} ip={} (preserved)",
            node.name,
            node.node_type.as_str(),
            node.status,
            node.overlay_ip
        ),
        now,
    );
    Ok(Json(json!({ "node": node })).into_response())
}

pub async fn api_nodes_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::NodeProfile,
        "node.delete",
    )?;
    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    require_step_up_if_enrolled(&store, &session, "node.delete", &node_id, now)?;

    let deleted = store
        .delete_node(&node_id, DEFAULT_IP_QUARANTINE_SECS, now)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "node.delete",
        "node",
        &deleted.id,
        "ok",
        &format!("deleted name={} ip={}", deleted.name, deleted.overlay_ip),
        now,
    );
    Ok(Json(json!({ "ok": true, "deleted": deleted })).into_response())
}

// ---------------------------------------------------------------------------
// LAN Groups CRUD API
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateLanGroupReq {
    pub hub_id: Option<String>,
    pub name: String,
    pub member_node_ids: Vec<String>,
}

#[derive(Deserialize)]
pub struct UpdateLanGroupReq {
    pub name: Option<String>,
    pub member_node_ids: Option<Vec<String>>,
}

pub async fn api_lan_groups_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "lan_group.list",
    )?;
    let store = state.store.lock().expect("store lock");
    let groups = store
        .list_lan_groups(Some(&state.cfg.default_hub.id))
        .map_err(ApiError::from_store)?;
    Ok(Json(json!({ "lan_groups": groups })).into_response())
}

pub async fn api_lan_groups_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateLanGroupReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Routing,
        "lan_group.create",
    )?;
    let hub_id = req
        .hub_id
        .unwrap_or_else(|| state.cfg.default_hub.id.clone());
    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    let group = store
        .create_lan_group(&hub_id, &req.name, &req.member_node_ids, now)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "lan_group.create",
        "lan_group",
        &group.id,
        "ok",
        &format!("name={} members={:?}", group.name, group.member_names),
        now,
    );
    Ok((StatusCode::CREATED, Json(json!({ "lan_group": group }))).into_response())
}

pub async fn api_lan_groups_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(group_id): AxumPath<String>,
    Json(req): Json<UpdateLanGroupReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Routing,
        "lan_group.update",
    )?;
    let now = state.now();
    let mut store = state.store.lock().expect("store lock");
    let group = store
        .update_lan_group(
            &group_id,
            req.name.as_deref(),
            req.member_node_ids.as_deref(),
        )
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "lan_group.update",
        "lan_group",
        &group.id,
        "ok",
        &format!("name={} members={:?}", group.name, group.member_names),
        now,
    );
    Ok(Json(json!({ "lan_group": group })).into_response())
}

pub async fn api_lan_groups_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(group_id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Routing,
        "lan_group.delete",
    )?;
    let now = state.now();
    let store = state.store.lock().expect("store lock");
    let deleted = store
        .delete_lan_group(&group_id)
        .map_err(ApiError::from_store)?;
    let _ = store.record_audit(
        &session.operator.id,
        "lan_group.delete",
        "lan_group",
        &deleted.id,
        "ok",
        &format!("deleted name={}", deleted.name),
        now,
    );
    Ok(Json(json!({ "ok": true, "deleted": deleted })).into_response())
}

// ---------------------------------------------------------------------------
// Hub Reload Status, Direct Reload & Two-Step Review
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct ReloadQuery {
    compact: Option<bool>,
}

pub async fn api_hub_reload_status(
    State(state): State<AppState>,
    Query(query): Query<ReloadQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "hub.reload.status",
    )?;
    let store = state.store.lock().expect("store lock");
    let hub = store
        .get_hub(&state.cfg.default_hub.id)
        .map_err(ApiError::from_store)?;
    let compiled = reload::compile_hub_config(&store, &state.master_key, &hub.id)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "compile_failed", e))?;
    let compact = query.compact.unwrap_or(false);
    let snapshots = store
        .list_reload_snapshots(&hub.id, if compact { 1 } else { 20 })
        .map_err(ApiError::from_store)?;
    drop(store);
    let preview = reload::preview(&state.cfg.default_hub, hub.config_revision, &compiled)
        .ok()
        .map(|(_, view)| view);
    if compact {
        return Ok(Json(
            json!({"preview":preview,"last_status":snapshots.first().map(|s|&s.status)}),
        )
        .into_response());
    }
    Ok(Json(json!({
        "hub": hub,
        "preview":preview,
        "candidate": {
            "hub_role": compiled.hub_role,
            "peer_count": compiled.peer_count,
            "config_sha256": compiled.config_sha256,
        },
        "snapshots": snapshots,
    }))
    .into_response())
}

fn map_reload_err(err: ReloadError) -> ApiError {
    match err {
        ReloadError::StaleReview => ApiError::new(
            StatusCode::CONFLICT,
            "stale_review",
            "Hub configuration changed. Review again.",
        ),
        ReloadError::CompileFailed(msg) => {
            ApiError::new(StatusCode::BAD_REQUEST, "compile_failed", msg)
        }
        ReloadError::CheckFailed(msg) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "check_failed",
            format!("validator --check failed before swap: {msg}"),
        ),
        ReloadError::IoFailed(msg) => {
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "io_failed", msg)
        }
        ReloadError::ReloadRolledBack {
            reason,
            rollback_ok,
        } => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "reload_rolled_back",
            format!("live reload failed ({reason}); rollback_ok={rollback_ok}"),
        ),
    }
}

pub async fn api_hub_reload(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(&state, &session, OperatorCapability::Routing, "hub.reload")?;
    let now = state.now();
    {
        let store = state.store.lock().expect("store lock");
        require_step_up_if_enrolled(
            &store,
            &session,
            "hub.reload",
            &state.cfg.default_hub.id,
            now,
        )?;
    }

    let outcome = reload::execute_atomic_reload(
        &state.cfg.default_hub,
        &state.store,
        &state.master_key,
        &session.operator.id,
        now,
    )
    .await
    .inspect_err(|err| {
        if let reload::ReloadError::ReloadRolledBack {
            reason,
            rollback_ok,
        } = err
        {
            crate::alerts::notify_reload_rolled_back(
                &state,
                &state.cfg.default_hub.id,
                &session.operator.id,
                reason,
                *rollback_ok,
            );
        }
    })
    .map_err(map_reload_err)?;

    Ok(Json(json!({ "ok": true, "reload": outcome })).into_response())
}

// ---------------------------------------------------------------------------
// Two-Step Review for High-Risk M2 Mutations (Node Retype/Delete, Hub Reload)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum M2ReviewMutation {
    Management(crate::guard::Policy),
    LinkRotate {
        node_id: String,
        psk_version: u32,
        revision: i64,
    },
    LinkRetire {
        node_id: String,
        psk_version: u32,
        revision: i64,
    },
    NodeRetype {
        node_id: String,
        node_type: NodeType,
        mtu: Option<u16>,
    },
    NodeDelete {
        node_id: String,
    },
    HubReload {
        hub_id: String,
        #[serde(default)]
        binding: Option<reload::ReviewBinding>,
    },
}

pub async fn api_nodes_review(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut mutation): Json<M2ReviewMutation>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;

    let mut preview = None;
    let (action, target_type, target_id, summary) = match &mutation {
        M2ReviewMutation::Management(policy) => {
            crate::guard::authorize(&state, &session, "management.review")?;
            let store = state.store.lock().expect("store lock");
            let doc = policy
                .validate_next(&store, &state.cfg.default_hub.id)
                .map_err(ApiError::from_store)?;
            (
                "management.publish",
                "node",
                policy.node_id.clone(),
                format!(
                    "Publish signed default-deny ingress for {} at revision {}. Install on the target spoke. Allowed sources and services: {}",
                    doc["destination"], policy.revision, doc["grants"]
                ),
            )
        }
        M2ReviewMutation::LinkRotate {
            node_id,
            psk_version,
            revision,
        }
        | M2ReviewMutation::LinkRetire {
            node_id,
            psk_version,
            revision,
        } => {
            crate::guard::authorize(&state, &session, "link.review")?;
            require_capability(
                &state,
                &session,
                OperatorCapability::Onboarding,
                "link.review",
            )?;
            let store = state.store.lock().expect("store lock");
            let node = store.get_node(node_id).map_err(ApiError::from_store)?;
            let hub = store
                .get_hub(&state.cfg.default_hub.id)
                .map_err(ApiError::from_store)?;
            let retire = matches!(mutation, M2ReviewMutation::LinkRetire { .. });
            if node.hub_id != hub.id
                || node.psk_version != *psk_version
                || hub.config_revision != *revision
                || (!retire && node.status == "suspended")
            {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "stale_link",
                    "refresh node and Hub versions",
                ));
            }
            let (action, verb) = if retire {
                (
                    "link.retire",
                    "Permanently delete the node and quarantine its address",
                )
            } else {
                (
                    "link.rotate",
                    "Replace the PSK and reprovision the spoke with a new bundle",
                )
            };
            (
                action,
                "node",
                node_id.clone(),
                format!(
                    "{verb}. Node {} ({}) key v{psk_version}, Hub revision {revision}. Revoke sync and outstanding downloads. Restart Hub with a brief interruption.",
                    node.name, node.overlay_ip
                ),
            )
        }
        M2ReviewMutation::NodeRetype {
            node_id, node_type, ..
        } => {
            require_capability(
                &state,
                &session,
                OperatorCapability::NodeProfile,
                "node.retype.review",
            )?;
            (
                "node.retype",
                "node",
                node_id.clone(),
                format!(
                    "Retype node {node_id} to {} (IP & PSK preserved)",
                    node_type.as_str()
                ),
            )
        }
        M2ReviewMutation::NodeDelete { node_id } => {
            require_capability(
                &state,
                &session,
                OperatorCapability::NodeProfile,
                "node.delete.review",
            )?;
            (
                "node.delete",
                "node",
                node_id.clone(),
                format!("Delete node {node_id} and quarantine overlay IP"),
            )
        }
        M2ReviewMutation::HubReload { hub_id, .. } => {
            require_capability(
                &state,
                &session,
                OperatorCapability::Routing,
                "hub.reload.review",
            )?;
            if hub_id != &state.cfg.default_hub.id {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_hub",
                    "Expected the default Hub",
                ));
            }
            let store = state.store.lock().expect("store lock");
            let hub = store.get_hub(hub_id).map_err(ApiError::from_store)?;
            let compiled = reload::compile_hub_config(&store, &state.master_key, hub_id)
                .map_err(|e| map_reload_err(ReloadError::CompileFailed(e)))?;
            preview = Some(
                reload::preview(&state.cfg.default_hub, hub.config_revision, &compiled)
                    .map_err(map_reload_err)?,
            );
            (
                "hub.reload",
                "hub",
                hub_id.clone(),
                format!(
                    "Compile, --check, atomic swap, and supervised restart of hub {hub_id} (brief forwarding interruption)"
                ),
            )
        }
    };

    // Replace any client-supplied binding with the server's own snapshot.
    let preview = preview.map(|(guard, view)| {
        if let M2ReviewMutation::HubReload { binding, .. } = &mut mutation {
            *binding = Some(guard);
        }
        view
    });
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
            target_type,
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
        target_type,
        &target_id,
        "ok",
        &summary,
        now,
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "review_token": review.token,
            "preview":preview,
            "action": review.action,
            "summary": review.summary,
            "requires_passkey_step_up": requires_passkey_step_up,
            "step_up_active": session.has_fresh_step_up(now),
            "expires_at": review.expires_at,
        })),
    )
        .into_response())
}

pub async fn api_hub_reload_review(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let hub_id = state.cfg.default_hub.id.clone();
    api_nodes_review(
        State(state),
        headers,
        Json(M2ReviewMutation::HubReload {
            hub_id,
            binding: None,
        }),
    )
    .await
}

pub async fn execute_m2_review(
    state: &AppState,
    session: &ActiveSession,
    review: &PendingReview,
    now: i64,
) -> Result<Response, ApiError> {
    let mutation: M2ReviewMutation = serde_json::from_str(&review.payload_json).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
        )
    })?;

    let retire = matches!(mutation, M2ReviewMutation::LinkRetire { .. });
    match mutation {
        M2ReviewMutation::Management(policy) => {
            crate::guard::authorize(state, session, "management.publish")?;
            let policy = policy.publish(state, &session.operator.id, now)?;
            Ok(Json(json!({"ok":true,"action":review.action,"policy":policy})).into_response())
        }
        M2ReviewMutation::LinkRotate {
            node_id,
            psk_version,
            revision,
        }
        | M2ReviewMutation::LinkRetire {
            node_id,
            psk_version,
            revision,
        } => {
            crate::guard::authorize(state, session, &review.action)?;
            require_capability(
                state,
                session,
                OperatorCapability::Onboarding,
                &review.action,
            )?;
            let change = subgrid_store::link::LinkChange::prepare(
                &state.store.lock().expect("store lock"),
                &state.master_key,
                &state.cfg.default_hub.id,
                &node_id,
                psk_version,
                retire,
            )
            .map_err(ApiError::from_store)?;
            let outcome = reload::activate(
                &state.cfg.default_hub,
                &state.store,
                &state.master_key,
                &session.operator.id,
                now,
                reload::Activation::Link(change, revision),
            )
            .await
            .inspect_err(|err| {
                if let reload::ReloadError::ReloadRolledBack {
                    reason,
                    rollback_ok,
                } = err
                {
                    crate::alerts::notify_reload_rolled_back(
                        state,
                        &state.cfg.default_hub.id,
                        &session.operator.id,
                        reason,
                        *rollback_ok,
                    );
                }
                let _ = state.store.lock().expect("store lock").record_audit(
                    &session.operator.id,
                    &review.action,
                    "node",
                    &node_id,
                    "failed",
                    "link activation failed",
                    now,
                );
            })
            .map_err(map_reload_err)?;
            Ok(Json(json!({"ok":true,"action":review.action,"reload":outcome})).into_response())
        }
        M2ReviewMutation::NodeRetype {
            node_id,
            node_type,
            mtu,
        } => {
            require_capability(
                state,
                session,
                OperatorCapability::NodeProfile,
                "node.retype",
            )?;
            let mut store = state.store.lock().expect("store lock");
            let node = store
                .update_node(
                    &node_id,
                    NodeUpdate {
                        node_type: Some(node_type),
                        mtu,
                        ..NodeUpdate::default()
                    },
                    now,
                )
                .map_err(ApiError::from_store)?;
            let _ = store.record_audit(
                &session.operator.id,
                "node.retype",
                "node",
                &node.id,
                "ok",
                &review.summary,
                now,
            );
            Ok(Json(json!({ "ok": true, "action": review.action, "node": node })).into_response())
        }
        M2ReviewMutation::NodeDelete { node_id } => {
            require_capability(
                state,
                session,
                OperatorCapability::NodeProfile,
                "node.delete",
            )?;
            let mut store = state.store.lock().expect("store lock");
            let deleted = store
                .delete_node(&node_id, DEFAULT_IP_QUARANTINE_SECS, now)
                .map_err(ApiError::from_store)?;
            let _ = store.record_audit(
                &session.operator.id,
                "node.delete",
                "node",
                &deleted.id,
                "ok",
                &review.summary,
                now,
            );
            Ok(
                Json(json!({ "ok": true, "action": review.action, "deleted": deleted }))
                    .into_response(),
            )
        }
        M2ReviewMutation::HubReload { binding, .. } => {
            require_capability(state, session, OperatorCapability::Routing, "hub.reload")?;
            let outcome = reload::activate(
                &state.cfg.default_hub,
                &state.store,
                &state.master_key,
                &session.operator.id,
                now,
                reload::Activation::Reviewed(
                    binding.ok_or_else(|| map_reload_err(ReloadError::StaleReview))?,
                ),
            )
            .await
            .inspect_err(|err| {
                if let reload::ReloadError::ReloadRolledBack {
                    reason,
                    rollback_ok,
                } = err
                {
                    crate::alerts::notify_reload_rolled_back(
                        state,
                        &state.cfg.default_hub.id,
                        &session.operator.id,
                        reason,
                        *rollback_ok,
                    );
                }
            })
            .map_err(map_reload_err)?;
            Ok(
                Json(json!({ "ok": true, "action": review.action, "reload": outcome }))
                    .into_response(),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// One-Time Offline Bundles (RouterOS .rsc + JSON)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateBundleReq {
    pub format: BundleFormat,
    pub ttl_secs: Option<i64>,
}

pub async fn api_bundles_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "bundle.list",
    )?;
    let store = state.store.lock().expect("store lock");
    let bundles = store
        .list_offline_bundles(None, 50)
        .map_err(ApiError::from_store)?;
    Ok(Json(json!({ "bundles": bundles })).into_response())
}

pub async fn api_bundles_create(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
    Json(req): Json<CreateBundleReq>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Onboarding,
        "bundle.create",
    )?;
    let now = state.now();
    let store = state.store.lock().expect("store lock");
    let (bundle, token) = store
        .create_offline_bundle(
            &node_id,
            req.format,
            &session.operator.id,
            req.ttl_secs.unwrap_or(DEFAULT_BUNDLE_TTL_SECS),
            now,
        )
        .map_err(ApiError::from_store)?;

    // Never log the raw bundle token.
    let _ = store.record_audit(
        &session.operator.id,
        "bundle.create",
        "bundle",
        &bundle.id,
        "ok",
        &format!(
            "node={} format={} expires_at={}",
            bundle.node_name,
            bundle.format.as_str(),
            bundle.expires_at
        ),
        now,
    );

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "bundle": bundle,
            "token": token,
            "download_url": format!("/api/v1/bundles/download/{token}"),
        })),
    )
        .into_response())
}

/// Single-use offline bundle download endpoint.
/// Consumes token atomically, decrypts PSK in memory, renders RouterOS .rsc or spoke JSON,
/// and never logs secrets.
pub async fn api_bundles_download(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
) -> Result<Response, ApiError> {
    let now = state.now();
    let mut store = state.store.lock().expect("store lock");

    let bundle = match store.consume_offline_bundle(&token, now) {
        Ok(b) => b,
        Err(err) => {
            let reason = match &err {
                StoreError::BundleConsumed => "replay rejected: bundle already consumed",
                StoreError::BundleExpired => "expired bundle token rejected",
                StoreError::NotFound => "unknown bundle token rejected",
                _ => "bundle download rejected",
            };
            let _ = store.record_audit(
                "offline_download",
                "bundle.download",
                "bundle",
                "",
                "denied",
                reason,
                now,
            );
            return Err(ApiError::from_store(err));
        }
    };

    let nws = store
        .get_node_with_secret(&bundle.node_id)
        .map_err(ApiError::from_store)?;
    if nws.node.status == "suspended" {
        let _ = store.record_audit(
            "offline_download",
            "bundle.download",
            "bundle",
            &bundle.id,
            "denied",
            "node is suspended",
            now,
        );
        return Err(ApiError::new(
            StatusCode::GONE,
            "node_suspended",
            "node is suspended",
        ));
    }
    let hub = store
        .get_hub(&nws.node.hub_id)
        .map_err(ApiError::from_store)?;
    let remote_routes = store
        .remote_exports_for_node(&nws.node.id)
        .map_err(ApiError::from_store)?;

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
            "crypto_error",
            e.to_string(),
        )
    })?;

    let virtual_subnet = Ipv4Cidr::parse_rfc1918(&hub.management_subnet).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_hub_subnet",
            e.to_string(),
        )
    })?;
    let overlay_ip = Ipv4Cidr::parse_rfc1918(&nws.node.overlay_ip).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_node_ip",
            e.to_string(),
        )
    })?;

    let input = SpokeBundleInput {
        hub_id: hub.id,
        hub_local_id: hub.local_id,
        hub_endpoint: hub.endpoint,
        virtual_subnet,
        obfuscate: hub.obfuscate,
        node_name: nws.node.name.clone(),
        node_type: nws.node.node_type,
        peer_id: nws.node.peer_id,
        overlay_ip,
        mtu: nws.node.mtu,
        psk,
        local_routes: nws.node.exports,
        remote_routes,
    };

    let (body, content_type, ext) = match bundle.format {
        BundleFormat::RouterosRsc => {
            let rsc = render_routeros_rsc(&input).map_err(|e| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "bundle_render_failed",
                    e.to_string(),
                )
            })?;
            (rsc, "text/plain; charset=utf-8", "rsc")
        }
        BundleFormat::Json => {
            let cfg = build_spoke_config(&input).map_err(|e| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "bundle_render_failed",
                    e.to_string(),
                )
            })?;
            let text = serde_json::to_string_pretty(&cfg).map_err(|e| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "bundle_render_failed",
                    e.to_string(),
                )
            })?;
            (text, "application/json; charset=utf-8", "json")
        }
        BundleFormat::Openwrt | BundleFormat::LinuxSystemd => {
            let platform = if bundle.format == BundleFormat::Openwrt {
                SpokeScriptPlatform::Openwrt
            } else {
                SpokeScriptPlatform::LinuxSystemd
            };
            let script = render_spoke_provision_script(&input, platform).map_err(|e| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "bundle_render_failed",
                    e.to_string(),
                )
            })?;
            (script, "text/x-shellscript; charset=utf-8", "sh")
        }
    };

    let _ = store.record_audit(
        "offline_download",
        "bundle.download",
        "bundle",
        &bundle.id,
        "ok",
        &format!(
            "consumed format={} node={}",
            bundle.format.as_str(),
            nws.node.name
        ),
        now,
    );

    let filename = match bundle.format {
        BundleFormat::Openwrt => format!("subgrid-openwrt-{}.sh", nws.node.name),
        BundleFormat::LinuxSystemd => format!("subgrid-linux-{}.sh", nws.node.name),
        _ => format!("subgrid-{}.{ext}", nws.node.name),
    };
    let mut resp = (StatusCode::OK, body).into_response();
    let hdrs = resp.headers_mut();
    hdrs.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        hdrs.insert(header::CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

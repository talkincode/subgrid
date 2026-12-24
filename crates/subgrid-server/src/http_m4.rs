//! M4 HTTP API & Bilingual SSR Console handlers for Passive/Active Diagnostics.
//!
//! Endpoints (all enforce session auth + OperatorCapability::Diagnostics + CSRF on POST):
//! - GET  /api/v1/diagnostics/overview
//! - GET  /api/v1/diagnostics/nodes/{id}
//! - POST /api/v1/diagnostics/poll
//! - POST /api/v1/diagnostics/nodes/{id}/probe
//! - GET  /console/diagnostics

use crate::console::{self, Locale};
use crate::diagnostics::{DiagnosticsCounts, collect_passive_diagnostics, run_isolated_probe};
use crate::http::{ApiError, AppState, require_capability, require_session, verify_csrf};

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subgrid_core::diagnostics::{LivenessState, ProbeKind, RootCause};
use subgrid_store::diagnostics::{ProbeRunRecord, TelemetrySnapshotRecord};
use subgrid_store::nodes::NodeRecord;
use subgrid_store::{OperatorCapability, StoreError};

#[derive(Clone, Debug, Serialize)]
pub struct NodeDiagnosticSummary {
    pub node: NodeRecord,
    pub liveness_state: LivenessState,
    pub root_cause: RootCause,
    pub latest_snapshot: Option<TelemetrySnapshotRecord>,
    pub latest_probe: Option<ProbeRunRecord>,
}

pub(crate) fn build_overview_items(
    state: &AppState,
) -> Result<
    (
        Vec<NodeDiagnosticSummary>,
        DiagnosticsCounts,
        Vec<ProbeRunRecord>,
    ),
    StoreError,
> {
    let store = state.store.lock().expect("store lock");
    let nodes = store.list_nodes(Some(&state.cfg.default_hub.id))?;
    let mut counts = DiagnosticsCounts::default();
    let mut items = Vec::with_capacity(nodes.len());

    for node in nodes {
        let latest_snapshot = store.latest_node_snapshot(&node.id)?;
        let latest_probe = store
            .list_recent_probe_runs(Some(&node.id), 1)?
            .into_iter()
            .next();
        let liveness_state = latest_snapshot
            .as_ref()
            .map_or(LivenessState::Unknown, |s| s.liveness_state);
        let root_cause = latest_snapshot
            .as_ref()
            .map_or(RootCause::Healthy, |s| s.root_cause);
        counts.record(liveness_state);
        items.push(NodeDiagnosticSummary {
            node,
            liveness_state,
            root_cause,
            latest_snapshot,
            latest_probe,
        });
    }

    let recent_probes = store.list_recent_probe_runs(None, 25)?;
    Ok((items, counts, recent_probes))
}

pub async fn api_diagnostics_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "diagnostics.overview",
    )?;

    let (nodes, counts, recent_probes) =
        build_overview_items(&state).map_err(ApiError::from_store)?;

    Ok(Json(json!({
        "hub_id": state.cfg.default_hub.id,
        "counts": counts,
        "nodes": nodes,
        "recent_probes": recent_probes,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct NodeDiagnosticsQuery {
    pub history_limit: Option<usize>,
    pub probe_limit: Option<usize>,
}

pub async fn api_diagnostics_node_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
    Query(q): Query<NodeDiagnosticsQuery>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "diagnostics.node_detail",
    )?;

    let store = state.store.lock().expect("store lock");
    let node = store.get_node(&node_id).map_err(ApiError::from_store)?;
    let history = store
        .list_node_telemetry_history(&node_id, q.history_limit.unwrap_or(20))
        .map_err(ApiError::from_store)?;
    let probes = store
        .list_recent_probe_runs(Some(&node_id), q.probe_limit.unwrap_or(10))
        .map_err(ApiError::from_store)?;
    let latest = history.first().cloned();

    Ok(Json(json!({
        "node": node,
        "latest_snapshot": latest,
        "history": history,
        "recent_probes": probes,
    }))
    .into_response())
}

pub async fn api_diagnostics_poll(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "diagnostics.poll",
    )?;

    let now = state.now();
    let hub_id = state.cfg.default_hub.id.clone();
    let report = collect_passive_diagnostics(&state, &hub_id, now)
        .await
        .map_err(|msg| ApiError::new(StatusCode::BAD_GATEWAY, "uds_poll_failed", msg))?;

    {
        let store = state.store.lock().expect("store lock");
        let _ = store.record_audit(
            &session.operator.id,
            "diagnostics.poll",
            "hub",
            &hub_id,
            "ok",
            &format!(
                "polled UDS status --json: {} peers reported, {} snapshots recorded",
                report.peer_count_reported,
                report.snapshots.len()
            ),
            now,
        );
    }

    Ok(Json(report).into_response())
}

fn default_probe_kind() -> String {
    "icmp".to_owned()
}

#[derive(Deserialize)]
pub struct RunProbeBody {
    /// Probe mode: icmp (default when omitted or empty), tcp, or pmtu.
    /// Accepts the aliases kind and probe_type.
    #[serde(default = "default_probe_kind", alias = "kind", alias = "probe_type")]
    pub mode: String,
    /// TCP port; only used (and required) for TCP probes.
    pub port: Option<u16>,
    pub timeout_ms: Option<u64>,
}

pub async fn api_diagnostics_node_probe(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
    Json(body): Json<RunProbeBody>,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers)?;
    verify_csrf(&state, &session, &headers)?;
    require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "diagnostics.probe",
    )?;

    let mode_raw = if body.mode.trim().is_empty() {
        "icmp"
    } else {
        body.mode.trim()
    };
    let mode = ProbeKind::parse(mode_raw).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_probe_mode",
            "mode must be tcp, icmp, or pmtu",
        )
    })?;
    if mode == ProbeKind::Tcp && body.port.unwrap_or(0) == 0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "missing_port",
            "TCP probe requires a valid port (1..=65535)",
        ));
    }

    let node = {
        let store = state.store.lock().expect("store lock");
        store.get_node(&node_id).map_err(ApiError::from_store)?
    };

    let execution = run_isolated_probe(
        &state,
        &node,
        mode,
        body.port,
        body.timeout_ms.unwrap_or(2_000),
        &session.operator.id,
    )
    .await
    .map_err(|msg| ApiError::new(StatusCode::BAD_GATEWAY, "probe_failed", msg))?;

    {
        let store = state.store.lock().expect("store lock");
        let _ = store.record_audit(
            &session.operator.id,
            "diagnostics.probe",
            "node",
            &node.id,
            execution.probe_run.status.as_str(),
            &format!(
                "active {} probe to {} status={} rtt_ms={:?} pmtu={:?}",
                execution.probe_run.probe_kind.as_str(),
                execution.probe_run.target_ip,
                execution.probe_run.status.as_str(),
                execution.probe_run.rtt_ms,
                execution.probe_run.pmtu_bytes,
            ),
            state.now(),
        );
    }

    Ok(Json(execution).into_response())
}

pub async fn console_diagnostics(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<crate::http_wave4::ConsoleAlertTestQuery>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(s) => s,
        Err(_) => return Redirect::to("/console/login").into_response(),
    };
    let locale = Locale::parse(q.lang.as_deref(), &state.cfg.server.default_locale);
    if require_capability(
        &state,
        &session,
        OperatorCapability::Diagnostics,
        "console.diagnostics",
    )
    .is_err()
    {
        return (
            StatusCode::FORBIDDEN,
            Html(console::render_forbidden(
                state.version,
                locale,
                &session.operator,
            )),
        )
            .into_response();
    }

    let (items, counts, recent_probes) = build_overview_items(&state).unwrap_or_default();

    Html(console::render_diagnostics_page(
        locale,
        &session.operator,
        &session.csrf_token,
        &state.cfg.default_hub.id,
        &counts,
        &items,
        &recent_probes,
        state.version,
        &crate::topology::build_topology(&state)
            .map(|g| crate::topology::render_topology_svg(&g, locale))
            .unwrap_or_default(),
        &crate::http_wave4::alerts_panel_html(
            &state,
            locale,
            &session.csrf_token,
            q.alert.as_deref(),
        ),
        q.tab.as_deref().or(if q.alert.is_some() {
            Some("alerts")
        } else {
            None
        }),
    ))
    .into_response()
}

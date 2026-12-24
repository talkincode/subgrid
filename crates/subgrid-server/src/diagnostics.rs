//! M4 Server Diagnostics Engine:
//! - Passive UDS `status --json` collector with liveness state machine & drop-counter delta classifier.
//! - Isolated `subgrid-probe` subprocess runner with target IP guardrails & passive/active reconciliation.
//!
//! Strictly read-only with respect to node IPAM, PSKs, and Hub config files.

use crate::http::AppState;
use crate::uds::{SubnetraPeerStatus, SubnetraStatus, uds_status};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;
use subgrid_core::Ipv4Cidr;
use subgrid_core::diagnostics::{
    ActiveProbeHint, DiagnosticAssessment, DropCounters, LivenessState, LivenessThresholds,
    PeerTelemetrySample, ProbeKind, ProbeStatus, RootCause, evaluate_peer_diagnostics,
};
use subgrid_store::diagnostics::{
    DEFAULT_MAX_PROBE_RUNS, DEFAULT_MAX_SNAPSHOTS_PER_PEER, NewProbeRun, ProbeRunRecord,
    TelemetrySnapshotRecord,
};
use subgrid_store::nodes::NodeRecord;
use tokio::process::Command;

const UDS_POLL_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_SUBPROCESS_OVERHEAD: Duration = Duration::from_secs(2);
const ACTIVE_PROBE_RECONCILE_WINDOW_SECS: i64 = 600;
const RESERVED_PROBE_PEER_ID: u32 = 2;

#[derive(Clone, Debug, Serialize)]
pub struct PassivePollReport {
    pub hub_id: String,
    pub captured_at: i64,
    pub hub_version: String,
    pub hub_mode: String,
    pub peer_count_reported: usize,
    pub snapshots: Vec<TelemetrySnapshotRecord>,
}

#[derive(Clone, Debug, Deserialize)]
struct ProbeCliOutput {
    pub target_ip: String,
    pub mode: ProbeKind,
    pub port: Option<u16>,
    pub status: ProbeStatus,
    pub rtt_ms: Option<u32>,
    pub pmtu_bytes: Option<u16>,
    pub root_cause_hint: RootCause,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ActiveProbeExecution {
    pub probe_run: ProbeRunRecord,
    pub reconciled_assessment: Option<DiagnosticAssessment>,
}

/// Poll the local Hub UDS (`status --json`), evaluate passive liveness and drop-counter
/// deltas for every managed node on the hub, and persist new snapshots.
pub async fn collect_passive_diagnostics(
    state: &AppState,
    hub_id: &str,
    now: i64,
) -> Result<PassivePollReport, String> {
    let socket_path = Path::new(&state.cfg.default_hub.uds_socket);
    let status = uds_status(socket_path, UDS_POLL_TIMEOUT).await?;
    let mut transitions = Vec::new();
    let report = ingest_hub_status_tracked(state, hub_id, &status, now, &mut transitions)?;
    crate::alerts::notify_peer_transitions(state, hub_id, transitions);
    Ok(report)
}

/// Pure store-backed ingestion of a parsed `SubnetraStatus` payload.
#[allow(dead_code)]
pub fn ingest_hub_status(
    state: &AppState,
    hub_id: &str,
    status: &SubnetraStatus,
    now: i64,
) -> Result<PassivePollReport, String> {
    let mut ignored = Vec::new();
    ingest_hub_status_tracked(state, hub_id, status, now, &mut ignored)
}

fn ingest_hub_status_tracked(
    state: &AppState,
    hub_id: &str,
    status: &SubnetraStatus,
    now: i64,
    transitions: &mut Vec<crate::alerts::PeerTransition>,
) -> Result<PassivePollReport, String> {
    let peer_map: BTreeMap<u32, &SubnetraPeerStatus> =
        status.peers.iter().map(|p| (p.id, p)).collect();
    let hub_drops = DropCounters::from_raw_map(&status.counters);
    let thresholds = LivenessThresholds::default();

    let store = state.store.lock().expect("store lock");
    let nodes = store
        .list_nodes(Some(hub_id))
        .map_err(|e| format!("failed to list nodes: {e}"))?;

    let mut snapshots = Vec::with_capacity(nodes.len());
    for node in &nodes {
        let prev = store
            .latest_peer_snapshot(hub_id, u32::from(node.peer_id))
            .map_err(|e| format!("failed to read prior snapshot: {e}"))?
            .map(|r| r.to_liveness_memory());

        let recent_probe = store
            .list_recent_probe_runs(Some(&node.id), 1)
            .map_err(|e| format!("failed to read recent probe: {e}"))?
            .into_iter()
            .find(|p| now.saturating_sub(p.finished_at) <= ACTIVE_PROBE_RECONCILE_WINDOW_SECS)
            .map(|p| p.to_hint());

        let sample = match peer_map.get(&u32::from(node.peer_id)) {
            Some(peer) => {
                let drops = if !peer.counters.is_empty() {
                    DropCounters::from_raw_map(&peer.counters)
                } else {
                    hub_drops.clone()
                };
                PeerTelemetrySample {
                    peer_id: u32::from(node.peer_id),
                    captured_at: now,
                    reported_online: peer.online,
                    endpoint_known: peer.endpoint_known,
                    last_handshake_secs: peer.last_seen_age_seconds,
                    rx_packets: peer.rx_packets,
                    tx_packets: peer.tx_packets,
                    rx_bytes: peer.rx_bytes,
                    tx_bytes: peer.tx_bytes,
                    drops,
                }
            }
            None => PeerTelemetrySample {
                peer_id: u32::from(node.peer_id),
                captured_at: now,
                reported_online: false,
                endpoint_known: false,
                last_handshake_secs: None,
                rx_packets: 0,
                tx_packets: 0,
                rx_bytes: 0,
                tx_bytes: 0,
                drops: DropCounters::default(),
            },
        };

        let assessment =
            evaluate_peer_diagnostics(&sample, prev.as_ref(), recent_probe.as_ref(), &thresholds);
        let rec = store
            .record_telemetry_snapshot(hub_id, Some(&node.id), &sample, &assessment)
            .map_err(|e| format!("failed to persist telemetry snapshot: {e}"))?;
        if let Some(previous_state) = prev.as_ref().map(|m| m.previous_state)
            && crate::alerts::is_alertable_transition(previous_state, rec.liveness_state)
        {
            transitions.push(crate::alerts::PeerTransition {
                node_id: node.id.clone(),
                node_name: node.name.clone(),
                peer_id: u32::from(node.peer_id),
                previous_state,
                new_state: rec.liveness_state,
                root_cause: rec.root_cause,
            });
        }
        snapshots.push(rec);
    }

    let _ = store.prune_diagnostics_history(DEFAULT_MAX_SNAPSHOTS_PER_PEER, DEFAULT_MAX_PROBE_RUNS);

    Ok(PassivePollReport {
        hub_id: hub_id.to_owned(),
        captured_at: now,
        hub_version: status.version.clone(),
        hub_mode: status.mode.clone(),
        peer_count_reported: status.peers.len(),
        snapshots,
    })
}

/// Extract bare IPv4 address from a canonical `ip/32` overlay CIDR.
pub fn node_overlay_ipv4(node: &NodeRecord) -> Result<Ipv4Addr, String> {
    let bare = node
        .overlay_ip
        .split('/')
        .next()
        .unwrap_or(&node.overlay_ip);
    Ipv4Addr::from_str(bare).map_err(|_| format!("invalid node overlay IP '{}'", node.overlay_ip))
}

/// Invoke the isolated `subgrid-probe` binary for a known managed node, persist the run,
/// and reconcile with the node's latest passive telemetry snapshot.
pub async fn run_isolated_probe(
    state: &AppState,
    node: &NodeRecord,
    mode: ProbeKind,
    port: Option<u16>,
    timeout_ms: u64,
    operator_id: &str,
) -> Result<ActiveProbeExecution, String> {
    let hub_subnet = {
        let store = state.store.lock().expect("store lock");
        let hub = store
            .get_hub(&node.hub_id)
            .map_err(|e| format!("failed to load hub: {e}"))?;
        Ipv4Cidr::parse_rfc1918(&hub.management_subnet)
            .map_err(|e| format!("invalid hub subnet: {e}"))?
    };

    let overlay_ip = node_overlay_ipv4(node)?;
    if !hub_subnet.contains(u32::from(overlay_ip)) {
        return Err(format!(
            "node overlay IP {overlay_ip} is outside managed hub subnet {hub_subnet}"
        ));
    }

    #[cfg(test)]
    let (target_ip, allow_loopback) = if state.probe_loopback_target_for_tests {
        (Ipv4Addr::LOCALHOST, true)
    } else {
        (overlay_ip, false)
    };
    #[cfg(not(test))]
    let (target_ip, allow_loopback) = (overlay_ip, false);

    let clamped_timeout_ms = timeout_ms.clamp(100, 10_000);
    let started_at = state.now();

    let mut cmd = Command::new(&state.cfg.default_hub.probe_bin);
    cmd.args([
        "--target",
        &target_ip.to_string(),
        "--mode",
        mode.as_str(),
        "--timeout-ms",
        &clamped_timeout_ms.to_string(),
        "--subnet",
        &hub_subnet.to_string(),
        "--probe-peer-id",
        &RESERVED_PROBE_PEER_ID.to_string(),
        "--json",
    ]);
    if let Some(p) = port {
        cmd.args(["--port", &p.to_string()]);
    }
    if allow_loopback {
        cmd.arg("--allow-loopback");
    }

    let wait_limit = Duration::from_millis(clamped_timeout_ms) + PROBE_SUBPROCESS_OVERHEAD;
    let output = tokio::time::timeout(wait_limit, cmd.output())
        .await
        .map_err(|_| "isolated subgrid-probe subprocess timed out".to_owned())?
        .map_err(|e| {
            format!(
                "failed to launch isolated probe binary '{}': {e}",
                state.cfg.default_hub.probe_bin
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "subgrid-probe rejected request (exit {:?}): {}",
            output.status.code(),
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| format!("subgrid-probe output was not UTF-8: {e}"))?;
    let parsed: ProbeCliOutput = serde_json::from_str(stdout.trim())
        .map_err(|e| format!("invalid JSON from subgrid-probe: {e}"))?;

    let finished_at = state.now().max(started_at);

    let store = state.store.lock().expect("store lock");
    let probe_run = store
        .record_probe_run(NewProbeRun {
            hub_id: node.hub_id.clone(),
            node_id: node.id.clone(),
            target_ip: parsed.target_ip,
            probe_kind: parsed.mode,
            port: parsed.port,
            status: parsed.status,
            rtt_ms: parsed.rtt_ms,
            pmtu_bytes: parsed.pmtu_bytes,
            root_cause_hint: parsed.root_cause_hint,
            detail: parsed.detail,
            triggered_by_operator_id: Some(operator_id.to_owned()),
            started_at,
            finished_at,
        })
        .map_err(|e| format!("failed to persist probe run: {e}"))?;

    // Reconcile latest passive telemetry with the fresh active probe result.
    let reconciled_assessment = if let Some(latest) = store
        .latest_node_snapshot(&node.id)
        .map_err(|e| format!("failed to load latest snapshot: {e}"))?
    {
        let hint = ActiveProbeHint {
            probe_kind: probe_run.probe_kind,
            status: probe_run.status,
            rtt_ms: probe_run.rtt_ms,
            pmtu_bytes: probe_run.pmtu_bytes,
        };
        let mem = latest.to_liveness_memory();
        let current_sample = PeerTelemetrySample {
            peer_id: latest.peer_id,
            captured_at: finished_at,
            reported_online: latest.reported_online,
            endpoint_known: latest.endpoint_known,
            last_handshake_secs: latest.last_handshake_secs,
            rx_packets: latest.rx_packets,
            tx_packets: latest.tx_packets,
            rx_bytes: latest.rx_bytes,
            tx_bytes: latest.tx_bytes,
            drops: latest.drop_counters.clone(),
        };
        let assessment = evaluate_peer_diagnostics(
            &current_sample,
            Some(&mem),
            Some(&hint),
            &LivenessThresholds::default(),
        );
        // Only record a reconciled snapshot if root cause or liveness changed.
        if assessment.root_cause != latest.root_cause
            || assessment.liveness_state != latest.liveness_state
        {
            let _ = store.record_telemetry_snapshot(
                &node.hub_id,
                Some(&node.id),
                &current_sample,
                &assessment,
            );
        }
        Some(assessment)
    } else {
        None
    };

    let _ = store.prune_diagnostics_history(DEFAULT_MAX_SNAPSHOTS_PER_PEER, DEFAULT_MAX_PROBE_RUNS);

    Ok(ActiveProbeExecution {
        probe_run,
        reconciled_assessment,
    })
}

/// Helper to summarize liveness counts across all nodes in a hub.
#[derive(Clone, Debug, Default, Serialize)]
pub struct DiagnosticsCounts {
    pub online: usize,
    pub degraded: usize,
    pub offline: usize,
    pub unknown: usize,
}

impl DiagnosticsCounts {
    pub fn record(&mut self, state: LivenessState) {
        match state {
            LivenessState::Online => self.online += 1,
            LivenessState::Degraded => self.degraded += 1,
            LivenessState::Offline => self.offline += 1,
            LivenessState::Unknown => self.unknown += 1,
        }
    }
}

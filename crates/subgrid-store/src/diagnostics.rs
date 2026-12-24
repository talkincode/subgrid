//! SQLite STRICT persistence for M4 passive peer telemetry snapshots and active probe runs.
//!
//! All diagnostic writes are isolated to `peer_telemetry_snapshots` and `probe_runs`;
//! node IPAM, PSK ciphertexts, and Hub config tables are never mutated.

use crate::{Store, StoreError};
use rand::RngCore;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use subgrid_core::diagnostics::{
    ActiveProbeHint, DiagnosticAssessment, DropCounterDeltas, DropCounters, LivenessState,
    PeerLivenessMemory, PeerTelemetrySample, ProbeKind, ProbeStatus, RootCause,
};

pub const DEFAULT_MAX_SNAPSHOTS_PER_PEER: usize = 200;
pub const DEFAULT_MAX_PROBE_RUNS: usize = 500;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelemetrySnapshotRecord {
    pub id: i64,
    pub hub_id: String,
    pub node_id: Option<String>,
    pub peer_id: u32,
    pub captured_at: i64,
    pub liveness_state: LivenessState,
    pub consecutive_misses: u32,
    pub root_cause: RootCause,
    pub reported_online: bool,
    pub endpoint_known: bool,
    pub last_handshake_secs: Option<u64>,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub drop_counters: DropCounters,
    pub drop_deltas: DropCounterDeltas,
    pub explanation: String,
    pub suggested_action: String,
}

impl TelemetrySnapshotRecord {
    pub fn to_liveness_memory(&self) -> PeerLivenessMemory {
        PeerLivenessMemory {
            previous_state: self.liveness_state,
            consecutive_misses: self.consecutive_misses,
            previous_sample: Some(PeerTelemetrySample {
                peer_id: self.peer_id,
                captured_at: self.captured_at,
                reported_online: self.reported_online,
                endpoint_known: self.endpoint_known,
                last_handshake_secs: self.last_handshake_secs,
                rx_packets: self.rx_packets,
                tx_packets: self.tx_packets,
                rx_bytes: self.rx_bytes,
                tx_bytes: self.tx_bytes,
                drops: self.drop_counters.clone(),
            }),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeRunRecord {
    pub id: String,
    pub hub_id: String,
    pub node_id: String,
    pub target_ip: String,
    pub probe_kind: ProbeKind,
    pub port: Option<u16>,
    pub status: ProbeStatus,
    pub rtt_ms: Option<u32>,
    pub pmtu_bytes: Option<u16>,
    pub root_cause_hint: RootCause,
    pub detail: String,
    pub triggered_by_operator_id: Option<String>,
    pub started_at: i64,
    pub finished_at: i64,
}

impl ProbeRunRecord {
    pub fn to_hint(&self) -> ActiveProbeHint {
        ActiveProbeHint {
            probe_kind: self.probe_kind,
            status: self.status,
            rtt_ms: self.rtt_ms,
            pmtu_bytes: self.pmtu_bytes,
        }
    }
}

#[derive(Clone, Debug)]
pub struct NewProbeRun {
    pub hub_id: String,
    pub node_id: String,
    pub target_ip: String,
    pub probe_kind: ProbeKind,
    pub port: Option<u16>,
    pub status: ProbeStatus,
    pub rtt_ms: Option<u32>,
    pub pmtu_bytes: Option<u16>,
    pub root_cause_hint: RootCause,
    pub detail: String,
    pub triggered_by_operator_id: Option<String>,
    pub started_at: i64,
    pub finished_at: i64,
}

fn gen_probe_id() -> String {
    let mut bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut s = String::with_capacity(28);
    s.push_str("prb_");
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn map_snapshot_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TelemetrySnapshotRecord> {
    let liveness_str: String = row.get(5)?;
    let root_cause_str: String = row.get(7)?;
    let drops_json: String = row.get(15)?;
    let deltas_json: String = row.get(16)?;
    let last_hs: Option<i64> = row.get(10)?;

    Ok(TelemetrySnapshotRecord {
        id: row.get(0)?,
        hub_id: row.get(1)?,
        node_id: row.get(2)?,
        peer_id: row.get::<_, i64>(3)? as u32,
        captured_at: row.get(4)?,
        liveness_state: LivenessState::parse(&liveness_str).unwrap_or(LivenessState::Unknown),
        consecutive_misses: row.get::<_, i64>(6)? as u32,
        root_cause: RootCause::parse(&root_cause_str).unwrap_or(RootCause::Healthy),
        reported_online: row.get::<_, i64>(8)? != 0,
        endpoint_known: row.get::<_, i64>(9)? != 0,
        last_handshake_secs: last_hs.map(|v| v.max(0) as u64),
        rx_packets: row.get::<_, i64>(11)?.max(0) as u64,
        tx_packets: row.get::<_, i64>(12)?.max(0) as u64,
        rx_bytes: row.get::<_, i64>(13)?.max(0) as u64,
        tx_bytes: row.get::<_, i64>(14)?.max(0) as u64,
        drop_counters: serde_json::from_str(&drops_json).unwrap_or_default(),
        drop_deltas: serde_json::from_str(&deltas_json).unwrap_or_default(),
        explanation: row.get(17)?,
        suggested_action: row.get(18)?,
    })
}

fn map_probe_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProbeRunRecord> {
    let kind_str: String = row.get(4)?;
    let status_str: String = row.get(6)?;
    let hint_str: String = row.get(9)?;
    let port: Option<i64> = row.get(5)?;
    let rtt: Option<i64> = row.get(7)?;
    let pmtu: Option<i64> = row.get(8)?;

    Ok(ProbeRunRecord {
        id: row.get(0)?,
        hub_id: row.get(1)?,
        node_id: row.get(2)?,
        target_ip: row.get(3)?,
        probe_kind: ProbeKind::parse(&kind_str).unwrap_or(ProbeKind::Tcp),
        port: port.and_then(|v| u16::try_from(v).ok()),
        status: ProbeStatus::parse(&status_str).unwrap_or(ProbeStatus::Failed),
        rtt_ms: rtt.and_then(|v| u32::try_from(v).ok()),
        pmtu_bytes: pmtu.and_then(|v| u16::try_from(v).ok()),
        root_cause_hint: RootCause::parse(&hint_str).unwrap_or(RootCause::Healthy),
        detail: row.get(10)?,
        triggered_by_operator_id: row.get(11)?,
        started_at: row.get(12)?,
        finished_at: row.get(13)?,
    })
}

const SNAPSHOT_COLS: &str = "id, hub_id, node_id, peer_id, captured_at, liveness_state,
    consecutive_misses, root_cause, reported_online, endpoint_known, last_handshake_secs,
    rx_packets, tx_packets, rx_bytes, tx_bytes, drop_counters_json, drop_deltas_json,
    explanation, suggested_action";

const PROBE_COLS: &str = "id, hub_id, node_id, target_ip, probe_kind, port, status,
    rtt_ms, pmtu_bytes, root_cause_hint, detail, triggered_by_operator_id, started_at, finished_at";

impl Store {
    pub fn record_telemetry_snapshot(
        &self,
        hub_id: &str,
        node_id: Option<&str>,
        sample: &PeerTelemetrySample,
        assessment: &DiagnosticAssessment,
    ) -> Result<TelemetrySnapshotRecord, StoreError> {
        let drops_json = serde_json::to_string(&sample.drops).map_err(|e| {
            StoreError::InvalidInput(format!("failed to serialize drop counters: {e}"))
        })?;
        let deltas_json = serde_json::to_string(&assessment.deltas).map_err(|e| {
            StoreError::InvalidInput(format!("failed to serialize drop deltas: {e}"))
        })?;

        self.conn.execute(
            "INSERT INTO peer_telemetry_snapshots (
                hub_id, node_id, peer_id, captured_at, liveness_state, consecutive_misses,
                root_cause, reported_online, endpoint_known, last_handshake_secs,
                rx_packets, tx_packets, rx_bytes, tx_bytes,
                drop_counters_json, drop_deltas_json, explanation, suggested_action
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                hub_id,
                node_id,
                i64::from(sample.peer_id),
                sample.captured_at,
                assessment.liveness_state.as_str(),
                i64::from(assessment.consecutive_misses),
                assessment.root_cause.as_str(),
                i64::from(sample.reported_online),
                i64::from(sample.endpoint_known),
                sample.last_handshake_secs.map(|v| v.min(i64::MAX as u64) as i64),
                sample.rx_packets.min(i64::MAX as u64) as i64,
                sample.tx_packets.min(i64::MAX as u64) as i64,
                sample.rx_bytes.min(i64::MAX as u64) as i64,
                sample.tx_bytes.min(i64::MAX as u64) as i64,
                drops_json,
                deltas_json,
                assessment.explanation,
                assessment.suggested_action,
            ],
        )?;

        let id = self.conn.last_insert_rowid();
        Ok(TelemetrySnapshotRecord {
            id,
            hub_id: hub_id.to_owned(),
            node_id: node_id.map(str::to_owned),
            peer_id: sample.peer_id,
            captured_at: sample.captured_at,
            liveness_state: assessment.liveness_state,
            consecutive_misses: assessment.consecutive_misses,
            root_cause: assessment.root_cause,
            reported_online: sample.reported_online,
            endpoint_known: sample.endpoint_known,
            last_handshake_secs: sample.last_handshake_secs,
            rx_packets: sample.rx_packets,
            tx_packets: sample.tx_packets,
            rx_bytes: sample.rx_bytes,
            tx_bytes: sample.tx_bytes,
            drop_counters: sample.drops.clone(),
            drop_deltas: assessment.deltas.clone(),
            explanation: assessment.explanation.clone(),
            suggested_action: assessment.suggested_action.clone(),
        })
    }

    pub fn latest_peer_snapshot(
        &self,
        hub_id: &str,
        peer_id: u32,
    ) -> Result<Option<TelemetrySnapshotRecord>, StoreError> {
        let sql = format!(
            "SELECT {SNAPSHOT_COLS} FROM peer_telemetry_snapshots
             WHERE hub_id = ?1 AND peer_id = ?2
             ORDER BY captured_at DESC, id DESC
             LIMIT 1"
        );
        Ok(self
            .conn
            .query_row(&sql, params![hub_id, i64::from(peer_id)], map_snapshot_row)
            .optional()?)
    }

    pub fn latest_node_snapshot(
        &self,
        node_id: &str,
    ) -> Result<Option<TelemetrySnapshotRecord>, StoreError> {
        let sql = format!(
            "SELECT {SNAPSHOT_COLS} FROM peer_telemetry_snapshots
             WHERE node_id = ?1
             ORDER BY captured_at DESC, id DESC
             LIMIT 1"
        );
        Ok(self
            .conn
            .query_row(&sql, params![node_id], map_snapshot_row)
            .optional()?)
    }

    pub fn list_node_telemetry_history(
        &self,
        node_id: &str,
        limit: usize,
    ) -> Result<Vec<TelemetrySnapshotRecord>, StoreError> {
        let capped = limit.clamp(1, 200) as i64;
        let sql = format!(
            "SELECT {SNAPSHOT_COLS} FROM peer_telemetry_snapshots
             WHERE node_id = ?1
             ORDER BY captured_at DESC, id DESC
             LIMIT ?2"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![node_id, capped], map_snapshot_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn record_probe_run(&self, input: NewProbeRun) -> Result<ProbeRunRecord, StoreError> {
        let id = gen_probe_id();
        self.conn.execute(
            "INSERT INTO probe_runs (
                id, hub_id, node_id, target_ip, probe_kind, port, status,
                rtt_ms, pmtu_bytes, root_cause_hint, detail,
                triggered_by_operator_id, started_at, finished_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                id,
                input.hub_id,
                input.node_id,
                input.target_ip,
                input.probe_kind.as_str(),
                input.port.map(i64::from),
                input.status.as_str(),
                input.rtt_ms.map(i64::from),
                input.pmtu_bytes.map(i64::from),
                input.root_cause_hint.as_str(),
                input.detail,
                input.triggered_by_operator_id,
                input.started_at,
                input.finished_at,
            ],
        )?;
        Ok(ProbeRunRecord {
            id,
            hub_id: input.hub_id,
            node_id: input.node_id,
            target_ip: input.target_ip,
            probe_kind: input.probe_kind,
            port: input.port,
            status: input.status,
            rtt_ms: input.rtt_ms,
            pmtu_bytes: input.pmtu_bytes,
            root_cause_hint: input.root_cause_hint,
            detail: input.detail,
            triggered_by_operator_id: input.triggered_by_operator_id,
            started_at: input.started_at,
            finished_at: input.finished_at,
        })
    }

    pub fn list_recent_probe_runs(
        &self,
        node_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ProbeRunRecord>, StoreError> {
        let capped = limit.clamp(1, 200) as i64;
        if let Some(nid) = node_id {
            let sql = format!(
                "SELECT {PROBE_COLS} FROM probe_runs
                 WHERE node_id = ?1
                 ORDER BY started_at DESC, rowid DESC
                 LIMIT ?2"
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![nid, capped], map_probe_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let sql = format!(
                "SELECT {PROBE_COLS} FROM probe_runs
                 ORDER BY started_at DESC, rowid DESC
                 LIMIT ?1"
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params![capped], map_probe_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    }

    /// Enforce bounded retention for passive telemetry snapshots and active probe runs.
    pub fn prune_diagnostics_history(
        &self,
        max_snapshots_per_peer: usize,
        max_probe_runs: usize,
    ) -> Result<(usize, usize), StoreError> {
        let keep_snaps = max_snapshots_per_peer.max(1) as i64;
        let deleted_snaps = self.conn.execute(
            "DELETE FROM peer_telemetry_snapshots
             WHERE id IN (
                 SELECT id FROM (
                     SELECT id,
                            ROW_NUMBER() OVER (
                                PARTITION BY hub_id, peer_id
                                ORDER BY captured_at DESC, id DESC
                            ) AS rn
                     FROM peer_telemetry_snapshots
                 ) WHERE rn > ?1
             )",
            params![keep_snaps],
        )?;

        let keep_probes = max_probe_runs.max(1) as i64;
        let deleted_probes = self.conn.execute(
            "DELETE FROM probe_runs
             WHERE id NOT IN (
                 SELECT id FROM probe_runs
                 ORDER BY started_at DESC, rowid DESC
                 LIMIT ?1
             )",
            params![keep_probes],
        )?;

        Ok((deleted_snaps, deleted_probes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nodes::NewNode;
    use subgrid_core::NodeType;
    use subgrid_core::crypto::MasterKey;
    use subgrid_core::diagnostics::{LivenessThresholds, evaluate_peer_diagnostics};

    #[test]
    fn stores_telemetry_history_probe_runs_and_prunes_without_mutating_nodes() {
        let mut store = Store::open_memory().unwrap();
        let now = 1_700_000_000;
        store
            .ensure_default_hub(
                "hub-default",
                "Default Hub",
                1,
                "127.0.0.1:18020",
                18020,
                "10.70.0.0/24",
                true,
                true,
                now,
            )
            .unwrap();
        let mk = MasterKey::from_bytes([7u8; 32]);
        let node = store
            .create_node(
                &mk,
                NewNode {
                    hub_id: "hub-default".to_owned(),
                    name: "edge-diag".to_owned(),
                    display_name: "Edge Diag".to_owned(),
                    node_type: NodeType::EdgeNode,
                    mtu: Some(1436),
                    exports: vec![],
                },
                now,
            )
            .unwrap();
        let before_ip = node.overlay_ip.clone();
        let before_peer = node.peer_id;

        let t = LivenessThresholds::default();
        for i in 0..5u64 {
            let prev = store
                .latest_peer_snapshot("hub-default", u32::from(node.peer_id))
                .unwrap()
                .map(|r| r.to_liveness_memory());
            let sample = PeerTelemetrySample {
                peer_id: u32::from(node.peer_id),
                captured_at: now + (i as i64) * 30,
                reported_online: true,
                endpoint_known: true,
                last_handshake_secs: Some(5),
                rx_packets: 100 + i * 10,
                tx_packets: 100 + i * 10,
                rx_bytes: (100 + i * 10) * 100,
                tx_bytes: (100 + i * 10) * 100,
                drops: DropCounters::default(),
            };
            let assessment = evaluate_peer_diagnostics(&sample, prev.as_ref(), None, &t);
            store
                .record_telemetry_snapshot("hub-default", Some(&node.id), &sample, &assessment)
                .unwrap();
        }

        let history = store.list_node_telemetry_history(&node.id, 10).unwrap();
        assert_eq!(history.len(), 5);
        assert_eq!(history[0].drop_deltas.rx_packets_delta, 10);

        let probe = store
            .record_probe_run(NewProbeRun {
                hub_id: "hub-default".to_owned(),
                node_id: node.id.clone(),
                target_ip: "10.70.0.3".to_owned(),
                probe_kind: ProbeKind::Tcp,
                port: Some(443),
                status: ProbeStatus::Ok,
                rtt_ms: Some(12),
                pmtu_bytes: None,
                root_cause_hint: RootCause::Healthy,
                detail: "tcp connect succeeded".to_owned(),
                triggered_by_operator_id: None,
                started_at: now + 200,
                finished_at: now + 201,
            })
            .unwrap();
        assert_eq!(probe.status, ProbeStatus::Ok);

        let (pruned_snaps, pruned_probes) = store.prune_diagnostics_history(2, 1).unwrap();
        assert_eq!(pruned_snaps, 3);
        assert_eq!(pruned_probes, 0);
        assert_eq!(
            store
                .list_node_telemetry_history(&node.id, 10)
                .unwrap()
                .len(),
            2
        );

        // Verify node IPAM and peer_id were never mutated.
        let reloaded = store.get_node(&node.id).unwrap();
        assert_eq!(reloaded.overlay_ip, before_ip);
        assert_eq!(reloaded.peer_id, before_peer);
    }
}

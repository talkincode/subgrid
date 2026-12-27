//! M4 Passive Liveness State Machine and Drop-Counter Delta Root-Cause Classifier.
//!
//! Pure, deterministic diagnostic logic operating on Subnetra `status --json` telemetry
//! snapshots and optional active probe hints. Strictly read-only: never mutates IPAM,
//! PSKs, or Hub configuration.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Passive liveness state derived from consecutive Subnetra peer telemetry snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LivenessState {
    Online,
    Degraded,
    Offline,
    Unknown,
}

impl LivenessState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Degraded => "degraded",
            Self::Offline => "offline",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "online" => Some(Self::Online),
            "degraded" => Some(Self::Degraded),
            "offline" => Some(Self::Offline),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Active probe mode supported by `subgrid-probe`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    Tcp,
    Icmp,
    Pmtu,
}

impl ProbeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Icmp => "icmp",
            Self::Pmtu => "pmtu",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tcp" => Some(Self::Tcp),
            "icmp" => Some(Self::Icmp),
            "pmtu" => Some(Self::Pmtu),
            _ => None,
        }
    }
}

/// Outcome of an active probe run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Ok,
    Degraded,
    Failed,
}

impl ProbeStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ok" => Some(Self::Ok),
            "degraded" => Some(Self::Degraded),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Concrete root-cause classification distinguishing NAT asymmetry, auth/crypto drops,
/// MTU/fragmentation drops, policy/route drops, hub restarts, and true unreachability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootCause {
    Healthy,
    OneWayNatLoss,
    Unreachable,
    HandshakeOrAuthFailure,
    MtuOrFragmentationDrop,
    PolicyOrRouteDrop,
    HubRestarted,
}

impl RootCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::OneWayNatLoss => "one_way_nat_loss",
            Self::Unreachable => "unreachable",
            Self::HandshakeOrAuthFailure => "handshake_or_auth_failure",
            Self::MtuOrFragmentationDrop => "mtu_or_fragmentation_drop",
            Self::PolicyOrRouteDrop => "policy_or_route_drop",
            Self::HubRestarted => "hub_restarted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "healthy" => Some(Self::Healthy),
            "one_way_nat_loss" => Some(Self::OneWayNatLoss),
            "unreachable" => Some(Self::Unreachable),
            "handshake_or_auth_failure" => Some(Self::HandshakeOrAuthFailure),
            "mtu_or_fragmentation_drop" => Some(Self::MtuOrFragmentationDrop),
            "policy_or_route_drop" => Some(Self::PolicyOrRouteDrop),
            "hub_restarted" => Some(Self::HubRestarted),
            _ => None,
        }
    }

    pub const fn default_action(self) -> &'static str {
        match self {
            Self::Healthy => "No operator action required.",
            Self::OneWayNatLoss => {
                "Check NAT stateful timeout, UDP keepalive interval, and asymmetric return routing on the spoke firewall."
            }
            Self::Unreachable => {
                "Verify spoke daemon health, underlay UDP reachability to the Hub endpoint, and local firewall rules."
            }
            Self::HandshakeOrAuthFailure => {
                "Check PSK synchronization and clock skew; re-sync the node with subgrid-ctl sync or re-issue an offline bundle."
            }
            Self::MtuOrFragmentationDrop => {
                "Run an active PMTU probe and lower the node overlay MTU (e.g. 1360 or 1280) to avoid path fragmentation."
            }
            Self::PolicyOrRouteDrop => {
                "Inspect allowed_src, exported LAN CIDRs, and Subnetra policy ACL rules for mismatched source prefixes."
            }
            Self::HubRestarted => {
                "Hub counters reset after a daemon restart or reload; allow one polling interval for baseline deltas to stabilize."
            }
        }
    }
}

/// Canonicalized drop-counter buckets extracted from Subnetra `status --json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropCounters {
    #[serde(default)]
    pub auth_drops: u64,
    #[serde(default)]
    pub replay_drops: u64,
    #[serde(default)]
    pub route_drops: u64,
    #[serde(default)]
    pub mtu_drops: u64,
    #[serde(default)]
    pub nat_keepalive_drops: u64,
    #[serde(default)]
    pub other_drops: u64,
}

impl DropCounters {
    /// Map Subnetra's raw `counters` key/value map into canonical drop buckets.
    pub fn from_raw_map(raw: &BTreeMap<String, u64>) -> Self {
        let mut out = Self::default();
        for (k, &v) in raw {
            let lower = k.to_ascii_lowercase();
            // Subnetra v1 reports these successful events alongside drops.
            if matches!(
                lower.as_str(),
                "keepalive_rx" | "keepalive_tx" | "udp_endpoint_learned"
            ) {
                continue;
            }
            if lower.contains("replay") {
                out.replay_drops = out.replay_drops.saturating_add(v);
            } else if lower.contains("auth")
                || lower.contains("decrypt")
                || lower.contains("mac")
                || lower.contains("key")
                || lower.contains("handshake")
                || lower.contains("aead")
            {
                out.auth_drops = out.auth_drops.saturating_add(v);
            } else if lower.contains("mtu") || lower.contains("oversize") || lower.contains("frag")
            {
                out.mtu_drops = out.mtu_drops.saturating_add(v);
            } else if lower.contains("drop_rule")
                || lower.contains("route")
                || lower.contains("policy")
                || lower.contains("acl")
                || lower.contains("allowed_src")
            {
                out.route_drops = out.route_drops.saturating_add(v);
            } else if lower.contains("nat")
                || lower.contains("keepalive")
                || lower.contains("endpoint")
            {
                out.nat_keepalive_drops = out.nat_keepalive_drops.saturating_add(v);
            } else if lower.starts_with("drop") || lower.ends_with("_drops") {
                out.other_drops = out.other_drops.saturating_add(v);
            }
        }
        out
    }

    pub fn total(&self) -> u64 {
        self.auth_drops
            .saturating_add(self.replay_drops)
            .saturating_add(self.route_drops)
            .saturating_add(self.mtu_drops)
            .saturating_add(self.nat_keepalive_drops)
            .saturating_add(self.other_drops)
    }
}

/// Non-negative counter deltas between two consecutive snapshots, with counter-reset detection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropCounterDeltas {
    #[serde(default)]
    pub counter_reset_detected: bool,
    #[serde(default)]
    pub rx_packets_delta: u64,
    #[serde(default)]
    pub tx_packets_delta: u64,
    #[serde(default)]
    pub rx_bytes_delta: u64,
    #[serde(default)]
    pub tx_bytes_delta: u64,
    #[serde(default)]
    pub auth_drops_delta: u64,
    #[serde(default)]
    pub replay_drops_delta: u64,
    #[serde(default)]
    pub route_drops_delta: u64,
    #[serde(default)]
    pub mtu_drops_delta: u64,
    #[serde(default)]
    pub nat_keepalive_drops_delta: u64,
    #[serde(default)]
    pub other_drops_delta: u64,
}

impl DropCounterDeltas {
    pub fn total_drops_delta(&self) -> u64 {
        self.auth_drops_delta
            .saturating_add(self.replay_drops_delta)
            .saturating_add(self.route_drops_delta)
            .saturating_add(self.mtu_drops_delta)
            .saturating_add(self.nat_keepalive_drops_delta)
            .saturating_add(self.other_drops_delta)
    }
}

/// Single peer telemetry snapshot extracted from Subnetra `status --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTelemetrySample {
    pub peer_id: u32,
    pub captured_at: i64,
    pub reported_online: bool,
    pub endpoint_known: bool,
    pub last_handshake_secs: Option<u64>,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub drops: DropCounters,
}

/// Prior per-peer state passed into the passive liveness state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerLivenessMemory {
    pub previous_state: LivenessState,
    pub consecutive_misses: u32,
    pub previous_sample: Option<PeerTelemetrySample>,
}

/// Optional active probe signal used to reconcile passive telemetry with active reachability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveProbeHint {
    pub probe_kind: ProbeKind,
    pub status: ProbeStatus,
    pub rtt_ms: Option<u32>,
    pub pmtu_bytes: Option<u16>,
}

/// Hysteresis and staleness thresholds for the passive liveness state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LivenessThresholds {
    pub online_max_age_secs: u64,
    pub degraded_max_age_secs: u64,
    pub degraded_miss_threshold: u32,
    pub offline_miss_threshold: u32,
    pub nat_idle_gap_secs: u64,
    pub min_healthy_pmtu_bytes: u16,
}

impl Default for LivenessThresholds {
    fn default() -> Self {
        Self {
            online_max_age_secs: 90,
            degraded_max_age_secs: 180,
            degraded_miss_threshold: 2,
            offline_miss_threshold: 3,
            nat_idle_gap_secs: 45,
            min_healthy_pmtu_bytes: 1280,
        }
    }
}

/// Result of running passive liveness state transition + drop-counter delta classification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticAssessment {
    pub liveness_state: LivenessState,
    pub consecutive_misses: u32,
    pub root_cause: RootCause,
    pub deltas: DropCounterDeltas,
    pub explanation: String,
    pub suggested_action: String,
}

/// Compute safe counter deltas without unsigned underflow. If any monotonic counter
/// decreased relative to `prev`, `counter_reset_detected` is set to `true` and the
/// current sample's values are used as post-reset deltas.
pub fn compute_counter_deltas(
    current: &PeerTelemetrySample,
    prev: Option<&PeerTelemetrySample>,
) -> DropCounterDeltas {
    let Some(prev) = prev else {
        // First snapshot: establish baseline without falsely attributing historical totals
        // as a fresh drop spike, while still surfacing any non-zero drop counters only on
        // subsequent intervals (unless current has fresh traffic).
        return DropCounterDeltas::default();
    };

    let reset = current.rx_packets < prev.rx_packets
        || current.tx_packets < prev.tx_packets
        || current.rx_bytes < prev.rx_bytes
        || current.tx_bytes < prev.tx_bytes
        || current.drops.auth_drops < prev.drops.auth_drops
        || current.drops.replay_drops < prev.drops.replay_drops
        || current.drops.route_drops < prev.drops.route_drops
        || current.drops.mtu_drops < prev.drops.mtu_drops
        || current.drops.nat_keepalive_drops < prev.drops.nat_keepalive_drops
        || current.drops.other_drops < prev.drops.other_drops;

    if reset {
        return DropCounterDeltas {
            counter_reset_detected: true,
            rx_packets_delta: current.rx_packets,
            tx_packets_delta: current.tx_packets,
            rx_bytes_delta: current.rx_bytes,
            tx_bytes_delta: current.tx_bytes,
            auth_drops_delta: current.drops.auth_drops,
            replay_drops_delta: current.drops.replay_drops,
            route_drops_delta: current.drops.route_drops,
            mtu_drops_delta: current.drops.mtu_drops,
            nat_keepalive_drops_delta: current.drops.nat_keepalive_drops,
            other_drops_delta: current.drops.other_drops,
        };
    }

    DropCounterDeltas {
        counter_reset_detected: false,
        rx_packets_delta: current.rx_packets - prev.rx_packets,
        tx_packets_delta: current.tx_packets - prev.tx_packets,
        rx_bytes_delta: current.rx_bytes - prev.rx_bytes,
        tx_bytes_delta: current.tx_bytes - prev.tx_bytes,
        auth_drops_delta: current.drops.auth_drops - prev.drops.auth_drops,
        replay_drops_delta: current.drops.replay_drops - prev.drops.replay_drops,
        route_drops_delta: current.drops.route_drops - prev.drops.route_drops,
        mtu_drops_delta: current.drops.mtu_drops - prev.drops.mtu_drops,
        nat_keepalive_drops_delta: current.drops.nat_keepalive_drops
            - prev.drops.nat_keepalive_drops,
        other_drops_delta: current.drops.other_drops - prev.drops.other_drops,
    }
}

/// Evaluate passive liveness state and classify the most likely root cause from
/// counter deltas and optional active probe feedback.
pub fn evaluate_peer_diagnostics(
    sample: &PeerTelemetrySample,
    prev: Option<&PeerLivenessMemory>,
    probe_hint: Option<&ActiveProbeHint>,
    thresholds: &LivenessThresholds,
) -> DiagnosticAssessment {
    let prev_sample = prev.and_then(|p| p.previous_sample.as_ref());
    let prev_state = prev.map_or(LivenessState::Unknown, |p| p.previous_state);
    let prev_misses = prev.map_or(0, |p| p.consecutive_misses);

    let deltas = compute_counter_deltas(sample, prev_sample);

    // 1. Determine freshness of passive telemetry.
    let age_fresh = sample
        .last_handshake_secs
        .is_some_and(|age| age <= thresholds.online_max_age_secs);
    let age_stale_degraded = sample.last_handshake_secs.is_some_and(|age| {
        age > thresholds.online_max_age_secs && age <= thresholds.degraded_max_age_secs
    });
    let age_expired_offline = sample
        .last_handshake_secs
        .is_some_and(|age| age > thresholds.degraded_max_age_secs);
    let rx_progress = deltas.rx_packets_delta > 0 || deltas.rx_bytes_delta > 0;

    let is_fresh = (sample.reported_online && !age_stale_degraded && !age_expired_offline)
        || (age_fresh && rx_progress);

    // 2. Passive liveness state machine with hysteresis.
    let (mut liveness_state, consecutive_misses) = if is_fresh {
        (LivenessState::Online, 0)
    } else {
        let misses = prev_misses.saturating_add(1);
        let state = if sample.last_handshake_secs.is_none()
            && !sample.endpoint_known
            && prev_state == LivenessState::Unknown
            && misses < thresholds.offline_miss_threshold
        {
            LivenessState::Unknown
        } else if age_expired_offline || misses >= thresholds.offline_miss_threshold {
            LivenessState::Offline
        } else if age_stale_degraded
            || misses >= thresholds.degraded_miss_threshold
            || (!sample.reported_online && prev_state != LivenessState::Online)
        {
            LivenessState::Degraded
        } else {
            // Single transient miss while previously Online: hold Online (hysteresis)
            // unless age already crossed degraded threshold.
            LivenessState::Online
        };
        (state, misses)
    };

    // 3. Drop-counter delta root-cause classification.
    let pmtu_problem = probe_hint.is_some_and(|p| {
        p.probe_kind == ProbeKind::Pmtu
            && (p.status != ProbeStatus::Ok
                || p.pmtu_bytes
                    .is_some_and(|mtu| mtu < thresholds.min_healthy_pmtu_bytes))
    });
    let active_probe_ok = probe_hint.is_some_and(|p| p.status == ProbeStatus::Ok);
    let active_probe_failed = probe_hint.is_some_and(|p| p.status == ProbeStatus::Failed);

    let asymmetric_tx_without_rx = deltas.tx_packets_delta > 0
        && deltas.rx_packets_delta == 0
        && (sample.endpoint_known
            || sample
                .last_handshake_secs
                .is_some_and(|age| age >= thresholds.nat_idle_gap_secs));

    let (root_cause, explanation) = if deltas.counter_reset_detected {
        (
            RootCause::HubRestarted,
            "Monotonic Hub counters decreased between polls, indicating a Hub daemon restart or reload.".to_owned(),
        )
    } else if deltas.auth_drops_delta > 0 || deltas.replay_drops_delta > 0 {
        if liveness_state == LivenessState::Online {
            liveness_state = LivenessState::Degraded;
        }
        (
            RootCause::HandshakeOrAuthFailure,
            format!(
                "Authentication/crypto drop counters increased (+{} auth/decrypt, +{} replay).",
                deltas.auth_drops_delta, deltas.replay_drops_delta
            ),
        )
    } else if deltas.mtu_drops_delta > 0 || pmtu_problem {
        if liveness_state == LivenessState::Online {
            liveness_state = LivenessState::Degraded;
        }
        let pmtu_note = probe_hint
            .and_then(|p| p.pmtu_bytes)
            .map(|m| format!(" Active PMTU measured {m} bytes."))
            .unwrap_or_default();
        (
            RootCause::MtuOrFragmentationDrop,
            format!(
                "MTU/fragmentation drop counters increased (+{} mtu drops).{pmtu_note}",
                deltas.mtu_drops_delta
            ),
        )
    } else if deltas.route_drops_delta > 0 {
        if liveness_state == LivenessState::Online {
            liveness_state = LivenessState::Degraded;
        }
        (
            RootCause::PolicyOrRouteDrop,
            format!(
                "Route/policy ACL drop counters increased (+{} route/policy drops).",
                deltas.route_drops_delta
            ),
        )
    } else if deltas.nat_keepalive_drops_delta > 0
        || (asymmetric_tx_without_rx && !active_probe_failed)
        || (matches!(
            liveness_state,
            LivenessState::Degraded | LivenessState::Offline
        ) && sample.endpoint_known
            && active_probe_ok)
    {
        if liveness_state == LivenessState::Online {
            liveness_state = LivenessState::Degraded;
        }
        let reason = if deltas.nat_keepalive_drops_delta > 0 {
            format!(
                "NAT/keepalive drop counters increased (+{} nat drops) while peer endpoint is tracked.",
                deltas.nat_keepalive_drops_delta
            )
        } else if active_probe_ok {
            "Passive telemetry shows missing return traffic, but active probe reached the peer — confirming one-way NAT or return-path asymmetry.".to_owned()
        } else {
            format!(
                "Outbound traffic advanced (+{} tx packets) with zero inbound replies (+0 rx) past NAT idle window, indicating one-way NAT mapping loss.",
                deltas.tx_packets_delta
            )
        };
        (RootCause::OneWayNatLoss, reason)
    } else if active_probe_failed
        || liveness_state == LivenessState::Offline
        || (liveness_state == LivenessState::Degraded && !rx_progress)
    {
        if active_probe_failed && liveness_state == LivenessState::Online {
            liveness_state = LivenessState::Degraded;
        }
        let reason = if active_probe_failed {
            "Active probe failed and passive telemetry confirms peer is unreachable.".to_owned()
        } else if let Some(age) = sample.last_handshake_secs {
            format!(
                "Peer has no recent inbound traffic (last seen {age}s ago, {} consecutive missed polls).",
                consecutive_misses
            )
        } else {
            format!(
                "Peer has not completed a recent handshake ({} consecutive missed polls).",
                consecutive_misses
            )
        };
        (RootCause::Unreachable, reason)
    } else {
        (
            RootCause::Healthy,
            match sample.last_handshake_secs {
                Some(age) => format!(
                    "Peer is healthy (last seen {age}s ago, +{} rx / +{} tx packets, 0 drop deltas).",
                    deltas.rx_packets_delta, deltas.tx_packets_delta
                ),
                None => "Peer telemetry is nominal with zero drop deltas.".to_owned(),
            },
        )
    };

    DiagnosticAssessment {
        liveness_state,
        consecutive_misses,
        root_cause,
        deltas,
        explanation,
        suggested_action: root_cause.default_action().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(
        online: bool,
        endpoint_known: bool,
        age: Option<u64>,
        rx: u64,
        tx: u64,
        drops: DropCounters,
    ) -> PeerTelemetrySample {
        PeerTelemetrySample {
            peer_id: 3,
            captured_at: 1_700_000_000,
            reported_online: online,
            endpoint_known,
            last_handshake_secs: age,
            rx_packets: rx,
            tx_packets: tx,
            rx_bytes: rx * 100,
            tx_bytes: tx * 100,
            drops,
        }
    }

    #[test]
    fn passive_liveness_transitions_with_hysteresis_and_recovery() {
        let t = LivenessThresholds::default();

        // 1. Healthy online baseline.
        let s1 = sample(true, true, Some(10), 100, 100, DropCounters::default());
        let a1 = evaluate_peer_diagnostics(&s1, None, None, &t);
        assert_eq!(a1.liveness_state, LivenessState::Online);
        assert_eq!(a1.root_cause, RootCause::Healthy);
        assert_eq!(a1.consecutive_misses, 0);

        // 2. Single transient miss while age is still under online_max_age_secs holds Online.
        let s2 = sample(false, true, Some(50), 100, 100, DropCounters::default());
        let m1 = PeerLivenessMemory {
            previous_state: a1.liveness_state,
            consecutive_misses: a1.consecutive_misses,
            previous_sample: Some(s1),
        };
        let a2 = evaluate_peer_diagnostics(&s2, Some(&m1), None, &t);
        assert_eq!(a2.liveness_state, LivenessState::Online);
        assert_eq!(a2.consecutive_misses, 1);

        // 3. Second consecutive miss transitions to Degraded.
        let s3 = sample(false, true, Some(120), 100, 100, DropCounters::default());
        let m2 = PeerLivenessMemory {
            previous_state: a2.liveness_state,
            consecutive_misses: a2.consecutive_misses,
            previous_sample: Some(s2),
        };
        let a3 = evaluate_peer_diagnostics(&s3, Some(&m2), None, &t);
        assert_eq!(a3.liveness_state, LivenessState::Degraded);
        assert_eq!(a3.consecutive_misses, 2);

        // 4. Third consecutive miss / expired age transitions to Offline -> Unreachable.
        let s4 = sample(false, true, Some(220), 100, 100, DropCounters::default());
        let m3 = PeerLivenessMemory {
            previous_state: a3.liveness_state,
            consecutive_misses: a3.consecutive_misses,
            previous_sample: Some(s3),
        };
        let a4 = evaluate_peer_diagnostics(&s4, Some(&m3), None, &t);
        assert_eq!(a4.liveness_state, LivenessState::Offline);
        assert_eq!(a4.root_cause, RootCause::Unreachable);
        assert_eq!(a4.consecutive_misses, 3);

        // 5. Recovery back to Online resets consecutive_misses.
        let s5 = sample(true, true, Some(5), 140, 130, DropCounters::default());
        let m4 = PeerLivenessMemory {
            previous_state: a4.liveness_state,
            consecutive_misses: a4.consecutive_misses,
            previous_sample: Some(s4),
        };
        let a5 = evaluate_peer_diagnostics(&s5, Some(&m4), None, &t);
        assert_eq!(a5.liveness_state, LivenessState::Online);
        assert_eq!(a5.root_cause, RootCause::Healthy);
        assert_eq!(a5.consecutive_misses, 0);
    }

    #[test]
    fn distinguishes_one_way_nat_loss_from_unreachable() {
        let t = LivenessThresholds::default();
        let prev = sample(true, true, Some(15), 200, 200, DropCounters::default());
        let mem = PeerLivenessMemory {
            previous_state: LivenessState::Online,
            consecutive_misses: 0,
            previous_sample: Some(prev),
        };

        // TX advances while RX stays flat past NAT idle gap -> OneWayNatLoss.
        let nat_sample = sample(false, true, Some(110), 200, 240, DropCounters::default());
        let nat_assessment = evaluate_peer_diagnostics(&nat_sample, Some(&mem), None, &t);
        assert_eq!(nat_assessment.root_cause, RootCause::OneWayNatLoss);

        // Same passive sample, but active probe fails -> Unreachable.
        let failed_probe = ActiveProbeHint {
            probe_kind: ProbeKind::Tcp,
            status: ProbeStatus::Failed,
            rtt_ms: None,
            pmtu_bytes: None,
        };
        let unreach_assessment =
            evaluate_peer_diagnostics(&nat_sample, Some(&mem), Some(&failed_probe), &t);
        assert_eq!(unreach_assessment.root_cause, RootCause::Unreachable);
    }

    #[test]
    fn v1_liveness_events_are_not_drops() {
        let raw = BTreeMap::from([
            ("keepalive_rx".to_string(), 10),
            ("keepalive_tx".to_string(), 5),
            ("udp_endpoint_learned".to_string(), 3),
            ("drop_udp_drop_rule".to_string(), 2),
        ]);
        let drops = DropCounters::from_raw_map(&raw);
        assert_eq!(drops.total(), 2);
        assert_eq!(drops.route_drops, 2);
    }

    #[test]
    fn classifies_auth_mtu_policy_drops_and_counter_reset() {
        let t = LivenessThresholds::default();
        let prev = sample(true, true, Some(5), 500, 500, DropCounters::default());
        let mem = PeerLivenessMemory {
            previous_state: LivenessState::Online,
            consecutive_misses: 0,
            previous_sample: Some(prev),
        };

        // Auth/replay drops
        let auth_s = sample(
            true,
            true,
            Some(5),
            510,
            510,
            DropCounters {
                auth_drops: 4,
                replay_drops: 1,
                ..Default::default()
            },
        );
        let auth_a = evaluate_peer_diagnostics(&auth_s, Some(&mem), None, &t);
        assert_eq!(auth_a.root_cause, RootCause::HandshakeOrAuthFailure);
        assert_eq!(auth_a.liveness_state, LivenessState::Degraded);

        // MTU drops
        let mtu_s = sample(
            true,
            true,
            Some(5),
            510,
            510,
            DropCounters {
                mtu_drops: 3,
                ..Default::default()
            },
        );
        let mtu_a = evaluate_peer_diagnostics(&mtu_s, Some(&mem), None, &t);
        assert_eq!(mtu_a.root_cause, RootCause::MtuOrFragmentationDrop);

        // Policy/route drops
        let route_s = sample(
            true,
            true,
            Some(5),
            510,
            510,
            DropCounters {
                route_drops: 2,
                ..Default::default()
            },
        );
        let route_a = evaluate_peer_diagnostics(&route_s, Some(&mem), None, &t);
        assert_eq!(route_a.root_cause, RootCause::PolicyOrRouteDrop);

        // Counter reset (hub restarted -> counters drop from 500 to 12 without underflow)
        let reset_s = sample(true, true, Some(3), 12, 10, DropCounters::default());
        let reset_a = evaluate_peer_diagnostics(&reset_s, Some(&mem), None, &t);
        assert!(reset_a.deltas.counter_reset_detected);
        assert_eq!(reset_a.deltas.rx_packets_delta, 12);
        assert_eq!(reset_a.root_cause, RootCause::HubRestarted);
    }
}

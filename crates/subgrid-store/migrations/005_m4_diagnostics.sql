-- Subgrid M4 schema: passive peer telemetry snapshots and isolated active probe runs.
-- Strictly SQLite STRICT mode; zero secrets stored.

CREATE TABLE peer_telemetry_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hub_id TEXT NOT NULL REFERENCES hubs(id) ON DELETE CASCADE,
    node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE,
    peer_id INTEGER NOT NULL CHECK (peer_id BETWEEN 1 AND 65535),
    captured_at INTEGER NOT NULL CHECK (captured_at > 0),
    liveness_state TEXT NOT NULL CHECK (liveness_state IN ('online', 'degraded', 'offline', 'unknown')),
    consecutive_misses INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_misses >= 0),
    root_cause TEXT NOT NULL CHECK (root_cause IN (
        'healthy',
        'one_way_nat_loss',
        'unreachable',
        'handshake_or_auth_failure',
        'mtu_or_fragmentation_drop',
        'policy_or_route_drop',
        'hub_restarted'
    )),
    reported_online INTEGER NOT NULL DEFAULT 0 CHECK (reported_online IN (0, 1)),
    endpoint_known INTEGER NOT NULL DEFAULT 0 CHECK (endpoint_known IN (0, 1)),
    last_handshake_secs INTEGER CHECK (last_handshake_secs IS NULL OR last_handshake_secs >= 0),
    rx_packets INTEGER NOT NULL DEFAULT 0 CHECK (rx_packets >= 0),
    tx_packets INTEGER NOT NULL DEFAULT 0 CHECK (tx_packets >= 0),
    rx_bytes INTEGER NOT NULL DEFAULT 0 CHECK (rx_bytes >= 0),
    tx_bytes INTEGER NOT NULL DEFAULT 0 CHECK (tx_bytes >= 0),
    drop_counters_json TEXT NOT NULL DEFAULT '{}',
    drop_deltas_json TEXT NOT NULL DEFAULT '{}',
    explanation TEXT NOT NULL DEFAULT '',
    suggested_action TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX idx_peer_telemetry_hub_peer_time
    ON peer_telemetry_snapshots(hub_id, peer_id, captured_at DESC, id DESC);
CREATE INDEX idx_peer_telemetry_node_time
    ON peer_telemetry_snapshots(node_id, captured_at DESC, id DESC);

CREATE TABLE probe_runs (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    hub_id TEXT NOT NULL REFERENCES hubs(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_ip TEXT NOT NULL CHECK (length(target_ip) BETWEEN 7 AND 45),
    probe_kind TEXT NOT NULL CHECK (probe_kind IN ('tcp', 'icmp', 'pmtu')),
    port INTEGER CHECK (port IS NULL OR (port BETWEEN 1 AND 65535)),
    status TEXT NOT NULL CHECK (status IN ('ok', 'degraded', 'failed')),
    rtt_ms INTEGER CHECK (rtt_ms IS NULL OR rtt_ms >= 0),
    pmtu_bytes INTEGER CHECK (pmtu_bytes IS NULL OR (pmtu_bytes BETWEEN 576 AND 65535)),
    root_cause_hint TEXT NOT NULL DEFAULT 'healthy' CHECK (root_cause_hint IN (
        'healthy',
        'one_way_nat_loss',
        'unreachable',
        'handshake_or_auth_failure',
        'mtu_or_fragmentation_drop',
        'policy_or_route_drop',
        'hub_restarted'
    )),
    detail TEXT NOT NULL DEFAULT '',
    triggered_by_operator_id TEXT REFERENCES operators(id) ON DELETE SET NULL,
    started_at INTEGER NOT NULL CHECK (started_at > 0),
    finished_at INTEGER NOT NULL CHECK (finished_at >= started_at)
) STRICT;

CREATE INDEX idx_probe_runs_node_time
    ON probe_runs(node_id, started_at DESC);
CREATE INDEX idx_probe_runs_started
    ON probe_runs(started_at DESC);

PRAGMA user_version = 5;

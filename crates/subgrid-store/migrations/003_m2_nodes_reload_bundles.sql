-- Subgrid M2 schema additions (SQLite STRICT mode):
-- Hub reload/policy snapshots (never storing plaintext PSKs) and single-use offline bundles.

CREATE TABLE hub_reload_snapshots (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    hub_id TEXT NOT NULL REFERENCES hubs(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision >= 1),
    hub_role TEXT NOT NULL CHECK (hub_role IN ('hub', 'routed_hub')),
    peer_count INTEGER NOT NULL CHECK (peer_count >= 0),
    config_sha256 TEXT NOT NULL CHECK (length(config_sha256) = 64),
    policy_json TEXT NOT NULL CHECK (length(policy_json) >= 2),
    status TEXT NOT NULL CHECK (status IN ('applied', 'rolled_back', 'failed')),
    error_detail TEXT NOT NULL DEFAULT '',
    triggered_by TEXT NOT NULL CHECK (length(triggered_by) BETWEEN 1 AND 64),
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;
CREATE INDEX hub_reload_snapshots_hub ON hub_reload_snapshots(hub_id, created_at DESC, id DESC);

CREATE TABLE offline_bundles (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    format TEXT NOT NULL CHECK (format IN ('routeros_rsc', 'json')),
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    created_by TEXT NOT NULL CHECK (length(created_by) BETWEEN 1 AND 64),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    consumed_at INTEGER,
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;
CREATE INDEX offline_bundles_node ON offline_bundles(node_id, created_at DESC);
CREATE INDEX offline_bundles_expiry ON offline_bundles(expires_at);

PRAGMA user_version = 3;

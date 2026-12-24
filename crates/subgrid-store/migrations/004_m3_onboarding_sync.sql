-- Subgrid M3 schema additions (SQLite STRICT mode):
-- RFC 8628 Device Flow reservations/metadata, Scoped Pre-Auth Token metadata,
-- and hashed per-node sync credentials (zero plaintext tokens at rest).

ALTER TABLE device_flow_requests ADD COLUMN hub_id TEXT NOT NULL DEFAULT 'hub-default';
ALTER TABLE device_flow_requests ADD COLUMN node_type TEXT NOT NULL DEFAULT 'general_host';
ALTER TABLE device_flow_requests ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
ALTER TABLE device_flow_requests ADD COLUMN lan_group_id TEXT;
ALTER TABLE device_flow_requests ADD COLUMN requested_exports TEXT NOT NULL DEFAULT '[]';
ALTER TABLE device_flow_requests ADD COLUMN reserved_peer_id INTEGER;
ALTER TABLE device_flow_requests ADD COLUMN reserved_overlay_ip TEXT;
ALTER TABLE device_flow_requests ADD COLUMN approved_by TEXT;
ALTER TABLE device_flow_requests ADD COLUMN approved_at INTEGER;
ALTER TABLE device_flow_requests ADD COLUMN poll_interval_secs INTEGER NOT NULL DEFAULT 5;

CREATE INDEX device_flow_requests_state_exp ON device_flow_requests(state, expires_at);
CREATE INDEX device_flow_requests_reserved ON device_flow_requests(hub_id, state, reserved_peer_id);

ALTER TABLE enrollment_tokens ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE enrollment_tokens ADD COLUMN lan_group_id TEXT;

CREATE INDEX enrollment_tokens_hub ON enrollment_tokens(hub_id, created_at DESC);

CREATE TABLE node_sync_tokens (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    last_used_at INTEGER,
    revoked_at INTEGER
) STRICT;
CREATE INDEX node_sync_tokens_node ON node_sync_tokens(node_id, created_at DESC);

PRAGMA user_version = 4;

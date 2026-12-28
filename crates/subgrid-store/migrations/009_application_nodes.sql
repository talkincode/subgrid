-- Store::init runs this rebuild in one transaction with foreign keys temporarily
-- disabled so replacing nodes does not cascade to dependent tables.
CREATE TABLE nodes_v9 (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    hub_id TEXT NOT NULL REFERENCES hubs(id) ON DELETE RESTRICT,
    peer_id INTEGER NOT NULL CHECK (peer_id BETWEEN 2 AND 129),
    name TEXT NOT NULL UNIQUE CHECK (
        length(name) BETWEEN 1 AND 32 AND name = lower(name)
        AND name GLOB '[a-z]*' AND name NOT GLOB '*[^a-z0-9_-]*'
        AND name <> 'hub'
    ),
    display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 128),
    node_type TEXT NOT NULL CHECK (node_type IN ('general_host', 'network_device', 'edge_node', 'application')),
    overlay_ip TEXT NOT NULL UNIQUE CHECK (length(overlay_ip) BETWEEN 9 AND 18),
    psk_ciphertext BLOB NOT NULL CHECK (length(psk_ciphertext) >= 32),
    psk_version INTEGER NOT NULL DEFAULT 1 CHECK (psk_version >= 1),
    device_pubkey BLOB CHECK (device_pubkey IS NULL OR length(device_pubkey) = 32),
    mtu INTEGER NOT NULL DEFAULT 1436 CHECK (mtu BETWEEN 576 AND 1452),
    status TEXT NOT NULL DEFAULT 'provisioned' CHECK (status IN ('provisioned', 'online', 'degraded', 'offline', 'suspended')),
    last_endpoint TEXT NOT NULL DEFAULT '',
    last_seen_at INTEGER,
    config_version INTEGER NOT NULL DEFAULT 1 CHECK (config_version >= 1),
    applied_version INTEGER NOT NULL DEFAULT 0 CHECK (applied_version >= 0),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    UNIQUE (hub_id, peer_id)
) STRICT;
INSERT INTO nodes_v9 SELECT * FROM nodes;
DROP TABLE nodes;
ALTER TABLE nodes_v9 RENAME TO nodes;

CREATE TABLE enrollment_tokens_v9 (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    hub_id TEXT NOT NULL REFERENCES hubs(id) ON DELETE CASCADE,
    node_type TEXT NOT NULL CHECK (node_type IN ('general_host', 'network_device', 'edge_node', 'application')),
    max_uses INTEGER NOT NULL CHECK (max_uses >= 1),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0 AND used_count <= max_uses),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    created_by TEXT NOT NULL,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    description TEXT NOT NULL DEFAULT '',
    lan_group_id TEXT
) STRICT;
INSERT INTO enrollment_tokens_v9 SELECT * FROM enrollment_tokens;
DROP TABLE enrollment_tokens;
ALTER TABLE enrollment_tokens_v9 RENAME TO enrollment_tokens;

CREATE INDEX enrollment_tokens_hub ON enrollment_tokens(hub_id, created_at DESC);

PRAGMA user_version = 9;

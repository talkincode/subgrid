-- Subgrid M0 initial schema (SQLite STRICT mode).
-- Link PSKs are stored exclusively as envelope-encrypted blobs (never plaintext).

CREATE TABLE hubs (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 128),
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    cluster_role TEXT NOT NULL DEFAULT 'standalone' CHECK (cluster_role IN ('standalone', 'primary', 'standby', 'shard')),
    local_id INTEGER NOT NULL DEFAULT 1 CHECK (local_id BETWEEN 1 AND 65535),
    endpoint TEXT NOT NULL CHECK (length(endpoint) BETWEEN 3 AND 128),
    listen_port INTEGER NOT NULL CHECK (listen_port BETWEEN 1 AND 65535),
    management_subnet TEXT NOT NULL CHECK (length(management_subnet) BETWEEN 9 AND 18),
    reserve_probe INTEGER NOT NULL DEFAULT 1 CHECK (reserve_probe IN (0, 1)),
    obfuscate INTEGER NOT NULL DEFAULT 1 CHECK (obfuscate IN (0, 1)),
    config_revision INTEGER NOT NULL DEFAULT 1 CHECK (config_revision >= 1),
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;

CREATE TABLE nodes (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    hub_id TEXT NOT NULL REFERENCES hubs(id) ON DELETE RESTRICT,
    peer_id INTEGER NOT NULL CHECK (peer_id BETWEEN 2 AND 129),
    name TEXT NOT NULL UNIQUE CHECK (
        length(name) BETWEEN 1 AND 32 AND name = lower(name)
        AND name GLOB '[a-z]*' AND name NOT GLOB '*[^a-z0-9_-]*'
        AND name <> 'hub'
    ),
    display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 128),
    node_type TEXT NOT NULL CHECK (node_type IN ('general_host', 'network_device', 'edge_node')),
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

CREATE TABLE node_exports (
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    cidr TEXT NOT NULL UNIQUE CHECK (length(cidr) BETWEEN 9 AND 18),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    PRIMARY KEY (node_id, cidr)
) STRICT;

CREATE TABLE ip_quarantine (
    hub_id TEXT NOT NULL REFERENCES hubs(id) ON DELETE CASCADE,
    peer_id INTEGER NOT NULL CHECK (peer_id BETWEEN 2 AND 129),
    overlay_ip TEXT NOT NULL,
    release_after INTEGER NOT NULL CHECK (release_after > 0),
    PRIMARY KEY (hub_id, peer_id)
) STRICT;

CREATE TABLE lan_groups (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    hub_id TEXT NOT NULL REFERENCES hubs(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    UNIQUE (hub_id, name)
) STRICT;

CREATE TABLE lan_group_members (
    group_id TEXT NOT NULL REFERENCES lan_groups(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, node_id)
) STRICT;

-- Device Flow (RFC 8628) pending and resolved requests.
CREATE TABLE device_flow_requests (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    user_code TEXT NOT NULL UNIQUE CHECK (length(user_code) BETWEEN 8 AND 16),
    device_code_hash BLOB NOT NULL UNIQUE CHECK (length(device_code_hash) = 32),
    device_pubkey BLOB NOT NULL CHECK (length(device_pubkey) = 32),
    requested_name TEXT NOT NULL CHECK (length(requested_name) BETWEEN 1 AND 64),
    source_ip TEXT NOT NULL CHECK (length(source_ip) BETWEEN 3 AND 64),
    underlay_summary TEXT NOT NULL DEFAULT '[]',
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'denied', 'expired', 'consumed')),
    assigned_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;

-- Scoped pre-authorized onboarding tokens for edge nodes / automation.
CREATE TABLE enrollment_tokens (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    hub_id TEXT NOT NULL REFERENCES hubs(id) ON DELETE CASCADE,
    node_type TEXT NOT NULL CHECK (node_type IN ('general_host', 'network_device', 'edge_node')),
    max_uses INTEGER NOT NULL CHECK (max_uses >= 1),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0 AND used_count <= max_uses),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    created_by TEXT NOT NULL,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;

-- Browser operators (mirrors Radix's level + capability bitmask RBAC design).
-- Capabilities: diagnostics=1, audit=2, node_profile=4, onboarding=8, routing=16, quarantine=32.
CREATE TABLE operators (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    username TEXT NOT NULL UNIQUE CHECK (
        length(username) BETWEEN 3 AND 64 AND username = lower(username)
        AND username GLOB '[a-z0-9]*' AND username NOT GLOB '*[^a-z0-9._-]*'
    ),
    display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 128),
    password_hash TEXT NOT NULL CHECK (length(password_hash) BETWEEN 24 AND 512),
    access_level TEXT NOT NULL CHECK (access_level IN ('viewer', 'operator', 'admin')),
    capabilities INTEGER NOT NULL CHECK (
        capabilities BETWEEN 0 AND 63
        AND (access_level <> 'viewer' OR capabilities BETWEEN 0 AND 3)
        AND (access_level <> 'admin' OR capabilities = 63)
    ),
    passkey_required INTEGER NOT NULL DEFAULT 0 CHECK (passkey_required IN (0, 1)),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    must_change_password INTEGER NOT NULL DEFAULT 1 CHECK (must_change_password IN (0, 1)),
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;

CREATE TABLE operator_passkeys (
    id BLOB PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 1024),
    operator_id TEXT NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
    material TEXT NOT NULL CHECK (length(material) BETWEEN 1 AND 32768),
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;
CREATE INDEX operator_passkeys_owner ON operator_passkeys(operator_id, created_at, id);

CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 64),
    target_type TEXT NOT NULL CHECK (length(target_type) BETWEEN 1 AND 32),
    target_id TEXT NOT NULL CHECK (length(target_id) BETWEEN 0 AND 64),
    outcome TEXT NOT NULL CHECK (outcome IN ('ok', 'denied', 'failed')),
    detail TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;

PRAGMA user_version = 1;

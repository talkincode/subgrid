-- Subgrid M5 schema: remote hub cluster registration, monotonic HA fencing epochs,
-- and verified SQLite online backup records. Strictly SQLite STRICT mode; zero secrets stored.

CREATE TABLE remote_hubs (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    hub_id TEXT NOT NULL REFERENCES hubs(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 2 AND 64),
    cluster_role TEXT NOT NULL CHECK (cluster_role IN ('primary', 'standby', 'shard')),
    ha_pattern TEXT NOT NULL CHECK (ha_pattern IN ('pattern_a', 'pattern_b')),
    client_cert_fingerprint_sha256 TEXT NOT NULL UNIQUE CHECK (length(client_cert_fingerprint_sha256) = 64),
    endpoint_url TEXT NOT NULL DEFAULT '' CHECK (length(endpoint_url) <= 256),
    status TEXT NOT NULL DEFAULT 'registered' CHECK (status IN ('registered', 'synced', 'degraded', 'offline')),
    current_epoch INTEGER NOT NULL DEFAULT 0 CHECK (current_epoch >= 0),
    last_applied_revision INTEGER NOT NULL DEFAULT 0 CHECK (last_applied_revision >= 0),
    last_seen_at INTEGER CHECK (last_seen_at IS NULL OR last_seen_at > 0),
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    updated_at INTEGER NOT NULL CHECK (updated_at >= created_at)
) STRICT;

CREATE INDEX idx_remote_hubs_hub_id ON remote_hubs(hub_id, created_at DESC);

CREATE TABLE cluster_epochs (
    hub_id TEXT PRIMARY KEY REFERENCES hubs(id) ON DELETE CASCADE,
    current_epoch INTEGER NOT NULL DEFAULT 1 CHECK (current_epoch >= 1),
    last_promoted_by TEXT NOT NULL DEFAULT 'system',
    updated_at INTEGER NOT NULL CHECK (updated_at > 0)
) STRICT;

CREATE TABLE backup_records (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    backup_path TEXT NOT NULL CHECK (length(backup_path) BETWEEN 1 AND 512),
    schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
    cluster_epoch INTEGER NOT NULL CHECK (cluster_epoch >= 1),
    config_revision INTEGER NOT NULL CHECK (config_revision >= 0),
    db_sha256 TEXT NOT NULL CHECK (length(db_sha256) = 64),
    db_size_bytes INTEGER NOT NULL CHECK (db_size_bytes >= 0),
    created_by_operator_id TEXT REFERENCES operators(id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK (status IN ('verified', 'failed')),
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;

CREATE INDEX idx_backup_records_created ON backup_records(created_at DESC);

PRAGMA user_version = 6;

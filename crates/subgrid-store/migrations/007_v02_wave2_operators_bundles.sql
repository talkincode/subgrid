-- Subgrid v0.2 Wave 2 schema additions (SQLite STRICT mode):
-- operator updated_at bookkeeping and additional single-use offline bundle formats
-- (OpenWrt shell/UCI provisioning script, Linux systemd provisioning script).

ALTER TABLE operators ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0 CHECK (updated_at >= 0);
UPDATE operators SET updated_at = created_at WHERE updated_at = 0;

CREATE TABLE offline_bundles_v7 (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    format TEXT NOT NULL CHECK (format IN ('routeros_rsc', 'json', 'openwrt', 'linux_systemd')),
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    created_by TEXT NOT NULL CHECK (length(created_by) BETWEEN 1 AND 64),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    consumed_at INTEGER,
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;
INSERT INTO offline_bundles_v7 (id, node_id, format, token_hash, created_by, expires_at, consumed_at, created_at)
    SELECT id, node_id, format, token_hash, created_by, expires_at, consumed_at, created_at FROM offline_bundles;
DROP TABLE offline_bundles;
ALTER TABLE offline_bundles_v7 RENAME TO offline_bundles;
CREATE INDEX offline_bundles_node ON offline_bundles(node_id, created_at DESC);
CREATE INDEX offline_bundles_expiry ON offline_bundles(expires_at);

PRAGMA user_version = 7;

-- Subgrid v0.2 Wave 3 schema additions (SQLite STRICT mode):
-- small key/value table for server-wide metadata such as the last-seen active
-- Ed25519 signing key_id used to detect signing-key rollovers across restarts.

CREATE TABLE system_metadata (
    key TEXT PRIMARY KEY CHECK (length(key) BETWEEN 1 AND 128),
    value TEXT NOT NULL CHECK (length(value) <= 4096),
    updated_at INTEGER NOT NULL CHECK (updated_at > 0)
) STRICT;

PRAGMA user_version = 8;

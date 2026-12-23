-- Subgrid M1 schema additions (SQLite STRICT mode):
-- Operator sessions (with revision invalidation and CSRF tokens),
-- single-use WebAuthn challenges, and two-step review confirmations.

CREATE TABLE operator_sessions (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    operator_id TEXT NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    operator_revision INTEGER NOT NULL CHECK (operator_revision >= 1),
    csrf_token TEXT NOT NULL CHECK (length(csrf_token) = 64),
    auth_method TEXT NOT NULL CHECK (auth_method IN ('password', 'passkey')),
    step_up_until INTEGER NOT NULL DEFAULT 0 CHECK (step_up_until >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    revoked_at INTEGER,
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;
CREATE INDEX operator_sessions_owner ON operator_sessions(operator_id, created_at);

CREATE TABLE auth_challenges (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    purpose TEXT NOT NULL CHECK (purpose IN ('passkey_register', 'passkey_login', 'passkey_step_up')),
    operator_id TEXT REFERENCES operators(id) ON DELETE CASCADE,
    session_id TEXT REFERENCES operator_sessions(id) ON DELETE CASCADE,
    challenge BLOB NOT NULL UNIQUE CHECK (length(challenge) = 32),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    consumed_at INTEGER,
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;
CREATE INDEX auth_challenges_expiry ON auth_challenges(expires_at);

CREATE TABLE pending_reviews (
    token TEXT PRIMARY KEY CHECK (length(token) = 64),
    operator_id TEXT NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL REFERENCES operator_sessions(id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 64),
    target_type TEXT NOT NULL CHECK (length(target_type) BETWEEN 1 AND 32),
    target_id TEXT NOT NULL CHECK (length(target_id) BETWEEN 0 AND 64),
    summary TEXT NOT NULL CHECK (length(summary) BETWEEN 1 AND 512),
    payload_json TEXT NOT NULL CHECK (length(payload_json) >= 2),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    consumed_at INTEGER,
    created_at INTEGER NOT NULL CHECK (created_at > 0)
) STRICT;
CREATE INDEX pending_reviews_owner ON pending_reviews(operator_id, expires_at);

PRAGMA user_version = 2;

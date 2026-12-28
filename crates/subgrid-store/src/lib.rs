//! SQLite STRICT persistence, RBAC access model, operator sessions, and audit journal for Subgrid.

pub mod auth;
pub mod backup;
pub mod cluster;
pub mod diagnostics;
pub mod hygiene;
pub mod link;
pub mod metadata;
pub mod nodes;
pub mod onboarding;
pub mod operators;
pub mod rotation;

use rusqlite::{Connection, Result as SqlResult, params};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const INITIAL_SCHEMA: &str = include_str!("../migrations/001_initial.sql");
pub const M1_AUTH_SCHEMA: &str = include_str!("../migrations/002_m1_auth.sql");
pub const M2_NODES_RELOAD_BUNDLES_SCHEMA: &str =
    include_str!("../migrations/003_m2_nodes_reload_bundles.sql");
pub const M3_ONBOARDING_SYNC_SCHEMA: &str =
    include_str!("../migrations/004_m3_onboarding_sync.sql");
pub const M4_DIAGNOSTICS_SCHEMA: &str = include_str!("../migrations/005_m4_diagnostics.sql");
pub const M5_CLUSTER_BACKUP_SCHEMA: &str = include_str!("../migrations/006_m5_cluster_backup.sql");
pub const V02_WAVE2_SCHEMA: &str =
    include_str!("../migrations/007_v02_wave2_operators_bundles.sql");
pub const V02_WAVE3_SCHEMA: &str = include_str!("../migrations/008_v02_wave3_key_metadata.sql");
pub const APPLICATION_NODES_SCHEMA: &str = include_str!("../migrations/009_application_nodes.sql");
pub const LATEST_SCHEMA_VERSION: i64 = 9;

#[derive(Debug)]
pub enum StoreError {
    Sql(rusqlite::Error),
    InvalidInput(String),
    NotFound,
    InvalidCredentials,
    OperatorDisabled,
    PasskeyRequired,
    InvalidSession,
    SessionExpired,
    StaleSessionRevision,
    ChallengeInvalid,
    ChallengeExpired,
    ReviewInvalid,
    ReviewExpired,
    LastAdminProtected,
    Conflict(String),
    BundleExpired,
    BundleConsumed,
    DeviceFlowPending,
    DeviceFlowExpired,
    DeviceFlowDenied,
    DeviceFlowConsumed,
    TokenInvalid,
    TokenRevoked,
    TokenExpired,
    TokenExhausted,
    TokenScopeMismatch(String),
    NodeDisabled,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sql(e) => write!(f, "database error: {e}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::NotFound => f.write_str("record not found"),
            Self::InvalidCredentials => f.write_str("invalid username or password"),
            Self::OperatorDisabled => f.write_str("operator account is disabled"),
            Self::PasskeyRequired => f.write_str("passkey login is required for this operator"),
            Self::InvalidSession => f.write_str("invalid or revoked session"),
            Self::SessionExpired => f.write_str("session expired"),
            Self::StaleSessionRevision => {
                f.write_str("session invalidated because operator access or credentials changed")
            }
            Self::ChallengeInvalid => {
                f.write_str("invalid or already used authentication challenge")
            }
            Self::ChallengeExpired => f.write_str("authentication challenge expired"),
            Self::ReviewInvalid => f.write_str("invalid or already consumed review token"),
            Self::ReviewExpired => f.write_str("review confirmation expired"),
            Self::LastAdminProtected => {
                f.write_str("cannot disable or demote the last enabled admin operator")
            }
            Self::Conflict(msg) => write!(f, "conflict: {msg}"),
            Self::BundleExpired => f.write_str("offline bundle token expired"),
            Self::BundleConsumed => f.write_str("offline bundle token already consumed"),
            Self::DeviceFlowPending => f.write_str("device authorization is still pending"),
            Self::DeviceFlowExpired => f.write_str("device authorization request expired"),
            Self::DeviceFlowDenied => f.write_str("device authorization request was denied"),
            Self::DeviceFlowConsumed => f.write_str("device authorization code already consumed"),
            Self::TokenInvalid => f.write_str("invalid token"),
            Self::TokenRevoked => f.write_str("token has been revoked"),
            Self::TokenExpired => f.write_str("token has expired"),
            Self::TokenExhausted => f.write_str("token has reached its maximum uses"),
            Self::TokenScopeMismatch(msg) => write!(f, "token scope mismatch: {msg}"),
            Self::NodeDisabled => f.write_str("node is disabled or suspended"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sql(value)
    }
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(1))
        .unwrap_or(1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperatorLevel {
    Viewer,
    Operator,
    Admin,
}

impl OperatorLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum OperatorCapability {
    Diagnostics = 1,
    Audit = 2,
    NodeProfile = 4,
    Onboarding = 8,
    Routing = 16,
    Quarantine = 32,
}

pub const ALL_CAPABILITIES: u32 = 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatorAccess {
    level: OperatorLevel,
    capabilities: u32,
}

impl OperatorAccess {
    pub const fn viewer(capabilities: u32) -> Self {
        Self {
            level: OperatorLevel::Viewer,
            capabilities: capabilities & 3,
        }
    }

    pub const fn operator(capabilities: u32) -> Self {
        Self {
            level: OperatorLevel::Operator,
            capabilities: capabilities & ALL_CAPABILITIES,
        }
    }

    pub const fn admin() -> Self {
        Self {
            level: OperatorLevel::Admin,
            capabilities: ALL_CAPABILITIES,
        }
    }

    pub const fn level(self) -> OperatorLevel {
        self.level
    }

    pub const fn capabilities(self) -> u32 {
        self.capabilities
    }

    pub const fn allows(self, cap: OperatorCapability) -> bool {
        if matches!(self.level, OperatorLevel::Admin) {
            return true;
        }
        (self.capabilities & (cap as u32)) != 0
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DashboardSummary {
    pub hub_count: i64,
    pub node_count: i64,
    pub online_nodes: i64,
    pub operator_count: i64,
    pub passkey_count: i64,
    pub pending_device_flows: i64,
    pub audit_event_count: i64,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open_memory() -> SqlResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    pub fn open(path: impl AsRef<Path>) -> SqlResult<Self> {
        if let Some(parent) = path.as_ref().parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    fn init(mut conn: Connection) -> SqlResult<Self> {
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")?;
        let mut version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version == 0 {
            conn.execute_batch(INITIAL_SCHEMA)?;
            version = 1;
        }
        if version == 1 {
            conn.execute_batch(M1_AUTH_SCHEMA)?;
            version = 2;
        }
        if version == 2 {
            conn.execute_batch(M2_NODES_RELOAD_BUNDLES_SCHEMA)?;
            version = 3;
        }
        if version == 3 {
            conn.execute_batch(M3_ONBOARDING_SYNC_SCHEMA)?;
            version = 4;
        }
        if version == 4 {
            conn.execute_batch(M4_DIAGNOSTICS_SCHEMA)?;
            version = 5;
        }
        if version == 5 {
            conn.execute_batch(M5_CLUSTER_BACKUP_SCHEMA)?;
            version = 6;
        }
        if version == 6 {
            conn.execute_batch(V02_WAVE2_SCHEMA)?;
            version = 7;
        }
        if version == 7 {
            conn.execute_batch(V02_WAVE3_SCHEMA)?;
            version = 8;
        }
        if version == 8 {
            // Foreign-key enforcement is connection-local and cannot change inside a
            // transaction. On error the transaction rolls back and init drops conn.
            conn.pragma_update(None, "foreign_keys", false)?;
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute_batch(APPLICATION_NODES_SCHEMA)?;
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY),
                    Some("foreign key violation during application node migration".into()),
                ));
            }
            tx.commit()?;
            conn.pragma_update(None, "foreign_keys", true)?;
        }
        Ok(Self { conn })
    }

    pub fn schema_version(&self) -> SqlResult<i64> {
        self.conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ensure_default_hub(
        &self,
        id: &str,
        display_name: &str,
        local_id: u16,
        endpoint: &str,
        listen_port: u16,
        management_subnet: &str,
        reserve_probe: bool,
        obfuscate: bool,
        now: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO hubs
                (id, display_name, is_default, local_id, endpoint, listen_port,
                 management_subnet, reserve_probe, obfuscate, created_at)
             VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id,
                display_name,
                i64::from(local_id),
                endpoint,
                i64::from(listen_port),
                management_subnet,
                i64::from(reserve_probe),
                i64::from(obfuscate),
                now,
            ],
        )?;
        Ok(())
    }

    pub fn dashboard_summary(&self) -> Result<DashboardSummary, StoreError> {
        Ok(DashboardSummary {
            hub_count: self
                .conn
                .query_row("SELECT COUNT(*) FROM hubs", [], |r| r.get(0))?,
            node_count: self
                .conn
                .query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))?,
            online_nodes: self.conn.query_row(
                "SELECT COUNT(*) FROM nodes WHERE status = 'online'",
                [],
                |r| r.get(0),
            )?,
            operator_count: self.conn.query_row(
                "SELECT COUNT(*) FROM operators WHERE enabled = 1",
                [],
                |r| r.get(0),
            )?,
            passkey_count: self.conn.query_row(
                "SELECT COUNT(*) FROM operator_passkeys",
                [],
                |r| r.get(0),
            )?,
            pending_device_flows: self.conn.query_row(
                "SELECT COUNT(*) FROM device_flow_requests WHERE state = 'pending'",
                [],
                |r| r.get(0),
            )?,
            audit_event_count: self.conn.query_row(
                "SELECT COUNT(*) FROM audit_events",
                [],
                |r| r.get(0),
            )?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{ChallengePurpose, NewOperator};

    #[test]
    fn application_migration_rolls_back_then_preserves_v8_data() {
        let path = std::env::temp_dir().join(format!("subgrid-{}.db", rand::random::<u64>()));
        let conn = Connection::open(&path).unwrap();
        for schema in [
            INITIAL_SCHEMA,
            M1_AUTH_SCHEMA,
            M2_NODES_RELOAD_BUNDLES_SCHEMA,
            M3_ONBOARDING_SYNC_SCHEMA,
            M4_DIAGNOSTICS_SCHEMA,
            M5_CLUSTER_BACKUP_SCHEMA,
            V02_WAVE2_SCHEMA,
            V02_WAVE3_SCHEMA,
        ] {
            conn.execute_batch(schema).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO hubs (id, display_name, endpoint, listen_port, management_subnet, created_at)
                 VALUES ('h', 'Hub', '127.0.0.1:18020', 18020, '10.70.0.0/24', 1);
             INSERT INTO nodes (id, hub_id, peer_id, name, display_name, node_type, overlay_ip, psk_ciphertext, created_at)
                 VALUES ('n', 'h', 3, 'gateway', 'Gateway', 'network_device', '10.70.0.3/32', zeroblob(48), 1);
             INSERT INTO node_exports VALUES ('n', '192.168.1.0/24', 1);
             INSERT INTO enrollment_tokens (id, token_hash, hub_id, node_type, max_uses, used_count,
                                            expires_at, created_by, created_at, description)
                 VALUES ('t', zeroblob(32), 'h', 'edge_node', 3, 1, 100, 'test', 1, 'fleet');
             PRAGMA foreign_keys = OFF;
             INSERT INTO node_exports VALUES ('missing', '192.168.2.0/24', 1);",
        ).unwrap();
        drop(conn);

        // The final FK check must abort the entire rebuild, including user_version.
        assert!(Store::open(&path).is_err());
        let conn = Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 8);
        assert!(
            conn.execute("UPDATE nodes SET node_type='application'", [])
                .is_err()
        );
        conn.execute("DELETE FROM node_exports WHERE node_id='missing'", [])
            .unwrap();
        drop(conn);

        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
        let node = store.get_node_with_secret("n").unwrap();
        assert_eq!(node.node.exports, ["192.168.1.0/24"]);
        assert_eq!(node.psk_ciphertext, vec![0; 48]);
        let conn = store.connection();
        assert!(
            conn.prepare(
                "SELECT 1 FROM enrollment_tokens INDEXED BY enrollment_tokens_hub
            WHERE id='t' AND token_hash=zeroblob(32) AND node_type='edge_node'
            AND description='fleet' AND used_count=1 AND max_uses=3"
            )
            .unwrap()
            .exists([])
            .unwrap()
        );
        assert!(conn.execute("DELETE FROM hubs WHERE id='h'", []).is_err());
        assert!(
            conn.execute("UPDATE enrollment_tokens SET node_type='bogus'", [])
                .is_err()
        );
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn initializes_strict_schema_and_enforces_rbac_constraints() {
        let store = Store::open_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), LATEST_SCHEMA_VERSION);

        // Viewer cannot hold write capability bits (only diagnostics=1, audit=2).
        let bad_viewer = store.connection().execute(
            "INSERT INTO operators (id, username, display_name, password_hash, access_level, capabilities, created_at)
             VALUES ('op1', 'viewer1', 'Viewer', '$argon2id$v=19$m=19456,t=2,p=1$synthetic', 'viewer', 8, 1700000000)",
            [],
        );
        assert!(bad_viewer.is_err());

        // Valid admin succeeds.
        store.connection().execute(
            "INSERT INTO operators (id, username, display_name, password_hash, access_level, capabilities, created_at)
             VALUES ('op2', 'admin1', 'Admin', '$argon2id$v=19$m=19456,t=2,p=1$synthetic', 'admin', 63, 1700000000)",
            [],
        ).unwrap();

        // Reserved hub name rejected in nodes table.
        store.connection().execute(
            "INSERT INTO hubs (id, display_name, is_default, endpoint, listen_port, management_subnet, created_at)
             VALUES ('hub-default', 'Default Hub', 1, '127.0.0.1:18020', 18020, '10.70.0.0/24', 1700000000)",
            [],
        ).unwrap();
        let reserved = store.connection().execute(
            "INSERT INTO nodes (id, hub_id, peer_id, name, display_name, node_type, overlay_ip, psk_ciphertext, created_at)
             VALUES ('n1', 'hub-default', 3, 'hub', 'Bad Hub', 'general_host', '10.70.0.3/32', zeroblob(48), 1700000000)",
            [],
        );
        assert!(reserved.is_err());
    }

    #[test]
    fn operator_access_checks_capabilities() {
        let viewer = OperatorAccess::viewer(OperatorCapability::Diagnostics as u32);
        assert!(viewer.allows(OperatorCapability::Diagnostics));
        assert!(!viewer.allows(OperatorCapability::Onboarding));

        let op = OperatorAccess::operator(
            (OperatorCapability::Onboarding as u32) | (OperatorCapability::NodeProfile as u32),
        );
        assert!(op.allows(OperatorCapability::Onboarding));
        assert!(!op.allows(OperatorCapability::Routing));

        let admin = OperatorAccess::admin();
        assert!(admin.allows(OperatorCapability::Quarantine));
    }

    #[test]
    fn argon2_auth_session_revision_invalidation_and_last_admin_rollback() {
        let mut store = Store::open_memory().unwrap();
        let now = 1_750_000_000;

        let admin = store
            .create_operator(
                NewOperator {
                    id: None,
                    username: "rootadmin".to_owned(),
                    display_name: "Root Admin".to_owned(),
                    password: "synthetic-strong-pass-1".to_owned(),
                    access_level: OperatorLevel::Admin,
                    capabilities: ALL_CAPABILITIES,
                    passkey_required: false,
                    must_change_password: false,
                },
                now,
            )
            .unwrap();

        // Wrong password fails; right password succeeds.
        assert!(matches!(
            store.authenticate_password("rootadmin", "wrong-password-123"),
            Err(StoreError::InvalidCredentials)
        ));
        let authed = store
            .authenticate_password("rootadmin", "synthetic-strong-pass-1")
            .unwrap();
        assert_eq!(authed.id, admin.id);

        // Create operator + session.
        let op = store
            .create_operator(
                NewOperator {
                    id: None,
                    username: "noc_op".to_owned(),
                    display_name: "NOC Operator".to_owned(),
                    password: "synthetic-strong-pass-2".to_owned(),
                    access_level: OperatorLevel::Operator,
                    capabilities: OperatorCapability::Diagnostics as u32,
                    passkey_required: false,
                    must_change_password: false,
                },
                now,
            )
            .unwrap();

        let sess = store.create_session(&op, "password", 3600, now).unwrap();
        assert!(store.validate_session(&sess.raw_token, now + 10).is_ok());

        // Bumping operator access revokes active sessions and increments revision.
        let updated = store
            .update_operator_access(
                &op.id,
                OperatorLevel::Operator,
                (OperatorCapability::Diagnostics as u32) | (OperatorCapability::Audit as u32),
                true,
                false,
                now + 20,
            )
            .unwrap();
        assert_eq!(updated.revision, op.revision + 1);
        assert!(matches!(
            store.validate_session(&sess.raw_token, now + 21),
            Err(StoreError::InvalidSession)
        ));

        // Even if an unrevoked session had a stale revision, validate_session rejects it.
        let sess2 = store
            .create_session(&updated, "password", 3600, now + 30)
            .unwrap();
        store
            .connection()
            .execute(
                "UPDATE operators SET revision = revision + 1 WHERE id = ?1",
                params![op.id],
            )
            .unwrap();
        assert!(matches!(
            store.validate_session(&sess2.raw_token, now + 35),
            Err(StoreError::StaleSessionRevision)
        ));

        // Attempting to disable the last enabled admin fails and rolls back cleanly.
        assert!(matches!(
            store.update_operator_access(
                &admin.id,
                OperatorLevel::Admin,
                63,
                false,
                false,
                now + 40
            ),
            Err(StoreError::LastAdminProtected)
        ));
        let still_admin = store.get_operator_by_id(&admin.id).unwrap();
        assert!(still_admin.enabled);
        assert_eq!(still_admin.revision, admin.revision);
    }

    #[test]
    fn challenges_and_pending_reviews_are_single_use_and_expire() {
        let mut store = Store::open_memory().unwrap();
        let now = 1_750_000_000;

        let admin = store
            .create_operator(
                NewOperator {
                    id: None,
                    username: "admin_rev".to_owned(),
                    display_name: "Admin".to_owned(),
                    password: "synthetic-strong-pass-3".to_owned(),
                    access_level: OperatorLevel::Admin,
                    capabilities: ALL_CAPABILITIES,
                    passkey_required: false,
                    must_change_password: false,
                },
                now,
            )
            .unwrap();
        let sess = store.create_session(&admin, "password", 3600, now).unwrap();

        let chg = store
            .create_auth_challenge(
                ChallengePurpose::PasskeyRegister,
                Some(&admin.id),
                Some(&sess.session_id),
                60,
                now,
            )
            .unwrap();
        // Expired check.
        assert!(matches!(
            store.consume_auth_challenge(
                &chg.challenge,
                ChallengePurpose::PasskeyRegister,
                Some(&sess.session_id),
                now + 120
            ),
            Err(StoreError::ChallengeExpired)
        ));
        // Valid consume succeeds once, replay fails.
        assert!(
            store
                .consume_auth_challenge(
                    &chg.challenge,
                    ChallengePurpose::PasskeyRegister,
                    Some(&sess.session_id),
                    now + 10
                )
                .is_ok()
        );
        assert!(matches!(
            store.consume_auth_challenge(
                &chg.challenge,
                ChallengePurpose::PasskeyRegister,
                Some(&sess.session_id),
                now + 11
            ),
            Err(StoreError::ChallengeInvalid)
        ));

        let rev = store
            .create_pending_review(
                &admin.id,
                &sess.session_id,
                "operator.update",
                "operator",
                &admin.id,
                "Update operator",
                r#"{"enabled":true}"#,
                60,
                now,
            )
            .unwrap();
        assert!(
            store
                .consume_pending_review(&rev.token, &admin.id, &sess.session_id, now + 10)
                .is_ok()
        );
        assert!(matches!(
            store.consume_pending_review(&rev.token, &admin.id, &sess.session_id, now + 11),
            Err(StoreError::ReviewInvalid)
        ));
    }

    #[test]
    fn m2_node_crud_preserves_ip_and_psk_and_enforces_lan_groups_and_bundles() {
        use crate::nodes::{BundleFormat, NewNode, NodeUpdate};
        use subgrid_core::NodeType;
        use subgrid_core::crypto::{MasterKey, decrypt_psk};

        let mut store = Store::open_memory().unwrap();
        let mk = MasterKey::generate();
        let now = 1_750_000_000;
        store
            .ensure_default_hub(
                "hub-default",
                "Default Hub",
                1,
                "203.0.113.10:18020",
                18020,
                "10.70.0.0/24",
                true,
                true,
                now,
            )
            .unwrap();

        let n1 = store
            .create_node(
                &mk,
                NewNode {
                    hub_id: "hub-default".to_owned(),
                    name: "bj-gw".to_owned(),
                    display_name: "Beijing GW".to_owned(),
                    node_type: NodeType::NetworkDevice,
                    mtu: Some(1428),
                    exports: vec!["192.168.10.0/24".to_owned()],
                },
                now,
            )
            .unwrap();
        assert_eq!(n1.peer_id, 3);
        assert_eq!(n1.overlay_ip, "10.70.0.3/32");

        let n1_secret_before = store.get_node_with_secret(&n1.id).unwrap();
        let psk_before = decrypt_psk(
            &mk,
            &n1.hub_id,
            n1.peer_id,
            n1.psk_version,
            &n1_secret_before.psk_ciphertext,
        )
        .unwrap();

        // Rename & retype must preserve peer_id, overlay_ip, and encrypted PSK.
        let n1_updated = store
            .update_node(
                &n1.id,
                NodeUpdate {
                    name: Some("bj-core-edge".to_owned()),
                    display_name: Some("Beijing Core Edge".to_owned()),
                    node_type: Some(NodeType::EdgeNode),
                    mtu: Some(1380),
                    enabled: None,
                    exports: None,
                },
                now + 10,
            )
            .unwrap();
        assert_eq!(n1_updated.name, "bj-core-edge");
        assert_eq!(n1_updated.node_type, NodeType::EdgeNode);
        assert_eq!(n1_updated.peer_id, n1.peer_id);
        assert_eq!(n1_updated.overlay_ip, n1.overlay_ip);
        let n1_secret_after = store.get_node_with_secret(&n1.id).unwrap();
        assert_eq!(
            n1_secret_after.psk_ciphertext,
            n1_secret_before.psk_ciphertext
        );
        let psk_after = decrypt_psk(
            &mk,
            &n1_updated.hub_id,
            n1_updated.peer_id,
            n1_updated.psk_version,
            &n1_secret_after.psk_ciphertext,
        )
        .unwrap();
        assert_eq!(psk_after, psk_before);

        // Overlapping export on second node rejected.
        let overlap = store.create_node(
            &mk,
            NewNode {
                hub_id: "hub-default".to_owned(),
                name: "sh-gw".to_owned(),
                display_name: "Shanghai GW".to_owned(),
                node_type: NodeType::NetworkDevice,
                mtu: None,
                exports: vec!["192.168.10.128/25".to_owned()],
            },
            now + 20,
        );
        assert!(matches!(overlap, Err(StoreError::InvalidInput(_))));

        // Valid second node + lan_group.
        let n2 = store
            .create_node(
                &mk,
                NewNode {
                    hub_id: "hub-default".to_owned(),
                    name: "sh-gw".to_owned(),
                    display_name: "Shanghai GW".to_owned(),
                    node_type: NodeType::NetworkDevice,
                    mtu: None,
                    exports: vec!["192.168.20.0/24".to_owned()],
                },
                now + 20,
            )
            .unwrap();
        let grp = store
            .create_lan_group(
                "hub-default",
                "office-mesh",
                &[n1.id.clone(), n2.id.clone()],
                now + 30,
            )
            .unwrap();
        assert_eq!(grp.member_peer_ids, vec![3, 4]);
        assert_eq!(
            store.remote_exports_for_node(&n1.id).unwrap(),
            vec!["192.168.20.0/24".to_owned()]
        );

        // Single-use offline bundle succeeds once, replay fails with BundleConsumed, expired fails with BundleExpired.
        let (_rec, tok) = store
            .create_offline_bundle(&n1.id, BundleFormat::RouterosRsc, "admin1", 300, now + 40)
            .unwrap();
        let consumed = store.consume_offline_bundle(&tok, now + 50).unwrap();
        assert_eq!(consumed.node_id, n1.id);
        assert!(matches!(
            store.consume_offline_bundle(&tok, now + 51),
            Err(StoreError::BundleConsumed)
        ));

        let (_rec2, tok2) = store
            .create_offline_bundle(&n1.id, BundleFormat::Json, "admin1", 60, now + 40)
            .unwrap();
        assert!(matches!(
            store.consume_offline_bundle(&tok2, now + 200),
            Err(StoreError::BundleExpired)
        ));
    }
}

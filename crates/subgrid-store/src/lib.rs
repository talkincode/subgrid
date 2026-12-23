//! SQLite STRICT persistence and RBAC access model for Subgrid.

use rusqlite::{Connection, Result};
use std::path::Path;

pub const INITIAL_SCHEMA: &str = include_str!("../migrations/001_initial.sql");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

    pub const fn allows(self, cap: OperatorCapability) -> bool {
        if matches!(self.level, OperatorLevel::Admin) {
            return true;
        }
        (self.capabilities & (cap as u32)) != 0
    }
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version == 0 {
            conn.execute_batch(INITIAL_SCHEMA)?;
        }
        Ok(Self { conn })
    }

    pub fn schema_version(&self) -> Result<i64> {
        self.conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initializes_strict_schema_and_enforces_rbac_constraints() {
        let store = Store::open_memory().unwrap();
        assert_eq!(store.schema_version().unwrap(), 1);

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
        let admin = OperatorAccess::admin();
        assert!(admin.allows(OperatorCapability::Quarantine));
    }
}

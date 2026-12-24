//! Server-wide key/value metadata (`system_metadata`, schema v8) and signing-key
//! rollover detection across `subgrid-server` restarts.

use crate::{Store, StoreError};
use rusqlite::{OptionalExtension, params};

/// Metadata key holding the active signing `key_id` observed at the last server start.
pub const ACTIVE_SIGNING_KEY_ID: &str = "active_signing_key_id";
/// Audit action recorded when the active signing key changed since the previous start.
pub const SIGNING_ROLLOVER_ACTION: &str = "key.signing.rollover_detected";

/// Result of comparing the current active signing key against the stored value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigningKeyObservation {
    /// No previous value was stored (first boot after upgrade); stored without an audit event.
    FirstSeen,
    /// The active signing key is the same as on the previous start.
    Unchanged,
    /// The active signing key changed; a `key.signing.rollover_detected` audit event was written.
    RolledOver { previous_key_id: String },
}

/// Distribution of stored link-PSK envelope versions across all nodes.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PskVersionDistribution {
    pub total_nodes: u64,
    pub min_psk_version: Option<u32>,
    pub max_psk_version: Option<u32>,
    pub versions: Vec<PskVersionCount>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PskVersionCount {
    pub version: u32,
    pub count: u64,
}

impl Store {
    pub fn get_metadata(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM system_metadata WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()?)
    }

    pub fn set_metadata(&self, key: &str, value: &str, now: i64) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO system_metadata (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, now.max(1)],
        )?;
        Ok(())
    }

    /// Records the active signing `key_id` seen at startup. If a previous value exists
    /// and differs, writes a `key.signing.rollover_detected` audit event carrying the old
    /// and new key ids and updates the stored value, all in one transaction.
    pub fn observe_active_signing_key(
        &mut self,
        active_key_id: &str,
        now: i64,
    ) -> Result<SigningKeyObservation, StoreError> {
        let active_key_id = active_key_id.trim();
        if active_key_id.is_empty() || active_key_id.len() > 64 {
            return Err(StoreError::InvalidInput(
                "signing key_id must be 1..=64 characters".to_owned(),
            ));
        }
        let tx = self.conn.transaction()?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT value FROM system_metadata WHERE key = ?1",
                params![ACTIVE_SIGNING_KEY_ID],
                |row| row.get(0),
            )
            .optional()?;
        let observation = match previous {
            Some(prev) if prev == active_key_id => return Ok(SigningKeyObservation::Unchanged),
            Some(prev) => {
                tx.execute(
                    "INSERT INTO audit_events (actor_id, action, target_type, target_id, outcome, detail, created_at)
                     VALUES ('system', ?1, 'signing_key', ?2, 'ok', ?3, ?4)",
                    params![
                        SIGNING_ROLLOVER_ACTION,
                        active_key_id,
                        format!("active signing key changed: previous_key_id={prev} new_key_id={active_key_id}"),
                        now.max(1)
                    ],
                )?;
                SigningKeyObservation::RolledOver {
                    previous_key_id: prev,
                }
            }
            None => SigningKeyObservation::FirstSeen,
        };
        tx.execute(
            "INSERT INTO system_metadata (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![ACTIVE_SIGNING_KEY_ID, active_key_id, now.max(1)],
        )?;
        tx.commit()?;
        Ok(observation)
    }

    /// Counts nodes per stored `psk_version` (ascending by version).
    pub fn psk_version_distribution(&self) -> Result<PskVersionDistribution, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT psk_version, COUNT(*) FROM nodes GROUP BY psk_version ORDER BY psk_version ASC",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?;
        let mut out = PskVersionDistribution::default();
        for row in rows {
            let (version, count) = row?;
            let version = u32::try_from(version).unwrap_or(0);
            let count = u64::try_from(count).unwrap_or(0);
            out.total_nodes += count;
            out.min_psk_version = Some(out.min_psk_version.map_or(version, |m| m.min(version)));
            out.max_psk_version = Some(out.max_psk_version.map_or(version, |m| m.max(version)));
            out.versions.push(PskVersionCount { version, count });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_key_observation_first_seen_unchanged_and_rollover() {
        let mut store = Store::open_memory().unwrap();
        assert_eq!(
            store.schema_version().unwrap(),
            crate::LATEST_SCHEMA_VERSION
        );
        assert_eq!(
            store
                .observe_active_signing_key("aaaa0000aaaa0000", 100)
                .unwrap(),
            SigningKeyObservation::FirstSeen
        );
        assert_eq!(
            store
                .observe_active_signing_key("aaaa0000aaaa0000", 101)
                .unwrap(),
            SigningKeyObservation::Unchanged
        );
        assert_eq!(
            store
                .observe_active_signing_key("bbbb1111bbbb1111", 102)
                .unwrap(),
            SigningKeyObservation::RolledOver {
                previous_key_id: "aaaa0000aaaa0000".to_owned()
            }
        );
        assert_eq!(
            store
                .get_metadata(ACTIVE_SIGNING_KEY_ID)
                .unwrap()
                .as_deref(),
            Some("bbbb1111bbbb1111")
        );
        let events = store
            .list_audit_events(50, Some(SIGNING_ROLLOVER_ACTION))
            .unwrap();
        let rollovers: Vec<_> = events
            .iter()
            .filter(|e| e.action == SIGNING_ROLLOVER_ACTION)
            .collect();
        assert_eq!(rollovers.len(), 1);
        assert!(
            rollovers[0]
                .detail
                .contains("previous_key_id=aaaa0000aaaa0000")
        );
        assert!(rollovers[0].detail.contains("new_key_id=bbbb1111bbbb1111"));
        assert!(store.observe_active_signing_key("", 103).is_err());
        let dist = store.psk_version_distribution().unwrap();
        assert_eq!(dist.total_nodes, 0);
        assert_eq!(dist.min_psk_version, None);
    }
}

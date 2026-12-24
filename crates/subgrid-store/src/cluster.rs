//! Remote Hub cluster registration, certificate fingerprint pinning,
//! heartbeat tracking, and monotonic HA epoch fencing persistence.

use crate::{Store, StoreError, now_unix};
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use subgrid_core::cluster::{ClusterRole, HaPattern, normalize_cert_fingerprint};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteHubRecord {
    pub id: String,
    pub hub_id: String,
    pub name: String,
    pub cluster_role: String,
    pub ha_pattern: String,
    pub client_cert_fingerprint_sha256: String,
    pub endpoint_url: String,
    pub status: String,
    pub current_epoch: i64,
    pub last_applied_revision: i64,
    pub last_seen_at: Option<i64>,
    pub last_error: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
pub struct NewRemoteHub {
    pub hub_id: String,
    pub name: String,
    pub cluster_role: ClusterRole,
    pub ha_pattern: HaPattern,
    pub client_cert_fingerprint_sha256: String,
    pub endpoint_url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterEpochRecord {
    pub hub_id: String,
    pub current_epoch: i64,
    pub last_promoted_by: String,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
pub struct HubHeartbeatInput {
    pub status: String,
    pub current_epoch: i64,
    pub last_applied_revision: i64,
    pub last_error: String,
}

fn generate_id(prefix: &str) -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(prefix.len() + 1 + 16);
    hex.push_str(prefix);
    hex.push('_');
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn map_remote_hub_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RemoteHubRecord> {
    Ok(RemoteHubRecord {
        id: row.get(0)?,
        hub_id: row.get(1)?,
        name: row.get(2)?,
        cluster_role: row.get(3)?,
        ha_pattern: row.get(4)?,
        client_cert_fingerprint_sha256: row.get(5)?,
        endpoint_url: row.get(6)?,
        status: row.get(7)?,
        current_epoch: row.get(8)?,
        last_applied_revision: row.get(9)?,
        last_seen_at: row.get(10)?,
        last_error: row.get(11)?,
        created_at: row.get(12)?,
        updated_at: row.get(13)?,
    })
}

impl Store {
    pub fn register_remote_hub(
        &self,
        input: NewRemoteHub,
        now: i64,
    ) -> Result<RemoteHubRecord, StoreError> {
        let name = input.name.trim();
        if name.len() < 2 || name.len() > 64 {
            return Err(StoreError::InvalidInput(
                "remote hub name must be between 2 and 64 characters".to_owned(),
            ));
        }
        let fp = normalize_cert_fingerprint(&input.client_cert_fingerprint_sha256)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let endpoint_url = input.endpoint_url.trim();
        if endpoint_url.len() > 256 {
            return Err(StoreError::InvalidInput(
                "endpoint_url must be <= 256 characters".to_owned(),
            ));
        }
        if self.get_remote_hub_by_fingerprint(&fp)?.is_some() {
            return Err(StoreError::Conflict(
                "a remote hub with this client certificate fingerprint is already registered"
                    .to_owned(),
            ));
        }

        let id = generate_id("rhub");
        self.conn.execute(
            "INSERT INTO remote_hubs (
                id, hub_id, name, cluster_role, ha_pattern, client_cert_fingerprint_sha256,
                endpoint_url, status, current_epoch, last_applied_revision, last_seen_at,
                last_error, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'registered', 0, 0, NULL, '', ?8, ?8)",
            params![
                id,
                input.hub_id,
                name,
                input.cluster_role.as_str(),
                input.ha_pattern.as_str(),
                fp,
                endpoint_url,
                now
            ],
        )?;

        self.get_remote_hub(&id)?.ok_or(StoreError::NotFound)
    }

    pub fn list_remote_hubs(&self, hub_id: &str) -> Result<Vec<RemoteHubRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, hub_id, name, cluster_role, ha_pattern, client_cert_fingerprint_sha256,
                    endpoint_url, status, current_epoch, last_applied_revision, last_seen_at,
                    last_error, created_at, updated_at
             FROM remote_hubs
             WHERE hub_id = ?1
             ORDER BY created_at DESC, id ASC",
        )?;
        let rows = stmt
            .query_map(params![hub_id], map_remote_hub_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_remote_hub(&self, id: &str) -> Result<Option<RemoteHubRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, hub_id, name, cluster_role, ha_pattern, client_cert_fingerprint_sha256,
                        endpoint_url, status, current_epoch, last_applied_revision, last_seen_at,
                        last_error, created_at, updated_at
                 FROM remote_hubs WHERE id = ?1",
                params![id],
                map_remote_hub_row,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn get_remote_hub_by_fingerprint(
        &self,
        fingerprint_sha256: &str,
    ) -> Result<Option<RemoteHubRecord>, StoreError> {
        let fp = match normalize_cert_fingerprint(fingerprint_sha256) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        self.conn
            .query_row(
                "SELECT id, hub_id, name, cluster_role, ha_pattern, client_cert_fingerprint_sha256,
                        endpoint_url, status, current_epoch, last_applied_revision, last_seen_at,
                        last_error, created_at, updated_at
                 FROM remote_hubs WHERE client_cert_fingerprint_sha256 = ?1",
                params![fp],
                map_remote_hub_row,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn record_hub_heartbeat(
        &self,
        id: &str,
        input: HubHeartbeatInput,
        now: i64,
    ) -> Result<RemoteHubRecord, StoreError> {
        if !matches!(
            input.status.as_str(),
            "registered" | "synced" | "degraded" | "offline"
        ) {
            return Err(StoreError::InvalidInput(format!(
                "invalid remote hub status: {}",
                input.status
            )));
        }
        if input.current_epoch < 0 || input.last_applied_revision < 0 {
            return Err(StoreError::InvalidInput(
                "epoch and revision must be non-negative".to_owned(),
            ));
        }
        let changed = self.conn.execute(
            "UPDATE remote_hubs
             SET status = ?1,
                 current_epoch = ?2,
                 last_applied_revision = ?3,
                 last_seen_at = ?4,
                 last_error = ?5,
                 updated_at = ?4
             WHERE id = ?6",
            params![
                input.status,
                input.current_epoch,
                input.last_applied_revision,
                now,
                input.last_error,
                id
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_remote_hub(id)?.ok_or(StoreError::NotFound)
    }

    pub fn delete_remote_hub(&self, id: &str) -> Result<(), StoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM remote_hubs WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn get_cluster_epoch(&self, hub_id: &str) -> Result<ClusterEpochRecord, StoreError> {
        if let Some(rec) = self
            .conn
            .query_row(
                "SELECT hub_id, current_epoch, last_promoted_by, updated_at
                 FROM cluster_epochs WHERE hub_id = ?1",
                params![hub_id],
                |row| {
                    Ok(ClusterEpochRecord {
                        hub_id: row.get(0)?,
                        current_epoch: row.get(1)?,
                        last_promoted_by: row.get(2)?,
                        updated_at: row.get(3)?,
                    })
                },
            )
            .optional()?
        {
            return Ok(rec);
        }
        let now = now_unix();
        self.conn.execute(
            "INSERT OR IGNORE INTO cluster_epochs (hub_id, current_epoch, last_promoted_by, updated_at)
             VALUES (?1, 1, 'system', ?2)",
            params![hub_id, now],
        )?;
        self.conn
            .query_row(
                "SELECT hub_id, current_epoch, last_promoted_by, updated_at
                 FROM cluster_epochs WHERE hub_id = ?1",
                params![hub_id],
                |row| {
                    Ok(ClusterEpochRecord {
                        hub_id: row.get(0)?,
                        current_epoch: row.get(1)?,
                        last_promoted_by: row.get(2)?,
                        updated_at: row.get(3)?,
                    })
                },
            )
            .map_err(StoreError::from)
    }

    pub fn bump_cluster_epoch(
        &self,
        hub_id: &str,
        promoted_by: &str,
        now: i64,
    ) -> Result<ClusterEpochRecord, StoreError> {
        let _ = self.get_cluster_epoch(hub_id)?;
        self.conn.execute(
            "UPDATE cluster_epochs
             SET current_epoch = current_epoch + 1,
                 last_promoted_by = ?1,
                 updated_at = ?2
             WHERE hub_id = ?3",
            params![promoted_by, now, hub_id],
        )?;
        self.get_cluster_epoch(hub_id)
    }
}

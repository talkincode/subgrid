//! A link change is prepared once, previewed in a rolled-back transaction and
//! committed together with the verified Hub revision. No plaintext is staged.
use crate::{Store, StoreError, nodes::DEFAULT_IP_QUARANTINE_SECS};
use rusqlite::params;
use subgrid_core::crypto::{MasterKey, encrypt_psk, generate_psk_hex};
use zeroize::Zeroizing;

pub struct LinkChange {
    node_id: String,
    hub_id: String,
    expected: u32,
    ciphertext: Option<Vec<u8>>,
}

impl LinkChange {
    pub fn prepare(
        store: &Store,
        key: &MasterKey,
        hub_id: &str,
        node_id: &str,
        expected: u32,
        retire: bool,
    ) -> Result<Self, StoreError> {
        let n = store.get_node(node_id)?;
        if n.hub_id != hub_id || n.psk_version != expected || (!retire && n.status == "suspended") {
            return Err(StoreError::Conflict(
                "wrong Hub, stale key version or suspended node".into(),
            ));
        }
        let ciphertext = if retire {
            None
        } else {
            let next = expected
                .checked_add(1)
                .ok_or_else(|| StoreError::Conflict("PSK version exhausted".into()))?;
            let psk = Zeroizing::new(generate_psk_hex());
            Some(
                encrypt_psk(key, hub_id, n.peer_id, next, &psk)
                    .map_err(|e| StoreError::InvalidInput(e.to_string()))?,
            )
        };
        Ok(Self {
            node_id: n.id,
            hub_id: n.hub_id,
            expected,
            ciphertext,
        })
    }

    pub fn preview<T>(
        &self,
        store: &Store,
        now: i64,
        compile: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let tx = store
            .conn
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        self.apply(store, "preview", now)
            .map_err(|e| e.to_string())?;
        let result = compile();
        tx.rollback().map_err(|e| e.to_string())?;
        result
    }

    pub fn apply(&self, store: &Store, actor: &str, now: i64) -> Result<(), StoreError> {
        if store.conn.is_autocommit() {
            return Err(StoreError::Conflict(
                "link change requires an activation transaction".into(),
            ));
        }
        let id = &self.node_id;
        let node = store.get_node(id)?;
        if node.hub_id != self.hub_id || node.psk_version != self.expected {
            return Err(StoreError::Conflict("stale link change".into()));
        }
        store.conn.execute("UPDATE device_flow_requests SET state='denied' WHERE assigned_node_id=?1 AND state='approved'", [id])?;
        store.conn.execute(
            "UPDATE node_sync_tokens SET revoked_at=?2 WHERE node_id=?1 AND revoked_at IS NULL",
            params![id, now],
        )?;
        store.conn.execute(
            "UPDATE offline_bundles SET consumed_at=?2 WHERE node_id=?1 AND consumed_at IS NULL",
            params![id, now],
        )?;
        let action = if let Some(ciphertext) = &self.ciphertext {
            let changed = store.conn.execute(
                "UPDATE nodes SET psk_ciphertext=?1, psk_version=psk_version+1,
                 config_version=config_version+1 WHERE id=?2 AND status <> 'suspended'",
                params![ciphertext, id],
            )?;
            if changed != 1 {
                return Err(StoreError::Conflict("suspended node".into()));
            }
            "link.rotate"
        } else {
            store.conn.execute("DELETE FROM nodes WHERE id=?1", [id])?;
            let deadline = store.quarantine_until(id, now, DEFAULT_IP_QUARANTINE_SECS)?;
            store.conn.execute(
                "INSERT OR REPLACE INTO ip_quarantine(hub_id,peer_id,overlay_ip,release_after)
                 VALUES (?1,?2,?3,?4)",
                params![node.hub_id, node.peer_id, node.overlay_ip, deadline],
            )?;
            "link.retire"
        };
        store.record_audit(
            actor,
            action,
            "node",
            id,
            "ok",
            &format!("retired key version {}", self.expected),
            now,
        )?;
        Ok(())
    }
}

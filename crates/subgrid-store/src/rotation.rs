//! v0.2 Wave 2: offline master-key rotation for envelope-encrypted link PSKs.
//!
//! Every node's `psk_ciphertext` is decrypted with the current master key at its
//! stored `psk_version`, re-encrypted with the new master key at
//! `psk_version + 1` (the version is bound into the AEAD AAD), and verified to
//! decrypt back to the identical plaintext under the new key before commit.
//! Plaintext PSKs are zeroized and never logged.

use crate::{Store, StoreError};
use rusqlite::params;
use serde::Serialize;
use subgrid_core::crypto::{MasterKey, decrypt_psk, encrypt_psk};
use zeroize::Zeroize;

#[derive(Clone, Debug, Serialize)]
pub struct MasterKeyRotationReport {
    pub dry_run: bool,
    pub committed: bool,
    pub nodes_total: usize,
    pub nodes_rotated: usize,
    pub min_psk_version_before: Option<i64>,
    pub max_psk_version_after: Option<i64>,
}

struct NodeEnvelope {
    id: String,
    hub_id: String,
    peer_id: u16,
    psk_version: u32,
    ciphertext: Vec<u8>,
}

fn crypto_err(context: &str, e: impl std::fmt::Display) -> StoreError {
    StoreError::InvalidInput(format!("{context}: {e}"))
}

impl Store {
    /// Re-wraps every link PSK from `old_key` to `new_key` in a single transaction.
    /// With `dry_run = true` all work is performed and verified, then rolled back.
    /// On any failure nothing is modified. Writes a `key.master.rotate` audit event
    /// on successful commit.
    pub fn rotate_master_key(
        &mut self,
        old_key: &MasterKey,
        new_key: &MasterKey,
        dry_run: bool,
        actor: &str,
        now: i64,
    ) -> Result<MasterKeyRotationReport, StoreError> {
        let tx = self.conn.transaction()?;
        let mut rows = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, hub_id, peer_id, psk_version, psk_ciphertext FROM nodes ORDER BY id",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok(NodeEnvelope {
                    id: row.get(0)?,
                    hub_id: row.get(1)?,
                    peer_id: row.get(2)?,
                    psk_version: row.get(3)?,
                    ciphertext: row.get(4)?,
                })
            })?;
            for row in mapped {
                rows.push(row?);
            }
        }

        let mut min_before: Option<i64> = None;
        let mut max_after: Option<i64> = None;
        let mut rotated = 0usize;
        for row in &rows {
            let mut plaintext = decrypt_psk(
                old_key,
                &row.hub_id,
                row.peer_id,
                row.psk_version,
                &row.ciphertext,
            )
            .map_err(|e| {
                crypto_err(
                    &format!(
                        "node {} PSK failed to decrypt with the current master key (wrong master.key?)",
                        row.id
                    ),
                    e,
                )
            })?;
            let new_version = row.psk_version.checked_add(1).ok_or_else(|| {
                StoreError::InvalidInput(format!("node {} psk_version overflow", row.id))
            })?;
            let rewrapped = encrypt_psk(new_key, &row.hub_id, row.peer_id, new_version, &plaintext)
                .map_err(|e| crypto_err(&format!("node {} re-encryption failed", row.id), e));
            let rewrapped = match rewrapped {
                Ok(v) => v,
                Err(e) => {
                    plaintext.zeroize();
                    return Err(e);
                }
            };

            // Verify the new envelope decrypts to the identical plaintext under the new key.
            let mut check =
                match decrypt_psk(new_key, &row.hub_id, row.peer_id, new_version, &rewrapped) {
                    Ok(v) => v,
                    Err(e) => {
                        plaintext.zeroize();
                        return Err(crypto_err(
                            &format!("node {} verification under new master key failed", row.id),
                            e,
                        ));
                    }
                };
            let same = check == plaintext;
            check.zeroize();
            if !same {
                plaintext.zeroize();
                return Err(StoreError::InvalidInput(format!(
                    "node {} verification mismatch after re-encryption",
                    row.id
                )));
            }
            // The old key (and old version) must no longer open the new envelope.
            if decrypt_psk(
                old_key,
                &row.hub_id,
                row.peer_id,
                row.psk_version,
                &rewrapped,
            )
            .is_ok()
                || decrypt_psk(old_key, &row.hub_id, row.peer_id, new_version, &rewrapped).is_ok()
            {
                plaintext.zeroize();
                return Err(StoreError::InvalidInput(format!(
                    "node {} new envelope is still readable with the old master key",
                    row.id
                )));
            }
            plaintext.zeroize();
            tx.execute(
                "UPDATE nodes SET psk_ciphertext = ?1, psk_version = ?2 WHERE id = ?3",
                params![rewrapped, i64::from(new_version), row.id],
            )?;
            let before = i64::from(row.psk_version);
            min_before = Some(min_before.map_or(before, |m| m.min(before)));
            let after = i64::from(new_version);
            max_after = Some(max_after.map_or(after, |m| m.max(after)));
            rotated += 1;
        }

        // Re-read and verify every stored row from inside the transaction.
        for row in &rows {
            let (version, blob): (u32, Vec<u8>) = tx.query_row(
                "SELECT psk_version, psk_ciphertext FROM nodes WHERE id = ?1",
                params![row.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if version != row.psk_version + 1 {
                return Err(StoreError::InvalidInput(format!(
                    "node {} psk_version was not incremented",
                    row.id
                )));
            }
            let mut pt =
                decrypt_psk(new_key, &row.hub_id, row.peer_id, version, &blob).map_err(|e| {
                    crypto_err(
                        &format!("node {} post-write verification failed", row.id),
                        e,
                    )
                })?;
            pt.zeroize();
        }

        let committed = if dry_run {
            tx.rollback()?;
            false
        } else {
            tx.execute(
                "INSERT INTO audit_events (actor_id, action, target_type, target_id, outcome, detail, created_at)
                 VALUES (?1, 'key.master.rotate', 'master_key', '', 'ok', ?2, ?3)",
                params![
                    actor,
                    format!("rotated {rotated} link PSK envelope(s); psk_version incremented"),
                    now
                ],
            )?;
            tx.commit()?;
            true
        };

        Ok(MasterKeyRotationReport {
            dry_run,
            committed,
            nodes_total: rows.len(),
            nodes_rotated: rotated,
            min_psk_version_before: min_before,
            max_psk_version_after: max_after,
        })
    }
}

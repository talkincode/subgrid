//! M2 persistence for Hubs, Nodes (CRUD preserving IP & encrypted PSK on rename/retype),
//! exported LAN subnets, `lan_groups`, reload/policy snapshots, and single-use offline bundles.

use crate::{Store, StoreError};
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subgrid_core::crypto::{MasterKey, encode_hex, encrypt_psk, generate_psk_hex};
use subgrid_core::{
    HubAllocator, Ipv4Cidr, NodeType, validate_exports, validate_lan_group_name, validate_node_name,
};

pub const DEFAULT_BUNDLE_TTL_SECS: i64 = 3600;
pub const DEFAULT_IP_QUARANTINE_SECS: i64 = 300;

pub(crate) fn random_id(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}_{}", encode_hex(&bytes))
}

fn random_token_hex(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    OsRng.fill_bytes(&mut bytes);
    encode_hex(&bytes)
}

fn sha256_bytes(input: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HubRecord {
    pub id: String,
    pub display_name: String,
    pub is_default: bool,
    pub cluster_role: String,
    pub local_id: u16,
    pub endpoint: String,
    pub listen_port: u16,
    pub management_subnet: String,
    pub reserve_probe: bool,
    pub obfuscate: bool,
    pub config_revision: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeRecord {
    pub id: String,
    pub hub_id: String,
    pub peer_id: u16,
    pub name: String,
    pub display_name: String,
    pub node_type: NodeType,
    pub overlay_ip: String,
    pub psk_version: u32,
    pub mtu: u16,
    pub status: String,
    pub last_endpoint: String,
    pub last_seen_at: Option<i64>,
    pub config_version: i64,
    pub applied_version: i64,
    pub exports: Vec<String>,
    pub created_at: i64,
}

/// Internal projection including envelope-encrypted PSK ciphertext for Hub compilation
/// and single-use offline bundle rendering. Never serialized to JSON APIs.
#[derive(Clone, Debug)]
pub struct NodeWithSecret {
    pub node: NodeRecord,
    pub psk_ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct NewNode {
    pub hub_id: String,
    pub name: String,
    pub display_name: String,
    pub node_type: NodeType,
    pub mtu: Option<u16>,
    #[serde(default)]
    pub exports: Vec<String>,
}

/// Node update payload. Never allows changing `peer_id`, `overlay_ip`, or `psk_ciphertext`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeUpdate {
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub node_type: Option<NodeType>,
    pub mtu: Option<u16>,
    /// `Some(true)` enables a suspended node (status -> `provisioned`); `Some(false)` suspends it.
    pub enabled: Option<bool>,
    /// When `Some(list)`, atomically replaces the node's exported LAN CIDRs after validation.
    pub exports: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LanGroupRecord {
    pub id: String,
    pub hub_id: String,
    pub name: String,
    pub member_node_ids: Vec<String>,
    pub member_peer_ids: Vec<u32>,
    pub member_names: Vec<String>,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReloadSnapshotRecord {
    pub id: String,
    pub hub_id: String,
    pub revision: i64,
    pub hub_role: String,
    pub peer_count: i64,
    pub config_sha256: String,
    pub policy_json: String,
    pub status: String,
    pub error_detail: String,
    pub triggered_by: String,
    pub created_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleFormat {
    RouterosRsc,
    Json,
    /// OpenWrt shell/UCI provisioning script (`subgrid-openwrt-<node>.sh`).
    Openwrt,
    /// Linux systemd provisioning script (`subgrid-linux-<node>.sh`).
    LinuxSystemd,
}

impl Serialize for BundleFormat {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for BundleFormat {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "unknown bundle format {raw:?}; expected routeros_rsc, json, openwrt, or linux-systemd"
            ))
        })
    }
}

impl BundleFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RouterosRsc => "routeros_rsc",
            Self::Json => "json",
            Self::Openwrt => "openwrt",
            Self::LinuxSystemd => "linux_systemd",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "routeros_rsc" | "rsc" => Some(Self::RouterosRsc),
            "json" => Some(Self::Json),
            "openwrt" => Some(Self::Openwrt),
            "linux_systemd" | "linux-systemd" | "systemd" => Some(Self::LinuxSystemd),
            _ => None,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OfflineBundleRecord {
    pub id: String,
    pub node_id: String,
    pub node_name: String,
    pub format: BundleFormat,
    pub created_by: String,
    pub expires_at: i64,
    pub consumed_at: Option<i64>,
    pub created_at: i64,
}

pub(crate) fn validate_display_name(display_name: &str) -> Result<String, StoreError> {
    let trimmed = display_name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(StoreError::InvalidInput(
            "display_name must be 1..=128 characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_mtu(mtu: u16) -> Result<u16, StoreError> {
    if !(576..=1452).contains(&mtu) {
        return Err(StoreError::InvalidInput(
            "mtu must be between 576 and 1452".to_owned(),
        ));
    }
    Ok(mtu)
}

pub(crate) fn map_constraint_err(err: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(inner, Some(ref msg)) = err
        && inner.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return StoreError::Conflict(msg.clone());
    }
    StoreError::Sql(err)
}

impl Store {
    pub fn get_hub(&self, hub_id: &str) -> Result<HubRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT id, display_name, is_default, cluster_role, local_id, endpoint,
                        listen_port, management_subnet, reserve_probe, obfuscate,
                        config_revision, created_at
                 FROM hubs WHERE id = ?1",
                params![hub_id],
                |row| {
                    Ok(HubRecord {
                        id: row.get(0)?,
                        display_name: row.get(1)?,
                        is_default: row.get::<_, i64>(2)? != 0,
                        cluster_role: row.get(3)?,
                        local_id: u16::try_from(row.get::<_, i64>(4)?).unwrap_or(1),
                        endpoint: row.get(5)?,
                        listen_port: u16::try_from(row.get::<_, i64>(6)?).unwrap_or(18020),
                        management_subnet: row.get(7)?,
                        reserve_probe: row.get::<_, i64>(8)? != 0,
                        obfuscate: row.get::<_, i64>(9)? != 0,
                        config_revision: row.get(10)?,
                        created_at: row.get(11)?,
                    })
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub(crate) fn get_hub_tx(
        tx: &rusqlite::Transaction<'_>,
        hub_id: &str,
    ) -> Result<HubRecord, StoreError> {
        tx.query_row(
            "SELECT id, display_name, is_default, cluster_role, local_id, endpoint, listen_port,
                    management_subnet, reserve_probe, obfuscate, config_revision, created_at
             FROM hubs WHERE id = ?1",
            params![hub_id],
            |row| {
                Ok(HubRecord {
                    id: row.get(0)?,
                    display_name: row.get(1)?,
                    is_default: row.get::<_, i64>(2)? != 0,
                    cluster_role: row.get(3)?,
                    local_id: u16::try_from(row.get::<_, i64>(4)?).unwrap_or(1),
                    endpoint: row.get(5)?,
                    listen_port: u16::try_from(row.get::<_, i64>(6)?).unwrap_or(18020),
                    management_subnet: row.get(7)?,
                    reserve_probe: row.get::<_, i64>(8)? != 0,
                    obfuscate: row.get::<_, i64>(9)? != 0,
                    config_revision: row.get(10)?,
                    created_at: row.get(11)?,
                })
            },
        )
        .optional()?
        .ok_or(StoreError::NotFound)
    }

    /// Commit revision, node versions, snapshot and audit together after live verification.
    pub fn record_verified_activation<T>(
        &self,
        record: impl FnOnce(&Self) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let receipt = record(self)?;
        tx.commit()?;
        Ok(receipt)
    }

    pub fn set_hub_config_revision(&self, hub_id: &str, revision: i64) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "UPDATE hubs SET config_revision = ?1 WHERE id = ?2",
            params![revision, hub_id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn mark_active_nodes_applied(&self, hub_id: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE nodes SET applied_version = config_version
             WHERE hub_id = ?1 AND status <> 'suspended'",
            params![hub_id],
        )?;
        Ok(())
    }

    pub(crate) fn load_exports_map_tx(
        tx: &rusqlite::Connection,
        hub_id: &str,
    ) -> Result<BTreeMap<String, Vec<String>>, StoreError> {
        let mut stmt = tx.prepare(
            "SELECT e.node_id, e.cidr
             FROM node_exports e
             JOIN nodes n ON n.id = e.node_id
             WHERE n.hub_id = ?1
             ORDER BY e.node_id ASC, e.cidr ASC",
        )?;
        let rows = stmt.query_map(params![hub_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in rows {
            let (node_id, cidr) = row?;
            map.entry(node_id).or_default().push(cidr);
        }
        Ok(map)
    }

    fn load_node_exports(
        conn: &rusqlite::Connection,
        node_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        let mut stmt =
            conn.prepare("SELECT cidr FROM node_exports WHERE node_id = ?1 ORDER BY cidr ASC")?;
        let rows = stmt.query_map(params![node_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn map_node_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeRecord> {
        let node_type_raw: String = row.get(5)?;
        let node_type = NodeType::parse(&node_type_raw).unwrap_or(NodeType::GeneralHost);
        Ok(NodeRecord {
            id: row.get(0)?,
            hub_id: row.get(1)?,
            peer_id: u16::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
            name: row.get(3)?,
            display_name: row.get(4)?,
            node_type,
            overlay_ip: row.get(6)?,
            psk_version: u32::try_from(row.get::<_, i64>(7)?).unwrap_or(1),
            mtu: u16::try_from(row.get::<_, i64>(8)?).unwrap_or(1436),
            status: row.get(9)?,
            last_endpoint: row.get(10)?,
            last_seen_at: row.get(11)?,
            config_version: row.get(12)?,
            applied_version: row.get(13)?,
            exports: Vec::new(),
            created_at: row.get(14)?,
        })
    }

    pub fn create_node(
        &mut self,
        master_key: &MasterKey,
        req: NewNode,
        now: i64,
    ) -> Result<NodeRecord, StoreError> {
        let name = req.name.trim().to_lowercase();
        validate_node_name(&name).map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let display_name = validate_display_name(&req.display_name)?;
        let mtu = validate_mtu(req.mtu.unwrap_or_else(|| req.node_type.default_mtu()))?;
        if !req.exports.is_empty() && !req.node_type.allows_exports() {
            return Err(StoreError::InvalidInput(format!(
                "node_type '{}' does not allow exported LAN subnets",
                req.node_type.as_str()
            )));
        }

        let hub = self.get_hub(&req.hub_id)?;
        let mgmt_subnet = Ipv4Cidr::parse_rfc1918(&hub.management_subnet)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

        let tx = self.conn.transaction()?;

        // Validate exports against management subnet and all existing hub exports.
        let mut all_exports = Self::load_exports_map_tx(&tx, &hub.id)?;
        let node_id = random_id("node");
        if !req.exports.is_empty() {
            all_exports.insert(node_id.clone(), req.exports.clone());
        }
        let validated_exports = validate_exports(mgmt_subnet, &[], &all_exports)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

        // Allocate sequential /32 slot respecting existing nodes and active IP quarantine.
        let mut alloc = HubAllocator::new(mgmt_subnet, hub.reserve_probe)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        {
            let mut stmt = tx.prepare("SELECT peer_id FROM nodes WHERE hub_id = ?1")?;
            let ids = stmt.query_map(params![&hub.id], |r| r.get::<_, i64>(0))?;
            for id in ids {
                if let Ok(pid) = u16::try_from(id?) {
                    alloc.mark_used(pid);
                }
            }
        }
        {
            let mut stmt = tx.prepare(
                "SELECT peer_id FROM ip_quarantine WHERE hub_id = ?1 AND release_after > ?2",
            )?;
            let ids = stmt.query_map(params![&hub.id, now], |r| r.get::<_, i64>(0))?;
            for id in ids {
                if let Ok(pid) = u16::try_from(id?) {
                    alloc.mark_used(pid);
                }
            }
        }
        {
            let mut stmt = tx.prepare(
                "SELECT reserved_peer_id FROM device_flow_requests
                 WHERE hub_id = ?1 AND state = 'pending' AND expires_at > ?2
                   AND reserved_peer_id IS NOT NULL",
            )?;
            let ids = stmt.query_map(params![&hub.id, now], |r| r.get::<_, i64>(0))?;
            for id in ids {
                if let Ok(pid) = u16::try_from(id?) {
                    alloc.mark_used(pid);
                }
            }
        }
        let (peer_id, overlay_cidr) = alloc
            .allocate()
            .map_err(|e| StoreError::Conflict(e.to_string()))?;
        let overlay_ip = overlay_cidr.to_string();

        // Generate fresh 256-bit PSK and envelope-encrypt bound to hub_id || peer_id || key_version.
        let psk_hex = generate_psk_hex();
        let psk_ciphertext = encrypt_psk(master_key, &hub.id, peer_id, 1, &psk_hex)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

        tx.execute(
            "INSERT INTO nodes
                (id, hub_id, peer_id, name, display_name, node_type, overlay_ip,
                 psk_ciphertext, psk_version, mtu, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, 'provisioned', ?10)",
            params![
                &node_id,
                &hub.id,
                i64::from(peer_id),
                &name,
                &display_name,
                req.node_type.as_str(),
                &overlay_ip,
                &psk_ciphertext,
                i64::from(mtu),
                now,
            ],
        )
        .map_err(map_constraint_err)?;

        let canonical_exports: Vec<String> = validated_exports
            .get(&node_id)
            .map(|list| list.iter().map(ToString::to_string).collect())
            .unwrap_or_default();
        for cidr in &canonical_exports {
            tx.execute(
                "INSERT INTO node_exports (node_id, cidr, created_at) VALUES (?1, ?2, ?3)",
                params![&node_id, cidr, now],
            )
            .map_err(map_constraint_err)?;
        }

        tx.commit()?;
        self.get_node(&node_id)
    }

    pub fn get_node(&self, node_id: &str) -> Result<NodeRecord, StoreError> {
        let mut node = self
            .conn
            .query_row(
                "SELECT id, hub_id, peer_id, name, display_name, node_type, overlay_ip,
                        psk_version, mtu, status, last_endpoint, last_seen_at,
                        config_version, applied_version, created_at
                 FROM nodes WHERE id = ?1",
                params![node_id],
                Self::map_node_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        node.exports = Self::load_node_exports(&self.conn, &node.id)?;
        Ok(node)
    }

    pub fn get_node_with_secret(&self, node_id: &str) -> Result<NodeWithSecret, StoreError> {
        let (mut node, psk_ciphertext) = self
            .conn
            .query_row(
                "SELECT id, hub_id, peer_id, name, display_name, node_type, overlay_ip,
                        psk_version, mtu, status, last_endpoint, last_seen_at,
                        config_version, applied_version, created_at, psk_ciphertext
                 FROM nodes WHERE id = ?1",
                params![node_id],
                |row| {
                    let node = Self::map_node_row(row)?;
                    let psk: Vec<u8> = row.get(15)?;
                    Ok((node, psk))
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        node.exports = Self::load_node_exports(&self.conn, &node.id)?;
        Ok(NodeWithSecret {
            node,
            psk_ciphertext,
        })
    }

    pub fn list_nodes(&self, hub_id: Option<&str>) -> Result<Vec<NodeRecord>, StoreError> {
        let mut out = Vec::new();
        if let Some(hid) = hub_id {
            let mut stmt = self.conn.prepare(
                "SELECT id, hub_id, peer_id, name, display_name, node_type, overlay_ip,
                        psk_version, mtu, status, last_endpoint, last_seen_at,
                        config_version, applied_version, created_at
                 FROM nodes WHERE hub_id = ?1 ORDER BY peer_id ASC",
            )?;
            let rows = stmt.query_map(params![hid], Self::map_node_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, hub_id, peer_id, name, display_name, node_type, overlay_ip,
                        psk_version, mtu, status, last_endpoint, last_seen_at,
                        config_version, applied_version, created_at
                 FROM nodes ORDER BY hub_id ASC, peer_id ASC",
            )?;
            let rows = stmt.query_map([], Self::map_node_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        for node in &mut out {
            node.exports = Self::load_node_exports(&self.conn, &node.id)?;
        }
        Ok(out)
    }

    pub fn list_active_nodes_with_secrets(
        &self,
        hub_id: &str,
    ) -> Result<Vec<NodeWithSecret>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, hub_id, peer_id, name, display_name, node_type, overlay_ip,
                    psk_version, mtu, status, last_endpoint, last_seen_at,
                    config_version, applied_version, created_at, psk_ciphertext
             FROM nodes
             WHERE hub_id = ?1 AND status <> 'suspended'
             ORDER BY peer_id ASC",
        )?;
        let rows = stmt.query_map(params![hub_id], |row| {
            let node = Self::map_node_row(row)?;
            let psk: Vec<u8> = row.get(15)?;
            Ok(NodeWithSecret {
                node,
                psk_ciphertext: psk,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let mut item = row?;
            item.node.exports = Self::load_node_exports(&self.conn, &item.node.id)?;
            out.push(item);
        }
        Ok(out)
    }

    /// Renames, retypes, enables/disables, or updates exports of a node.
    /// Strictly preserves `peer_id`, `overlay_ip`, `psk_ciphertext`, and `psk_version`.
    pub fn update_node(
        &mut self,
        node_id: &str,
        update: NodeUpdate,
        now: i64,
    ) -> Result<NodeRecord, StoreError> {
        let existing = self.get_node(node_id)?;
        let hub = self.get_hub(&existing.hub_id)?;
        let mgmt_subnet = Ipv4Cidr::parse_rfc1918(&hub.management_subnet)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

        let next_name = match update.name {
            Some(ref raw) => {
                let n = raw.trim().to_lowercase();
                validate_node_name(&n).map_err(|e| StoreError::InvalidInput(e.to_string()))?;
                n
            }
            None => existing.name.clone(),
        };
        let next_display = match update.display_name {
            Some(ref raw) => validate_display_name(raw)?,
            None => existing.display_name.clone(),
        };
        let next_type = update.node_type.unwrap_or(existing.node_type);
        let next_mtu = match update.mtu {
            Some(m) => validate_mtu(m)?,
            None => existing.mtu,
        };
        let next_status = match update.enabled {
            Some(true) => {
                if existing.status == "suspended" {
                    "provisioned".to_owned()
                } else {
                    existing.status.clone()
                }
            }
            Some(false) => "suspended".to_owned(),
            None => existing.status.clone(),
        };

        let effective_exports = update
            .exports
            .clone()
            .unwrap_or_else(|| existing.exports.clone());
        if !effective_exports.is_empty() && !next_type.allows_exports() {
            return Err(StoreError::InvalidInput(format!(
                "node_type '{}' cannot export LAN subnets; clear exports first",
                next_type.as_str()
            )));
        }

        let tx = self.conn.transaction()?;
        if let Some(ref new_exports) = update.exports {
            let mut all_exports = Self::load_exports_map_tx(&tx, &hub.id)?;
            if new_exports.is_empty() {
                all_exports.remove(node_id);
            } else {
                all_exports.insert(node_id.to_owned(), new_exports.clone());
            }
            let validated = validate_exports(mgmt_subnet, &[], &all_exports)
                .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

            tx.execute(
                "DELETE FROM node_exports WHERE node_id = ?1",
                params![node_id],
            )?;
            if let Some(list) = validated.get(node_id) {
                for cidr in list {
                    tx.execute(
                        "INSERT INTO node_exports (node_id, cidr, created_at) VALUES (?1, ?2, ?3)",
                        params![node_id, cidr.to_string(), now],
                    )
                    .map_err(map_constraint_err)?;
                }
            }
        }

        // Notice: peer_id, overlay_ip, psk_ciphertext, and psk_version are NEVER modified here.
        tx.execute(
            "UPDATE nodes
             SET name = ?1, display_name = ?2, node_type = ?3, mtu = ?4, status = ?5,
                 config_version = config_version + 1
             WHERE id = ?6",
            params![
                &next_name,
                &next_display,
                next_type.as_str(),
                i64::from(next_mtu),
                &next_status,
                node_id,
            ],
        )
        .map_err(map_constraint_err)?;

        tx.commit()?;
        self.get_node(node_id)
    }

    /// A signed offline firewall rule can outlive its source. Do not give
    /// that source address to an unrelated device after ordinary quarantine.
    pub(crate) fn quarantine_until(
        &self,
        node_id: &str,
        now: i64,
        duration: i64,
    ) -> Result<i64, StoreError> {
        if self
            .get_metadata(&format!("guard-source/{node_id}"))?
            .is_some()
        {
            Ok(i64::MAX)
        } else {
            Ok(now.saturating_add(duration))
        }
    }

    pub fn delete_node(
        &mut self,
        node_id: &str,
        quarantine_secs: i64,
        now: i64,
    ) -> Result<NodeRecord, StoreError> {
        let existing = self.get_node(node_id)?;
        let release_after = self.quarantine_until(node_id, now, quarantine_secs)?;
        let tx = self.conn.transaction()?;
        let changed = tx.execute("DELETE FROM nodes WHERE id = ?1", params![node_id])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        if release_after > now {
            tx.execute(
                "INSERT OR REPLACE INTO ip_quarantine (hub_id, peer_id, overlay_ip, release_after)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    &existing.hub_id,
                    i64::from(existing.peer_id),
                    &existing.overlay_ip,
                    release_after,
                ],
            )?;
        }
        tx.commit()?;
        Ok(existing)
    }

    // -----------------------------------------------------------------------
    // LAN Groups CRUD
    // -----------------------------------------------------------------------

    fn validate_group_members(
        tx: &rusqlite::Connection,
        hub_id: &str,
        member_node_ids: &[String],
    ) -> Result<Vec<String>, StoreError> {
        let mut dedup = BTreeSet::new();
        let mut ordered = Vec::new();
        for nid in member_node_ids {
            let trimmed = nid.trim();
            if trimmed.is_empty() {
                continue;
            }
            if dedup.insert(trimmed.to_owned()) {
                let node_hub: Option<String> = tx
                    .query_row(
                        "SELECT hub_id FROM nodes WHERE id = ?1",
                        params![trimmed],
                        |r| r.get(0),
                    )
                    .optional()?;
                match node_hub {
                    Some(h) if h == hub_id => ordered.push(trimmed.to_owned()),
                    Some(_) => {
                        return Err(StoreError::InvalidInput(format!(
                            "node '{trimmed}' belongs to a different hub"
                        )));
                    }
                    None => {
                        return Err(StoreError::InvalidInput(format!(
                            "unknown member node '{trimmed}'"
                        )));
                    }
                }
            }
        }
        if ordered.len() < 2 {
            return Err(StoreError::InvalidInput(
                "lan_group requires at least 2 distinct member nodes".to_owned(),
            ));
        }
        Ok(ordered)
    }

    pub fn create_lan_group(
        &mut self,
        hub_id: &str,
        name: &str,
        member_node_ids: &[String],
        now: i64,
    ) -> Result<LanGroupRecord, StoreError> {
        let _hub = self.get_hub(hub_id)?;
        let clean_name =
            validate_lan_group_name(name).map_err(|e| StoreError::InvalidInput(e.to_string()))?;

        let tx = self.conn.transaction()?;
        let members = Self::validate_group_members(&tx, hub_id, member_node_ids)?;
        let group_id = random_id("grp");
        tx.execute(
            "INSERT INTO lan_groups (id, hub_id, name, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![&group_id, hub_id, &clean_name, now],
        )
        .map_err(map_constraint_err)?;
        for nid in &members {
            tx.execute(
                "INSERT INTO lan_group_members (group_id, node_id) VALUES (?1, ?2)",
                params![&group_id, nid],
            )?;
        }
        tx.commit()?;
        self.get_lan_group(&group_id)
    }

    pub fn update_lan_group(
        &mut self,
        group_id: &str,
        name: Option<&str>,
        member_node_ids: Option<&[String]>,
    ) -> Result<LanGroupRecord, StoreError> {
        let existing = self.get_lan_group(group_id)?;
        let next_name = match name {
            Some(raw) => {
                validate_lan_group_name(raw).map_err(|e| StoreError::InvalidInput(e.to_string()))?
            }
            None => existing.name.clone(),
        };

        let tx = self.conn.transaction()?;
        if let Some(ids) = member_node_ids {
            let members = Self::validate_group_members(&tx, &existing.hub_id, ids)?;
            tx.execute(
                "DELETE FROM lan_group_members WHERE group_id = ?1",
                params![group_id],
            )?;
            for nid in &members {
                tx.execute(
                    "INSERT INTO lan_group_members (group_id, node_id) VALUES (?1, ?2)",
                    params![group_id, nid],
                )?;
            }
        }
        tx.execute(
            "UPDATE lan_groups SET name = ?1 WHERE id = ?2",
            params![&next_name, group_id],
        )
        .map_err(map_constraint_err)?;
        tx.commit()?;
        self.get_lan_group(group_id)
    }

    pub fn delete_lan_group(&self, group_id: &str) -> Result<LanGroupRecord, StoreError> {
        let existing = self.get_lan_group(group_id)?;
        let changed = self
            .conn
            .execute("DELETE FROM lan_groups WHERE id = ?1", params![group_id])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(existing)
    }

    pub fn get_lan_group(&self, group_id: &str) -> Result<LanGroupRecord, StoreError> {
        let mut group = self
            .conn
            .query_row(
                "SELECT id, hub_id, name, created_at FROM lan_groups WHERE id = ?1",
                params![group_id],
                |r| {
                    Ok(LanGroupRecord {
                        id: r.get(0)?,
                        hub_id: r.get(1)?,
                        name: r.get(2)?,
                        member_node_ids: Vec::new(),
                        member_peer_ids: Vec::new(),
                        member_names: Vec::new(),
                        created_at: r.get(3)?,
                    })
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        self.fill_lan_group_members(&mut group)?;
        Ok(group)
    }

    pub fn list_lan_groups(&self, hub_id: Option<&str>) -> Result<Vec<LanGroupRecord>, StoreError> {
        let mut groups = Vec::new();
        if let Some(hid) = hub_id {
            let mut stmt = self.conn.prepare(
                "SELECT id, hub_id, name, created_at FROM lan_groups
                 WHERE hub_id = ?1 ORDER BY name ASC",
            )?;
            let rows = stmt.query_map(params![hid], |r| {
                Ok(LanGroupRecord {
                    id: r.get(0)?,
                    hub_id: r.get(1)?,
                    name: r.get(2)?,
                    member_node_ids: Vec::new(),
                    member_peer_ids: Vec::new(),
                    member_names: Vec::new(),
                    created_at: r.get(3)?,
                })
            })?;
            for r in rows {
                groups.push(r?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, hub_id, name, created_at FROM lan_groups
                 ORDER BY hub_id ASC, name ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(LanGroupRecord {
                    id: r.get(0)?,
                    hub_id: r.get(1)?,
                    name: r.get(2)?,
                    member_node_ids: Vec::new(),
                    member_peer_ids: Vec::new(),
                    member_names: Vec::new(),
                    created_at: r.get(3)?,
                })
            })?;
            for r in rows {
                groups.push(r?);
            }
        }
        for g in &mut groups {
            self.fill_lan_group_members(g)?;
        }
        Ok(groups)
    }

    fn fill_lan_group_members(&self, group: &mut LanGroupRecord) -> Result<(), StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT n.id, n.peer_id, n.name
             FROM lan_group_members m
             JOIN nodes n ON n.id = m.node_id
             WHERE m.group_id = ?1
             ORDER BY n.peer_id ASC",
        )?;
        let rows = stmt.query_map(params![&group.id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                r.get::<_, String>(2)?,
            ))
        })?;
        for r in rows {
            let (id, pid, name) = r?;
            group.member_node_ids.push(id);
            group.member_peer_ids.push(pid);
            group.member_names.push(name);
        }
        Ok(())
    }

    /// Computes remote exported CIDRs reachable by `node_id` via shared `lan_groups`.
    pub fn remote_exports_for_node(&self, node_id: &str) -> Result<Vec<String>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT e.cidr
             FROM lan_group_members self_m
             JOIN lan_group_members peer_m ON peer_m.group_id = self_m.group_id
             JOIN nodes peer_n ON peer_n.id = peer_m.node_id
             JOIN node_exports e ON e.node_id = peer_n.id
             WHERE self_m.node_id = ?1
               AND peer_m.node_id <> ?1
               AND peer_n.status <> 'suspended'
             ORDER BY e.cidr ASC",
        )?;
        let rows = stmt.query_map(params![node_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // Reload & Policy Snapshots
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn record_reload_snapshot(
        &self,
        hub_id: &str,
        revision: i64,
        hub_role: &str,
        peer_count: usize,
        config_sha256: &str,
        policy_json: &str,
        status: &str,
        error_detail: &str,
        triggered_by: &str,
        now: i64,
    ) -> Result<ReloadSnapshotRecord, StoreError> {
        let id = random_id("rel");
        let peer_count_i64 = i64::try_from(peer_count).unwrap_or(0);
        self.conn.execute(
            "INSERT INTO hub_reload_snapshots
                (id, hub_id, revision, hub_role, peer_count, config_sha256,
                 policy_json, status, error_detail, triggered_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                &id,
                hub_id,
                revision,
                hub_role,
                peer_count_i64,
                config_sha256,
                policy_json,
                status,
                error_detail,
                triggered_by,
                now,
            ],
        )?;
        Ok(ReloadSnapshotRecord {
            id,
            hub_id: hub_id.to_owned(),
            revision,
            hub_role: hub_role.to_owned(),
            peer_count: peer_count_i64,
            config_sha256: config_sha256.to_owned(),
            policy_json: policy_json.to_owned(),
            status: status.to_owned(),
            error_detail: error_detail.to_owned(),
            triggered_by: triggered_by.to_owned(),
            created_at: now,
        })
    }

    pub fn list_reload_snapshots(
        &self,
        hub_id: &str,
        limit: usize,
    ) -> Result<Vec<ReloadSnapshotRecord>, StoreError> {
        let capped = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
        let mut stmt = self.conn.prepare(
            "SELECT id, hub_id, revision, hub_role, peer_count, config_sha256,
                    policy_json, status, error_detail, triggered_by, created_at
             FROM hub_reload_snapshots
             WHERE hub_id = ?1
             ORDER BY created_at DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![hub_id, capped], |r| {
            Ok(ReloadSnapshotRecord {
                id: r.get(0)?,
                hub_id: r.get(1)?,
                revision: r.get(2)?,
                hub_role: r.get(3)?,
                peer_count: r.get(4)?,
                config_sha256: r.get(5)?,
                policy_json: r.get(6)?,
                status: r.get(7)?,
                error_detail: r.get(8)?,
                triggered_by: r.get(9)?,
                created_at: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // Single-Use Offline Bundles (RouterOS .rsc + JSON)
    // -----------------------------------------------------------------------

    pub fn create_offline_bundle(
        &self,
        node_id: &str,
        format: BundleFormat,
        created_by: &str,
        ttl_secs: i64,
        now: i64,
    ) -> Result<(OfflineBundleRecord, String), StoreError> {
        let node = self.get_node(node_id)?;
        if node.status == "suspended" {
            return Err(StoreError::InvalidInput(
                "cannot issue offline bundle for a suspended node".to_owned(),
            ));
        }
        let ttl = ttl_secs.clamp(60, 86_400);
        let raw_token = random_token_hex(32);
        let token_hash = sha256_bytes(&raw_token);
        let id = random_id("bnd");
        let expires_at = now + ttl;

        self.conn.execute(
            "INSERT INTO offline_bundles
                (id, node_id, format, token_hash, created_by, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &id,
                &node.id,
                format.as_str(),
                token_hash.as_slice(),
                created_by,
                expires_at,
                now,
            ],
        )?;

        Ok((
            OfflineBundleRecord {
                id,
                node_id: node.id,
                node_name: node.name,
                format,
                created_by: created_by.to_owned(),
                expires_at,
                consumed_at: None,
                created_at: now,
            },
            raw_token,
        ))
    }

    /// Atomically consumes a one-time offline bundle token.
    /// Rejects unknown, expired, or already-consumed tokens.
    pub fn consume_offline_bundle(
        &mut self,
        raw_token: &str,
        now: i64,
    ) -> Result<OfflineBundleRecord, StoreError> {
        let token_hash = sha256_bytes(raw_token);
        let tx = self.conn.transaction()?;

        let Some(mut bundle) = tx
            .query_row(
                "SELECT b.id, b.node_id, n.name, b.format, b.created_by,
                        b.expires_at, b.consumed_at, b.created_at
                 FROM offline_bundles b
                 JOIN nodes n ON n.id = b.node_id
                 WHERE b.token_hash = ?1",
                params![token_hash.as_slice()],
                Self::map_bundle_row,
            )
            .optional()?
        else {
            return Err(StoreError::NotFound);
        };

        if bundle.consumed_at.is_some() {
            return Err(StoreError::BundleConsumed);
        }
        if now >= bundle.expires_at {
            return Err(StoreError::BundleExpired);
        }

        let updated = tx.execute(
            "UPDATE offline_bundles SET consumed_at = ?1
             WHERE id = ?2 AND consumed_at IS NULL AND expires_at > ?1",
            params![now, &bundle.id],
        )?;
        if updated == 0 {
            return Err(StoreError::BundleConsumed);
        }
        tx.commit()?;

        bundle.consumed_at = Some(now);
        Ok(bundle)
    }

    pub fn list_offline_bundles(
        &self,
        node_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<OfflineBundleRecord>, StoreError> {
        let capped = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
        let mut out = Vec::new();
        if let Some(nid) = node_id {
            let mut stmt = self.conn.prepare(
                "SELECT b.id, b.node_id, n.name, b.format, b.created_by,
                        b.expires_at, b.consumed_at, b.created_at
                 FROM offline_bundles b
                 JOIN nodes n ON n.id = b.node_id
                 WHERE b.node_id = ?1
                 ORDER BY b.created_at DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![nid, capped], Self::map_bundle_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT b.id, b.node_id, n.name, b.format, b.created_by,
                        b.expires_at, b.consumed_at, b.created_at
                 FROM offline_bundles b
                 JOIN nodes n ON n.id = b.node_id
                 ORDER BY b.created_at DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![capped], Self::map_bundle_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    fn map_bundle_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OfflineBundleRecord> {
        let fmt_raw: String = r.get(3)?;
        Ok(OfflineBundleRecord {
            id: r.get(0)?,
            node_id: r.get(1)?,
            node_name: r.get(2)?,
            format: BundleFormat::parse(&fmt_raw).unwrap_or(BundleFormat::Json),
            created_by: r.get(4)?,
            expires_at: r.get(5)?,
            consumed_at: r.get(6)?,
            created_at: r.get(7)?,
        })
    }
}

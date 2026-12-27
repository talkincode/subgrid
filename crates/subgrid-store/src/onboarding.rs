//! M3 onboarding and sync persistence:
//! - RFC 8628 Device Flow requests with IPAM reservation & automatic expiry release
//! - Scoped Pre-Auth Tokens (SHA-256 hashed at rest)
//! - Per-node Ed25519 sync tokens (SHA-256 hashed at rest)

use crate::nodes::{
    HubRecord, NodeRecord, NodeWithSecret, map_constraint_err, random_id, validate_display_name,
    validate_mtu,
};
use crate::{Store, StoreError};
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subgrid_core::crypto::{MasterKey, decode_hex_32, encode_hex, encrypt_psk, generate_psk_hex};
use subgrid_core::{
    HubAllocator, Ipv4Cidr, NodeType, validate_exports, validate_node_name, validate_underlays,
};

pub const DEFAULT_DEVICE_FLOW_TTL_SECS: i64 = 600;
pub const MAX_DEVICE_FLOW_TTL_SECS: i64 = 3600;
pub const DEFAULT_DEVICE_FLOW_INTERVAL_SECS: i64 = 5;
pub const DEFAULT_ENROLLMENT_TOKEN_TTL_SECS: i64 = 86_400;
pub const MAX_ENROLLMENT_TOKEN_TTL_SECS: i64 = 30 * 86_400;

/// Unambiguous uppercase alphabet for human-entered RFC 8628 short codes (excludes 0/O/1/I/L).
const USER_CODE_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceFlowRequestRecord {
    pub id: String,
    pub hub_id: String,
    pub user_code: String,
    pub requested_name: String,
    pub display_name: String,
    pub node_type: NodeType,
    pub source_ip: String,
    pub lan_group_id: Option<String>,
    pub requested_exports: Vec<String>,
    pub underlay_subnets: Vec<String>,
    pub reserved_peer_id: Option<u16>,
    pub reserved_overlay_ip: Option<String>,
    pub state: String,
    pub assigned_node_id: Option<String>,
    pub approved_by: Option<String>,
    pub approved_at: Option<i64>,
    pub poll_interval_secs: i64,
    pub expires_at: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct NewDeviceFlowRequest {
    pub hub_id: String,
    pub requested_name: String,
    pub display_name: Option<String>,
    pub node_type: NodeType,
    pub source_ip: String,
    pub lan_group_id: Option<String>,
    pub requested_exports: Vec<String>,
    pub underlay_subnets: Vec<String>,
    pub device_pubkey_hex: Option<String>,
    pub ttl_secs: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrollmentTokenRecord {
    pub id: String,
    pub hub_id: String,
    pub node_type: NodeType,
    pub lan_group_id: Option<String>,
    pub description: String,
    pub max_uses: i64,
    pub used_count: i64,
    pub expires_at: i64,
    pub created_by: String,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct NewEnrollmentToken {
    pub hub_id: String,
    pub node_type: NodeType,
    pub lan_group_id: Option<String>,
    pub description: String,
    pub max_uses: i64,
    pub ttl_secs: Option<i64>,
    pub created_by: String,
}

#[derive(Clone, Debug)]
pub struct PreAuthEnrollRequest {
    pub raw_token: String,
    pub name: String,
    pub display_name: Option<String>,
    pub node_type: Option<NodeType>,
    pub lan_group_id: Option<String>,
    pub exports: Vec<String>,
    pub underlay_subnets: Vec<String>,
    pub mtu: Option<u16>,
    pub device_pubkey_hex: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PreAuthEnrollResult {
    pub token_id: String,
    pub node: NodeRecord,
    pub sync_token: String,
}

#[derive(Clone, Debug)]
pub struct DeviceFlowPollApproved {
    pub request: DeviceFlowRequestRecord,
    pub node: NodeRecord,
    pub sync_token: String,
}

fn sha256_bytes(input: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn generate_prefixed_token(prefix: &str) -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    format!("{prefix}_{}", encode_hex(&raw))
}

fn generate_user_code() -> String {
    let mut raw = [0u8; 8];
    OsRng.fill_bytes(&mut raw);
    let mut out = String::with_capacity(9);
    for (idx, b) in raw.iter().enumerate() {
        if idx == 4 {
            out.push('-');
        }
        let ch = USER_CODE_ALPHABET[(*b as usize) % USER_CODE_ALPHABET.len()] as char;
        out.push(ch);
    }
    out
}

fn normalize_user_code(raw: &str) -> String {
    raw.trim().to_uppercase()
}

fn parse_device_pubkey(hex_opt: Option<&str>) -> Result<[u8; 32], StoreError> {
    if let Some(hex_str) = hex_opt.map(str::trim).filter(|s| !s.is_empty()) {
        decode_hex_32(hex_str).ok_or_else(|| {
            StoreError::InvalidInput("device_pubkey must be 64 hex chars".to_owned())
        })
    } else {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        Ok(raw)
    }
}

fn parse_json_string_vec(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

fn map_device_flow_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceFlowRequestRecord> {
    let node_type_raw: String = row.get(5)?;
    let exports_raw: String = row.get(8)?;
    let underlay_raw: String = row.get(9)?;
    let reserved_peer: Option<i64> = row.get(10)?;
    Ok(DeviceFlowRequestRecord {
        id: row.get(0)?,
        hub_id: row.get(1)?,
        user_code: row.get(2)?,
        requested_name: row.get(3)?,
        display_name: row.get(4)?,
        node_type: NodeType::parse(&node_type_raw).unwrap_or(NodeType::GeneralHost),
        source_ip: row.get(6)?,
        lan_group_id: row.get(7)?,
        requested_exports: parse_json_string_vec(&exports_raw),
        underlay_subnets: parse_json_string_vec(&underlay_raw),
        reserved_peer_id: reserved_peer.and_then(|v| u16::try_from(v).ok()),
        reserved_overlay_ip: row.get(11)?,
        state: row.get(12)?,
        assigned_node_id: row.get(13)?,
        approved_by: row.get(14)?,
        approved_at: row.get(15)?,
        poll_interval_secs: row.get(16)?,
        expires_at: row.get(17)?,
        created_at: row.get(18)?,
    })
}

fn map_enrollment_token_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EnrollmentTokenRecord> {
    let nt_raw: String = row.get(2)?;
    Ok(EnrollmentTokenRecord {
        id: row.get(0)?,
        hub_id: row.get(1)?,
        node_type: NodeType::parse(&nt_raw).unwrap_or(NodeType::GeneralHost),
        lan_group_id: row.get(3)?,
        description: row.get(4)?,
        max_uses: row.get(5)?,
        used_count: row.get(6)?,
        expires_at: row.get(7)?,
        created_by: row.get(8)?,
        revoked_at: row.get(9)?,
        created_at: row.get(10)?,
    })
}

pub(crate) fn expire_stale_device_flows_tx(
    tx: &Transaction<'_>,
    now: i64,
) -> Result<usize, StoreError> {
    let changed = tx.execute(
        "UPDATE device_flow_requests
         SET state = 'expired', reserved_peer_id = NULL, reserved_overlay_ip = NULL
         WHERE state IN ('pending', 'approved') AND expires_at <= ?1",
        params![now],
    )?;
    Ok(changed)
}

type ExportsByNode = BTreeMap<String, Vec<String>>;

fn load_all_exports_flat_tx(
    tx: &Transaction<'_>,
    hub_id: &str,
) -> Result<(ExportsByNode, Vec<Ipv4Cidr>), StoreError> {
    let map = Store::load_exports_map_tx(tx, hub_id)?;
    let mut flat = Vec::new();
    for list in map.values() {
        for raw in list {
            if let Ok(cidr) = Ipv4Cidr::parse_canonical(raw) {
                flat.push(cidr);
            }
        }
    }
    Ok((map, flat))
}

fn validate_lan_group_in_hub_tx(
    tx: &Transaction<'_>,
    hub_id: &str,
    lan_group_id: Option<&str>,
) -> Result<Option<String>, StoreError> {
    let Some(gid) = lan_group_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let exists: Option<String> = tx
        .query_row(
            "SELECT id FROM lan_groups WHERE id = ?1 AND hub_id = ?2",
            params![gid, hub_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(StoreError::InvalidInput(format!(
            "lan_group '{gid}' not found in hub '{hub_id}'"
        )));
    }
    Ok(Some(gid.to_owned()))
}

fn allocate_peer_slot_tx(
    tx: &Transaction<'_>,
    hub: &HubRecord,
    mgmt_subnet: Ipv4Cidr,
    now: i64,
    exclude_request_id: Option<&str>,
) -> Result<(u16, Ipv4Cidr), StoreError> {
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
            "SELECT id, reserved_peer_id FROM device_flow_requests
             WHERE hub_id = ?1 AND state = 'pending' AND expires_at > ?2
               AND reserved_peer_id IS NOT NULL",
        )?;
        let rows = stmt.query_map(params![&hub.id, now], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (rid, pid_raw) = row?;
            if exclude_request_id == Some(rid.as_str()) {
                continue;
            }
            if let Ok(pid) = u16::try_from(pid_raw) {
                alloc.mark_used(pid);
            }
        }
    }
    alloc
        .allocate()
        .map_err(|e| StoreError::Conflict(e.to_string()))
}

fn issue_node_sync_token_tx(
    tx: &Transaction<'_>,
    node_id: &str,
    now: i64,
) -> Result<String, StoreError> {
    let raw = generate_prefixed_token("sg_sync");
    let hash = sha256_bytes(&raw);
    let id = random_id("synctok");
    tx.execute(
        "INSERT INTO node_sync_tokens (id, node_id, token_hash, created_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![&id, node_id, hash.as_slice(), now],
    )?;
    Ok(raw)
}

#[allow(clippy::too_many_arguments)]
fn insert_provisioned_node_tx(
    tx: &Transaction<'_>,
    master_key: &MasterKey,
    hub: &HubRecord,
    mgmt_subnet: Ipv4Cidr,
    peer_id: u16,
    overlay_ip: &str,
    name: &str,
    display_name: &str,
    node_type: NodeType,
    mtu: u16,
    device_pubkey: &[u8; 32],
    canonical_exports: &[String],
    lan_group_id: Option<&str>,
    now: i64,
) -> Result<String, StoreError> {
    let _ = mgmt_subnet;
    let node_id = random_id("node");
    let psk_hex = generate_psk_hex();
    let psk_ciphertext = encrypt_psk(master_key, &hub.id, peer_id, 1, &psk_hex)
        .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

    tx.execute(
        "INSERT INTO nodes
            (id, hub_id, peer_id, name, display_name, node_type, overlay_ip,
             psk_ciphertext, psk_version, device_pubkey, mtu, status, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, 'provisioned', ?11)",
        params![
            &node_id,
            &hub.id,
            i64::from(peer_id),
            name,
            display_name,
            node_type.as_str(),
            overlay_ip,
            &psk_ciphertext,
            device_pubkey.as_slice(),
            i64::from(mtu),
            now,
        ],
    )
    .map_err(map_constraint_err)?;

    for cidr in canonical_exports {
        tx.execute(
            "INSERT INTO node_exports (node_id, cidr, created_at) VALUES (?1, ?2, ?3)",
            params![&node_id, cidr, now],
        )
        .map_err(map_constraint_err)?;
    }

    if let Some(gid) = lan_group_id {
        tx.execute(
            "INSERT OR IGNORE INTO lan_group_members (group_id, node_id) VALUES (?1, ?2)",
            params![gid, &node_id],
        )?;
    }

    Ok(node_id)
}

impl Store {
    /// Expire stale Device Flow requests and immediately release their reserved IPs.
    pub fn expire_stale_device_flows(&mut self, now: i64) -> Result<usize, StoreError> {
        let tx = self.conn.transaction()?;
        let n = expire_stale_device_flows_tx(&tx, now)?;
        tx.commit()?;
        Ok(n)
    }

    /// Start an RFC 8628 Device Flow onboarding request.
    /// Validates node name, exports, and underlay conflicts, and reserves a /32 IP slot.
    /// Returns (record, raw_device_code). Only SHA-256(device_code) is persisted.
    pub fn start_device_flow(
        &mut self,
        req: NewDeviceFlowRequest,
        now: i64,
    ) -> Result<(DeviceFlowRequestRecord, String), StoreError> {
        let name = req.requested_name.trim().to_lowercase();
        validate_node_name(&name).map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let display_name = match req.display_name.as_deref() {
            Some(d) if !d.trim().is_empty() => validate_display_name(d)?,
            _ => name.clone(),
        };
        if !req.requested_exports.is_empty() && !req.node_type.allows_exports() {
            return Err(StoreError::InvalidInput(format!(
                "node_type '{}' does not allow exported LAN subnets",
                req.node_type.as_str()
            )));
        }
        let device_pubkey = parse_device_pubkey(req.device_pubkey_hex.as_deref())?;
        let ttl = req
            .ttl_secs
            .unwrap_or(DEFAULT_DEVICE_FLOW_TTL_SECS)
            .clamp(30, MAX_DEVICE_FLOW_TTL_SECS);
        let source_ip = if req.source_ip.trim().len() >= 3 && req.source_ip.trim().len() <= 64 {
            req.source_ip.trim().to_owned()
        } else {
            "127.0.0.1".to_owned()
        };

        let hub = self.get_hub(&req.hub_id)?;
        let mgmt_subnet = Ipv4Cidr::parse_rfc1918(&hub.management_subnet)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

        let tx = self.conn.transaction()?;
        expire_stale_device_flows_tx(&tx, now)?;

        // Reject if an existing node already owns this name.
        let name_taken: Option<String> = tx
            .query_row(
                "SELECT id FROM nodes WHERE name = ?1",
                params![&name],
                |r| r.get(0),
            )
            .optional()?;
        if name_taken.is_some() {
            return Err(StoreError::Conflict(format!(
                "node name '{name}' is already registered"
            )));
        }

        let lan_group_id = validate_lan_group_in_hub_tx(&tx, &hub.id, req.lan_group_id.as_deref())?;

        // Validate underlays and exports against hub management subnet & existing exports.
        let (mut all_exports, existing_flat) = load_all_exports_flat_tx(&tx, &hub.id)?;
        let underlays = validate_underlays(mgmt_subnet, &existing_flat, &req.underlay_subnets)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let req_id = random_id("df");
        if !req.requested_exports.is_empty() {
            all_exports.insert(req_id.clone(), req.requested_exports.clone());
        }
        let validated_exports = validate_exports(mgmt_subnet, &underlays, &all_exports)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let canonical_exports: Vec<String> = validated_exports
            .get(&req_id)
            .map(|l| l.iter().map(ToString::to_string).collect())
            .unwrap_or_default();
        let canonical_underlays: Vec<String> = underlays.iter().map(ToString::to_string).collect();

        // Reserve a sequential /32 IP slot so pending requests do not collide.
        let (reserved_peer_id, reserved_cidr) =
            allocate_peer_slot_tx(&tx, &hub, mgmt_subnet, now, None)?;
        let reserved_overlay_ip = reserved_cidr.to_string();

        let raw_device_code = generate_prefixed_token("sg_dev");
        let device_code_hash = sha256_bytes(&raw_device_code);
        let user_code = generate_user_code();
        let expires_at = now + ttl;

        let exports_json =
            serde_json::to_string(&canonical_exports).unwrap_or_else(|_| "[]".to_owned());
        let underlays_json =
            serde_json::to_string(&canonical_underlays).unwrap_or_else(|_| "[]".to_owned());

        tx.execute(
            "INSERT INTO device_flow_requests
                (id, hub_id, user_code, device_code_hash, device_pubkey, requested_name,
                 display_name, node_type, source_ip, lan_group_id, requested_exports,
                 underlay_summary, reserved_peer_id, reserved_overlay_ip, state,
                 poll_interval_secs, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 'pending', ?15, ?16, ?17)",
            params![
                &req_id,
                &hub.id,
                &user_code,
                device_code_hash.as_slice(),
                device_pubkey.as_slice(),
                &name,
                &display_name,
                req.node_type.as_str(),
                &source_ip,
                lan_group_id.as_deref(),
                &exports_json,
                &underlays_json,
                i64::from(reserved_peer_id),
                &reserved_overlay_ip,
                DEFAULT_DEVICE_FLOW_INTERVAL_SECS,
                expires_at,
                now,
            ],
        )
        .map_err(map_constraint_err)?;

        tx.commit()?;
        let rec = self.get_device_flow_by_user_code(&user_code)?;
        Ok((rec, raw_device_code))
    }

    pub fn get_device_flow_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<DeviceFlowRequestRecord, StoreError> {
        let code = normalize_user_code(user_code);
        self.conn
            .query_row(
                "SELECT id, hub_id, user_code, requested_name, display_name, node_type,
                        source_ip, lan_group_id, requested_exports, underlay_summary,
                        reserved_peer_id, reserved_overlay_ip, state, assigned_node_id,
                        approved_by, approved_at, poll_interval_secs, expires_at, created_at
                 FROM device_flow_requests WHERE user_code = ?1",
                params![&code],
                map_device_flow_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn list_device_flow_requests(
        &mut self,
        limit: usize,
        now: i64,
    ) -> Result<Vec<DeviceFlowRequestRecord>, StoreError> {
        self.expire_stale_device_flows(now)?;
        let limit = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
        let mut stmt = self.conn.prepare(
            "SELECT id, hub_id, user_code, requested_name, display_name, node_type,
                    source_ip, lan_group_id, requested_exports, underlay_summary,
                    reserved_peer_id, reserved_overlay_ip, state, assigned_node_id,
                    approved_by, approved_at, poll_interval_secs, expires_at, created_at
             FROM device_flow_requests
             ORDER BY created_at DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], map_device_flow_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Operator approves a pending Device Flow request by short user_code.
    /// Re-validates expiry & subnet conflicts, allocates/uses the reserved /32 IP
    /// and ChaCha20-Poly1305 encrypted PSK, creates the node, and marks approved.
    pub fn approve_device_flow(
        &mut self,
        master_key: &MasterKey,
        user_code: &str,
        approved_by: &str,
        now: i64,
    ) -> Result<(DeviceFlowRequestRecord, NodeRecord), StoreError> {
        let code = normalize_user_code(user_code);
        let tx = self.conn.transaction()?;
        expire_stale_device_flows_tx(&tx, now)?;

        let row: Option<(DeviceFlowRequestRecord, Vec<u8>)> = tx
            .query_row(
                "SELECT id, hub_id, user_code, requested_name, display_name, node_type,
                        source_ip, lan_group_id, requested_exports, underlay_summary,
                        reserved_peer_id, reserved_overlay_ip, state, assigned_node_id,
                        approved_by, approved_at, poll_interval_secs, expires_at, created_at,
                        device_pubkey
                 FROM device_flow_requests WHERE user_code = ?1",
                params![&code],
                |r| Ok((map_device_flow_row(r)?, r.get::<_, Vec<u8>>(19)?)),
            )
            .optional()?;
        let Some((rec, pubkey_vec)) = row else {
            return Err(StoreError::NotFound);
        };

        match rec.state.as_str() {
            "pending" => {}
            "expired" => return Err(StoreError::DeviceFlowExpired),
            "denied" => return Err(StoreError::DeviceFlowDenied),
            "approved" | "consumed" => return Err(StoreError::DeviceFlowConsumed),
            _ => {
                return Err(StoreError::InvalidInput(
                    "invalid device flow state".to_owned(),
                ));
            }
        }
        if rec.expires_at <= now {
            return Err(StoreError::DeviceFlowExpired);
        }

        let mut device_pubkey = [0u8; 32];
        if pubkey_vec.len() == 32 {
            device_pubkey.copy_from_slice(&pubkey_vec);
        }

        let hub = Store::get_hub_tx(&tx, &rec.hub_id)?;
        let mgmt_subnet = Ipv4Cidr::parse_rfc1918(&hub.management_subnet)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

        // Re-validate underlays & exports at approval time in case hub topology changed.
        let (mut all_exports, existing_flat) = load_all_exports_flat_tx(&tx, &hub.id)?;
        let underlays = validate_underlays(mgmt_subnet, &existing_flat, &rec.underlay_subnets)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        if !rec.requested_exports.is_empty() {
            all_exports.insert(rec.id.clone(), rec.requested_exports.clone());
        }
        let validated_exports = validate_exports(mgmt_subnet, &underlays, &all_exports)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let canonical_exports: Vec<String> = validated_exports
            .get(&rec.id)
            .map(|l| l.iter().map(ToString::to_string).collect())
            .unwrap_or_default();

        let lan_group_id = validate_lan_group_in_hub_tx(&tx, &hub.id, rec.lan_group_id.as_deref())?;

        // Use reserved /32 IP if present and still free, otherwise allocate fresh slot.
        let (peer_id, overlay_ip) = match (rec.reserved_peer_id, rec.reserved_overlay_ip.as_deref())
        {
            (Some(pid), Some(ip)) => {
                let taken: Option<i64> = tx
                    .query_row(
                        "SELECT peer_id FROM nodes WHERE hub_id = ?1 AND peer_id = ?2",
                        params![&hub.id, i64::from(pid)],
                        |r| r.get(0),
                    )
                    .optional()?;
                if taken.is_none() {
                    (pid, ip.to_owned())
                } else {
                    let (new_pid, cidr) =
                        allocate_peer_slot_tx(&tx, &hub, mgmt_subnet, now, Some(&rec.id))?;
                    (new_pid, cidr.to_string())
                }
            }
            _ => {
                let (new_pid, cidr) =
                    allocate_peer_slot_tx(&tx, &hub, mgmt_subnet, now, Some(&rec.id))?;
                (new_pid, cidr.to_string())
            }
        };

        let display = if rec.display_name.trim().is_empty() {
            rec.requested_name.clone()
        } else {
            rec.display_name.clone()
        };
        let node_id = insert_provisioned_node_tx(
            &tx,
            master_key,
            &hub,
            mgmt_subnet,
            peer_id,
            &overlay_ip,
            &rec.requested_name,
            &display,
            rec.node_type,
            rec.node_type.default_mtu(),
            &device_pubkey,
            &canonical_exports,
            lan_group_id.as_deref(),
            now,
        )?;

        tx.execute(
            "UPDATE device_flow_requests
             SET state = 'approved',
                 assigned_node_id = ?1,
                 approved_by = ?2,
                 approved_at = ?3,
                 reserved_peer_id = NULL,
                 reserved_overlay_ip = NULL
             WHERE id = ?4 AND state = 'pending'",
            params![&node_id, approved_by, now, &rec.id],
        )?;

        tx.commit()?;
        let updated = self.get_device_flow_by_user_code(&code)?;
        let node = self.get_node(&node_id)?;
        Ok((updated, node))
    }

    /// Operator denies a pending Device Flow request, releasing its reserved IP immediately.
    pub fn deny_device_flow(
        &mut self,
        user_code: &str,
        now: i64,
    ) -> Result<DeviceFlowRequestRecord, StoreError> {
        let code = normalize_user_code(user_code);
        let tx = self.conn.transaction()?;
        expire_stale_device_flows_tx(&tx, now)?;

        let state: Option<String> = tx
            .query_row(
                "SELECT state FROM device_flow_requests WHERE user_code = ?1",
                params![&code],
                |r| r.get(0),
            )
            .optional()?;
        let Some(state) = state else {
            return Err(StoreError::NotFound);
        };
        match state.as_str() {
            "pending" => {}
            "expired" => return Err(StoreError::DeviceFlowExpired),
            "denied" => return Err(StoreError::DeviceFlowDenied),
            "approved" | "consumed" => return Err(StoreError::DeviceFlowConsumed),
            _ => {
                return Err(StoreError::InvalidInput(
                    "invalid device flow state".to_owned(),
                ));
            }
        }

        tx.execute(
            "UPDATE device_flow_requests
             SET state = 'denied', reserved_peer_id = NULL, reserved_overlay_ip = NULL
             WHERE user_code = ?1 AND state = 'pending'",
            params![&code],
        )?;
        tx.commit()?;
        self.get_device_flow_by_user_code(&code)
    }

    /// CLI polls a Device Flow request using its raw device_code.
    /// When approved, atomically marks the request consumed and mints a fresh
    /// hashed node_sync_token so the signed config can only be delivered ONCE.
    pub fn poll_device_flow(
        &mut self,
        raw_device_code: &str,
        now: i64,
    ) -> Result<DeviceFlowPollApproved, StoreError> {
        let hash = sha256_bytes(raw_device_code.trim());
        let tx = self.conn.transaction()?;
        expire_stale_device_flows_tx(&tx, now)?;

        let rec: Option<DeviceFlowRequestRecord> = tx
            .query_row(
                "SELECT id, hub_id, user_code, requested_name, display_name, node_type,
                        source_ip, lan_group_id, requested_exports, underlay_summary,
                        reserved_peer_id, reserved_overlay_ip, state, assigned_node_id,
                        approved_by, approved_at, poll_interval_secs, expires_at, created_at
                 FROM device_flow_requests WHERE device_code_hash = ?1",
                params![hash.as_slice()],
                map_device_flow_row,
            )
            .optional()?;
        let Some(mut rec) = rec else {
            return Err(StoreError::NotFound);
        };

        match rec.state.as_str() {
            "pending" => {
                tx.commit()?;
                return Err(StoreError::DeviceFlowPending);
            }
            "expired" => {
                tx.commit()?;
                return Err(StoreError::DeviceFlowExpired);
            }
            "denied" => {
                tx.commit()?;
                return Err(StoreError::DeviceFlowDenied);
            }
            "consumed" => {
                tx.commit()?;
                return Err(StoreError::DeviceFlowConsumed);
            }
            "approved" => {}
            _ => {
                return Err(StoreError::InvalidInput(
                    "invalid device flow state".to_owned(),
                ));
            }
        }

        let Some(node_id) = rec.assigned_node_id.clone() else {
            return Err(StoreError::InvalidInput(
                "approved device flow missing assigned node".to_owned(),
            ));
        };

        let changed = tx.execute(
            "UPDATE device_flow_requests SET state = 'consumed'
             WHERE id = ?1 AND state = 'approved'",
            params![&rec.id],
        )?;
        if changed == 0 {
            return Err(StoreError::DeviceFlowConsumed);
        }

        let sync_token = issue_node_sync_token_tx(&tx, &node_id, now)?;
        tx.commit()?;

        rec.state = "consumed".to_owned();
        let node = self.get_node(&node_id)?;
        Ok(DeviceFlowPollApproved {
            request: rec,
            node,
            sync_token,
        })
    }

    // -------------------------------------------------------------------------
    // Scoped Pre-Auth Enrollment Tokens
    // -------------------------------------------------------------------------

    /// Create a scoped Pre-Auth enrollment token. Stores only SHA-256(token) in SQLite.
    /// Returns (record, raw_token) — the raw token is returned only once.
    pub fn create_enrollment_token(
        &mut self,
        req: NewEnrollmentToken,
        now: i64,
    ) -> Result<(EnrollmentTokenRecord, String), StoreError> {
        if req.max_uses < 1 || req.max_uses > 10_000 {
            return Err(StoreError::InvalidInput(
                "max_uses must be between 1 and 10000".to_owned(),
            ));
        }
        let ttl = req
            .ttl_secs
            .unwrap_or(DEFAULT_ENROLLMENT_TOKEN_TTL_SECS)
            .clamp(60, MAX_ENROLLMENT_TOKEN_TTL_SECS);
        let description = req.description.trim().to_owned();
        if description.len() > 256 {
            return Err(StoreError::InvalidInput(
                "description must be <= 256 characters".to_owned(),
            ));
        }

        let hub = self.get_hub(&req.hub_id)?;
        let tx = self.conn.transaction()?;
        let lan_group_id = validate_lan_group_in_hub_tx(&tx, &hub.id, req.lan_group_id.as_deref())?;

        let id = random_id("enrtok");
        let raw_token = generate_prefixed_token("sg_enroll");
        let token_hash = sha256_bytes(&raw_token);
        let expires_at = now + ttl;

        tx.execute(
            "INSERT INTO enrollment_tokens
                (id, token_hash, hub_id, node_type, lan_group_id, description,
                 max_uses, used_count, expires_at, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10)",
            params![
                &id,
                token_hash.as_slice(),
                &hub.id,
                req.node_type.as_str(),
                lan_group_id.as_deref(),
                &description,
                req.max_uses,
                expires_at,
                &req.created_by,
                now,
            ],
        )?;
        tx.commit()?;

        let rec = self.get_enrollment_token(&id)?;
        Ok((rec, raw_token))
    }

    pub fn get_enrollment_token(&self, id: &str) -> Result<EnrollmentTokenRecord, StoreError> {
        self.conn
            .query_row(
                "SELECT id, hub_id, node_type, lan_group_id, description,
                        max_uses, used_count, expires_at, created_by, revoked_at, created_at
                 FROM enrollment_tokens WHERE id = ?1",
                params![id],
                map_enrollment_token_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn list_enrollment_tokens(
        &self,
        hub_id: Option<&str>,
    ) -> Result<Vec<EnrollmentTokenRecord>, StoreError> {
        let mut out = Vec::new();
        if let Some(hid) = hub_id {
            let mut stmt = self.conn.prepare(
                "SELECT id, hub_id, node_type, lan_group_id, description,
                        max_uses, used_count, expires_at, created_by, revoked_at, created_at
                 FROM enrollment_tokens WHERE hub_id = ?1
                 ORDER BY created_at DESC, id DESC",
            )?;
            let rows = stmt.query_map(params![hid], map_enrollment_token_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, hub_id, node_type, lan_group_id, description,
                        max_uses, used_count, expires_at, created_by, revoked_at, created_at
                 FROM enrollment_tokens
                 ORDER BY created_at DESC, id DESC",
            )?;
            let rows = stmt.query_map([], map_enrollment_token_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn revoke_enrollment_token(
        &mut self,
        id: &str,
        now: i64,
    ) -> Result<EnrollmentTokenRecord, StoreError> {
        let changed = self.conn.execute(
            "UPDATE enrollment_tokens SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2",
            params![now, id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_enrollment_token(id)
    }

    /// Enroll a node atomically using a scoped Pre-Auth token.
    /// Enforces revocation, expiry, max_uses, node_type / lan_group_id scope,
    /// underlay & export conflict checks, IPAM allocation, PSK envelope encryption,
    /// and mints a hashed per-node sync token in a single transaction.
    pub fn enroll_with_preauth_token(
        &mut self,
        master_key: &MasterKey,
        req: PreAuthEnrollRequest,
        now: i64,
    ) -> Result<PreAuthEnrollResult, StoreError> {
        let hash = sha256_bytes(req.raw_token.trim());
        let name = req.name.trim().to_lowercase();
        validate_node_name(&name).map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let display_name = match req.display_name.as_deref() {
            Some(d) if !d.trim().is_empty() => validate_display_name(d)?,
            _ => name.clone(),
        };
        let device_pubkey = parse_device_pubkey(req.device_pubkey_hex.as_deref())?;

        let tx = self.conn.transaction()?;
        expire_stale_device_flows_tx(&tx, now)?;

        let tok: Option<EnrollmentTokenRecord> = tx
            .query_row(
                "SELECT id, hub_id, node_type, lan_group_id, description,
                        max_uses, used_count, expires_at, created_by, revoked_at, created_at
                 FROM enrollment_tokens WHERE token_hash = ?1",
                params![hash.as_slice()],
                map_enrollment_token_row,
            )
            .optional()?;
        let Some(tok) = tok else {
            return Err(StoreError::TokenInvalid);
        };
        if tok.revoked_at.is_some() {
            return Err(StoreError::TokenRevoked);
        }
        if tok.expires_at <= now {
            return Err(StoreError::TokenExpired);
        }
        if tok.used_count >= tok.max_uses {
            return Err(StoreError::TokenExhausted);
        }

        // Enforce token scope: node_type and optional lan_group_id.
        let effective_node_type = match req.node_type {
            Some(nt) if nt != tok.node_type => {
                return Err(StoreError::TokenScopeMismatch(format!(
                    "token is scoped to node_type '{}' (requested '{}')",
                    tok.node_type.as_str(),
                    nt.as_str()
                )));
            }
            Some(nt) => nt,
            None => tok.node_type,
        };
        let effective_lan_group = match (tok.lan_group_id.as_deref(), req.lan_group_id.as_deref()) {
            (Some(scoped), Some(requested)) if scoped != requested.trim() => {
                return Err(StoreError::TokenScopeMismatch(format!(
                    "token is scoped to lan_group '{scoped}'"
                )));
            }
            (Some(scoped), _) => Some(scoped.to_owned()),
            (None, Some(requested)) if !requested.trim().is_empty() => {
                Some(requested.trim().to_owned())
            }
            (None, _) => None,
        };

        if !req.exports.is_empty() && !effective_node_type.allows_exports() {
            return Err(StoreError::InvalidInput(format!(
                "node_type '{}' does not allow exported LAN subnets",
                effective_node_type.as_str()
            )));
        }
        let mtu = validate_mtu(req.mtu.unwrap_or_else(|| effective_node_type.default_mtu()))?;

        let hub = Store::get_hub_tx(&tx, &tok.hub_id)?;
        let mgmt_subnet = Ipv4Cidr::parse_rfc1918(&hub.management_subnet)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

        let lan_group_id =
            validate_lan_group_in_hub_tx(&tx, &hub.id, effective_lan_group.as_deref())?;

        // Validate underlays & exports.
        let (mut all_exports, existing_flat) = load_all_exports_flat_tx(&tx, &hub.id)?;
        let underlays = validate_underlays(mgmt_subnet, &existing_flat, &req.underlay_subnets)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let temp_key = format!("enroll:{name}");
        if !req.exports.is_empty() {
            all_exports.insert(temp_key.clone(), req.exports.clone());
        }
        let validated_exports = validate_exports(mgmt_subnet, &underlays, &all_exports)
            .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
        let canonical_exports: Vec<String> = validated_exports
            .get(&temp_key)
            .map(|l| l.iter().map(ToString::to_string).collect())
            .unwrap_or_default();

        // Atomically consume one use of the token.
        let updated = tx.execute(
            "UPDATE enrollment_tokens
             SET used_count = used_count + 1
             WHERE id = ?1 AND used_count < max_uses AND revoked_at IS NULL AND expires_at > ?2",
            params![&tok.id, now],
        )?;
        if updated == 0 {
            return Err(StoreError::TokenExhausted);
        }

        let (peer_id, overlay_cidr) = allocate_peer_slot_tx(&tx, &hub, mgmt_subnet, now, None)?;
        let overlay_ip = overlay_cidr.to_string();

        let node_id = insert_provisioned_node_tx(
            &tx,
            master_key,
            &hub,
            mgmt_subnet,
            peer_id,
            &overlay_ip,
            &name,
            &display_name,
            effective_node_type,
            mtu,
            &device_pubkey,
            &canonical_exports,
            lan_group_id.as_deref(),
            now,
        )?;
        let sync_token = issue_node_sync_token_tx(&tx, &node_id, now)?;

        tx.commit()?;
        let node = self.get_node(&node_id)?;
        Ok(PreAuthEnrollResult {
            token_id: tok.id,
            node,
            sync_token,
        })
    }

    // -------------------------------------------------------------------------
    // Per-Node Sync Tokens
    // -------------------------------------------------------------------------

    /// Authenticate a node by its raw Bearer sync token (compared via SHA-256 hash),
    /// reject revoked tokens or suspended/disabled nodes, update last_used_at,
    /// and return NodeWithSecret.
    pub fn authenticate_node_sync_token(
        &mut self,
        raw_token: &str,
        now: i64,
    ) -> Result<NodeWithSecret, StoreError> {
        let hash = sha256_bytes(raw_token.trim());
        let row: Option<(String, String, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT id, node_id, revoked_at FROM node_sync_tokens WHERE token_hash = ?1",
                params![hash.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((tok_id, node_id, revoked_at)) = row else {
            return Err(StoreError::TokenInvalid);
        };
        if revoked_at.is_some() {
            return Err(StoreError::TokenRevoked);
        }

        let nws = self.get_node_with_secret(&node_id)?;
        if nws.node.status == "suspended" {
            return Err(StoreError::NodeDisabled);
        }

        self.conn.execute(
            "UPDATE node_sync_tokens SET last_used_at = ?1 WHERE id = ?2",
            params![now, &tok_id],
        )?;
        Ok(nws)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_store() -> (Store, MasterKey) {
        let store = Store::open_memory().unwrap();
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
                1_700_000_000,
            )
            .unwrap();
        (store, MasterKey::generate())
    }

    #[test]
    fn device_flow_reserves_and_releases_ip_on_deny_and_expiry() {
        let (mut store, mk) = setup_store();
        let now = 1_700_000_100;

        // Start request #1 -> reserves 10.70.0.3/32 (peer_id=3 since hub=1, probe=2).
        let (r1, dc1) = store
            .start_device_flow(
                NewDeviceFlowRequest {
                    hub_id: "hub-default".to_owned(),
                    requested_name: "laptop-a".to_owned(),
                    display_name: None,
                    node_type: NodeType::GeneralHost,
                    source_ip: "198.51.100.10".to_owned(),
                    lan_group_id: None,
                    requested_exports: vec![],
                    underlay_subnets: vec!["192.168.50.0/24".to_owned()],
                    device_pubkey_hex: None,
                    ttl_secs: Some(60),
                },
                now,
            )
            .unwrap();
        assert_eq!(r1.reserved_peer_id, Some(3));
        assert_eq!(r1.reserved_overlay_ip.as_deref(), Some("10.70.0.3/32"));

        // Polling while pending returns DeviceFlowPending.
        assert!(matches!(
            store.poll_device_flow(&dc1, now + 5),
            Err(StoreError::DeviceFlowPending)
        ));

        // Start request #2 while #1 is pending -> gets next slot 10.70.0.4/32.
        let (r2, dc2) = store
            .start_device_flow(
                NewDeviceFlowRequest {
                    hub_id: "hub-default".to_owned(),
                    requested_name: "laptop-b".to_owned(),
                    display_name: None,
                    node_type: NodeType::GeneralHost,
                    source_ip: "198.51.100.11".to_owned(),
                    lan_group_id: None,
                    requested_exports: vec![],
                    underlay_subnets: vec![],
                    device_pubkey_hex: None,
                    ttl_secs: Some(60),
                },
                now,
            )
            .unwrap();
        assert_eq!(r2.reserved_peer_id, Some(4));

        // Deny request #1 -> releases peer_id 3 immediately.
        let denied = store.deny_device_flow(&r1.user_code, now + 10).unwrap();
        assert_eq!(denied.state, "denied");
        assert!(denied.reserved_peer_id.is_none());
        assert!(matches!(
            store.poll_device_flow(&dc1, now + 11),
            Err(StoreError::DeviceFlowDenied)
        ));

        // Request #3 now reuses the released slot 3!
        let (r3, dc3) = store
            .start_device_flow(
                NewDeviceFlowRequest {
                    hub_id: "hub-default".to_owned(),
                    requested_name: "laptop-c".to_owned(),
                    display_name: None,
                    node_type: NodeType::GeneralHost,
                    source_ip: "198.51.100.12".to_owned(),
                    lan_group_id: None,
                    requested_exports: vec![],
                    underlay_subnets: vec![],
                    device_pubkey_hex: None,
                    ttl_secs: Some(600),
                },
                now + 12,
            )
            .unwrap();
        assert_eq!(r3.reserved_peer_id, Some(3));

        // Let request #2 expire (now + 100 > now + 60) -> polling fails & slot 4 is released.
        assert!(matches!(
            store.poll_device_flow(&dc2, now + 100),
            Err(StoreError::DeviceFlowExpired)
        ));
        assert!(matches!(
            store.approve_device_flow(&mk, &r2.user_code, "op-admin", now + 100),
            Err(StoreError::DeviceFlowExpired)
        ));

        // Approve #3 -> creates node on 10.70.0.3/32, first poll delivers sync_token, second poll rejected.
        let (_app, node) = store
            .approve_device_flow(&mk, &r3.user_code, "op-admin", now + 100)
            .unwrap();
        assert_eq!(node.peer_id, 3);
        assert_eq!(node.overlay_ip, "10.70.0.3/32");

        let delivered = store.poll_device_flow(&dc3, now + 105).unwrap();
        assert_eq!(delivered.node.id, node.id);
        assert!(delivered.sync_token.starts_with("sg_sync_"));

        // Replay must fail with DeviceFlowConsumed.
        assert!(matches!(
            store.poll_device_flow(&dc3, now + 106),
            Err(StoreError::DeviceFlowConsumed)
        ));

        // Sync token authenticates cleanly.
        let authed = store
            .authenticate_node_sync_token(&delivered.sync_token, now + 110)
            .unwrap();
        assert_eq!(authed.node.id, node.id);
        let rotate =
            crate::link::LinkChange::prepare(&store, &mk, "hub-default", &node.id, 1, false)
                .unwrap();
        rotate.preview(&store, now + 111, || Ok(())).unwrap();
        store
            .authenticate_node_sync_token(&delivered.sync_token, now + 112)
            .unwrap();
        store
            .record_verified_activation(|s| rotate.apply(s, "op-admin", now + 113))
            .unwrap();
        assert!(matches!(
            store.authenticate_node_sync_token(&delivered.sync_token, now + 114),
            Err(StoreError::TokenRevoked)
        ));
        let current = store.get_node_with_secret(&node.id).unwrap();
        assert_eq!(current.node.psk_version, 2);
        assert_ne!(current.psk_ciphertext, authed.psk_ciphertext);
        assert!(
            store
                .record_verified_activation(|s| rotate.apply(s, "op-admin", now + 115))
                .is_err()
        );
        store
            .set_metadata(&format!("guard-source/{}", node.id), "reserved", now + 116)
            .unwrap();
        store.delete_node(&node.id, 300, now + 117).unwrap();
        let deadline: i64 = store
            .conn
            .query_row(
                "SELECT release_after FROM ip_quarantine WHERE peer_id=3",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(deadline, i64::MAX);
    }

    #[test]
    fn device_flow_rejects_underlay_conflict_with_mgmt_subnet() {
        let (mut store, _mk) = setup_store();
        let err = store
            .start_device_flow(
                NewDeviceFlowRequest {
                    hub_id: "hub-default".to_owned(),
                    requested_name: "conflict-node".to_owned(),
                    display_name: None,
                    node_type: NodeType::GeneralHost,
                    source_ip: "198.51.100.1".to_owned(),
                    lan_group_id: None,
                    requested_exports: vec![],
                    underlay_subnets: vec!["10.70.0.0/24".to_owned()],
                    device_pubkey_hex: None,
                    ttl_secs: Some(300),
                },
                1_700_000_100,
            )
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));
    }

    #[test]
    fn preauth_token_enforces_scope_max_uses_expiry_and_revocation() {
        let (mut store, mk) = setup_store();
        let now = 1_700_000_100;

        let (tok, raw) = store
            .create_enrollment_token(
                NewEnrollmentToken {
                    hub_id: "hub-default".to_owned(),
                    node_type: NodeType::EdgeNode,
                    lan_group_id: None,
                    description: "edge batch".to_owned(),
                    max_uses: 2,
                    ttl_secs: Some(3600),
                    created_by: "op-admin".to_owned(),
                },
                now,
            )
            .unwrap();
        assert!(raw.starts_with("sg_enroll_"));
        assert_eq!(tok.used_count, 0);

        // Wrong node_type scope must fail without consuming a use.
        let scope_err = store
            .enroll_with_preauth_token(
                &mk,
                PreAuthEnrollRequest {
                    raw_token: raw.clone(),
                    name: "wrong-type".to_owned(),
                    display_name: None,
                    node_type: Some(NodeType::GeneralHost),
                    lan_group_id: None,
                    exports: vec![],
                    underlay_subnets: vec![],
                    mtu: None,
                    device_pubkey_hex: None,
                },
                now + 5,
            )
            .unwrap_err();
        assert!(matches!(scope_err, StoreError::TokenScopeMismatch(_)));
        assert_eq!(store.get_enrollment_token(&tok.id).unwrap().used_count, 0);

        // Use #1 succeeds.
        let r1 = store
            .enroll_with_preauth_token(
                &mk,
                PreAuthEnrollRequest {
                    raw_token: raw.clone(),
                    name: "edge-1".to_owned(),
                    display_name: None,
                    node_type: Some(NodeType::EdgeNode),
                    lan_group_id: None,
                    exports: vec!["192.168.11.0/24".to_owned()],
                    underlay_subnets: vec!["172.16.5.0/24".to_owned()],
                    mtu: None,
                    device_pubkey_hex: None,
                },
                now + 10,
            )
            .unwrap();
        assert_eq!(r1.node.name, "edge-1");
        assert_eq!(store.get_enrollment_token(&tok.id).unwrap().used_count, 1);

        // Use #2 succeeds -> token now exhausted.
        let r2 = store
            .enroll_with_preauth_token(
                &mk,
                PreAuthEnrollRequest {
                    raw_token: raw.clone(),
                    name: "edge-2".to_owned(),
                    display_name: None,
                    node_type: None,
                    lan_group_id: None,
                    exports: vec![],
                    underlay_subnets: vec![],
                    mtu: None,
                    device_pubkey_hex: None,
                },
                now + 20,
            )
            .unwrap();
        assert_eq!(r2.node.name, "edge-2");
        assert_eq!(store.get_enrollment_token(&tok.id).unwrap().used_count, 2);

        // Use #3 must fail with TokenExhausted.
        let exh = store
            .enroll_with_preauth_token(
                &mk,
                PreAuthEnrollRequest {
                    raw_token: raw.clone(),
                    name: "edge-3".to_owned(),
                    display_name: None,
                    node_type: None,
                    lan_group_id: None,
                    exports: vec![],
                    underlay_subnets: vec![],
                    mtu: None,
                    device_pubkey_hex: None,
                },
                now + 30,
            )
            .unwrap_err();
        assert!(matches!(exh, StoreError::TokenExhausted));

        // Revoked token must fail with TokenRevoked.
        let (tok2, raw2) = store
            .create_enrollment_token(
                NewEnrollmentToken {
                    hub_id: "hub-default".to_owned(),
                    node_type: NodeType::GeneralHost,
                    lan_group_id: None,
                    description: "revokable".to_owned(),
                    max_uses: 5,
                    ttl_secs: Some(3600),
                    created_by: "op-admin".to_owned(),
                },
                now,
            )
            .unwrap();
        store.revoke_enrollment_token(&tok2.id, now + 50).unwrap();
        let rev_err = store
            .enroll_with_preauth_token(
                &mk,
                PreAuthEnrollRequest {
                    raw_token: raw2,
                    name: "after-revoke".to_owned(),
                    display_name: None,
                    node_type: None,
                    lan_group_id: None,
                    exports: vec![],
                    underlay_subnets: vec![],
                    mtu: None,
                    device_pubkey_hex: None,
                },
                now + 60,
            )
            .unwrap_err();
        assert!(matches!(rev_err, StoreError::TokenRevoked));
    }
}

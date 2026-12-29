//! Atomic Hub `config.json` compilation, `--check` validation, atomic swap,
//! supervised restart, `status --json` verification, and automatic rollback.

use crate::config::HubConfig;
use crate::uds::SubnetraStatus;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subgrid_control::{ApplyError, Supervisor};
use subgrid_core::crypto::{MasterKey, decrypt_psk, encode_hex};
use subgrid_core::{Ipv4Cidr, SubnetraPeerConfig, build_hub_config, validate_exports};
use subgrid_store::{Store, StoreError, link::LinkChange};

const CHECK_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct CompiledHubConfig {
    pub hub_id: String,
    pub hub_role: String,
    pub peer_count: usize,
    pub config_json: String,
    pub config_sha256: String,
    pub policy_json: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReloadOutcome {
    pub hub_id: String,
    pub revision: i64,
    pub hub_role: String,
    pub peer_count: usize,
    pub config_sha256: String,
    pub snapshot_id: String,
    pub status: SubnetraStatus,
}

#[derive(Debug)]
pub enum ReloadError {
    StaleReview,
    CompileFailed(String),
    IoFailed(String),
    CheckFailed(String),
    ReloadRolledBack { reason: String, rollback_ok: bool },
}

impl fmt::Display for ReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleReview => write!(f, "Hub configuration changed after review"),
            Self::CompileFailed(msg) => write!(f, "config compilation failed: {msg}"),
            Self::IoFailed(msg) => write!(f, "config filesystem operation failed: {msg}"),
            Self::CheckFailed(msg) => {
                write!(f, "validator --check rejected candidate config: {msg}")
            }
            Self::ReloadRolledBack {
                reason,
                rollback_ok,
            } => write!(
                f,
                "live reload failed ({reason}); automatic rollback {}",
                if *rollback_ok {
                    "succeeded"
                } else {
                    "could not be verified"
                }
            ),
        }
    }
}

impl std::error::Error for ReloadError {}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    encode_hex(&hasher.finalize())
}

/// Compiles the full Subnetra Hub `config.json` from SQLite state and envelope-encrypted PSKs.
pub fn compile_hub_config(
    store: &Store,
    master_key: &MasterKey,
    hub_id: &str,
) -> Result<CompiledHubConfig, String> {
    let hub = store
        .get_hub(hub_id)
        .map_err(|e| format!("failed to load hub '{hub_id}': {e}"))?;
    let virtual_subnet = Ipv4Cidr::parse_rfc1918(&hub.management_subnet)
        .map_err(|e| format!("invalid hub management_subnet: {e}"))?;

    let active_nodes = store
        .list_active_nodes_with_secrets(hub_id)
        .map_err(|e| format!("failed to list active nodes: {e}"))?;

    let mut exports_by_node: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut active_node_ids: BTreeSet<String> = BTreeSet::new();
    let mut policy_peers = Vec::with_capacity(active_nodes.len());

    for item in &active_nodes {
        active_node_ids.insert(item.node.id.clone());
        if !item.node.exports.is_empty() {
            exports_by_node.insert(item.node.id.clone(), item.node.exports.clone());
        }
        policy_peers.push(json!({
            "node_id": item.node.id,
            "peer_id": item.node.peer_id,
            "name": item.node.name,
            "node_type": item.node.node_type.as_str(),
            "overlay_ip": item.node.overlay_ip,
            "exports": item.node.exports,
            "config_version": item.node.config_version,
        }));
    }

    let validated_exports = validate_exports(virtual_subnet, &[], &exports_by_node)
        .map_err(|e| format!("export validation failed: {e}"))?;

    let mut peers = Vec::with_capacity(active_nodes.len());
    for item in &active_nodes {
        let psk = decrypt_psk(
            master_key,
            hub_id,
            item.node.peer_id,
            item.node.psk_version,
            &item.psk_ciphertext,
        )
        .map_err(|e| {
            format!(
                "failed to decrypt PSK for node '{}' (peer_id={}): {e}",
                item.node.name, item.node.peer_id
            )
        })?;
        let lan_sources = validated_exports.get(&item.node.id).and_then(|list| {
            if list.is_empty() {
                None
            } else {
                Some(list.iter().map(ToString::to_string).collect::<Vec<_>>())
            }
        });
        peers.push(SubnetraPeerConfig {
            id: item.node.peer_id,
            name: item.node.name.clone(),
            // Receive-first hubs learn the endpoint from the authenticated spoke.
            endpoint: None,
            allowed_src: item.node.overlay_ip.clone(),
            lan_sources,
            psk,
        });
    }

    let groups = store
        .list_lan_groups(Some(hub_id))
        .map_err(|e| format!("failed to load lan_groups: {e}"))?;
    let mut compiled_groups: Vec<Vec<u32>> = Vec::new();
    let mut policy_groups = Vec::new();
    for g in groups {
        let mut active_pids: Vec<u32> = Vec::new();
        for (nid, pid) in g.member_node_ids.iter().zip(g.member_peer_ids.iter()) {
            if active_node_ids.contains(nid) {
                active_pids.push(*pid);
            }
        }
        if active_pids.len() >= 2 {
            policy_groups.push(json!({
                "id": g.id,
                "name": g.name,
                "peer_ids": active_pids,
            }));
            compiled_groups.push(active_pids);
        }
    }

    let lan_groups_opt = if compiled_groups.is_empty() {
        None
    } else {
        Some(compiled_groups)
    };

    let mut hub_cfg = build_hub_config(
        virtual_subnet,
        hub.listen_port,
        1436,
        hub.obfuscate,
        peers,
        lan_groups_opt,
    )
    .map_err(|e| e.to_string())?;

    hub_cfg.local_id = hub.local_id;
    let hub_role = hub_cfg.role.clone();
    let config_json = serde_json::to_string_pretty(&hub_cfg)
        .map_err(|e| format!("failed to serialize hub config: {e}"))?;
    let config_sha256 = sha256_hex(config_json.as_bytes());
    let policy_json = serde_json::to_string(&json!({
        "hub_id": hub.id,
        "hub_role": hub_role,
        "local_id": hub.local_id,
        "listen_port": hub.listen_port,
        "management_subnet": hub.management_subnet,
        "peers": policy_peers,
        "lan_groups": policy_groups,
    }))
    .map_err(|e| format!("failed to serialize policy snapshot: {e}"))?;

    Ok(CompiledHubConfig {
        hub_id: hub.id,
        hub_role,
        peer_count: active_nodes.len(),
        config_json,
        config_sha256,
        policy_json,
    })
}

/// Only identifiers and categories may leave this boundary. Both inputs contain keys.
#[derive(Clone, Debug, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ReviewBinding {
    revision: i64,
    source: Option<String>,
    candidate: String,
}

fn source(path: &str) -> Result<Option<Vec<u8>>, ReloadError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(ReloadError::IoFailed(
            "cannot read installed Hub configuration".into(),
        )),
    }
}

fn binding(revision: i64, bytes: Option<&[u8]>, candidate: &CompiledHubConfig) -> ReviewBinding {
    ReviewBinding {
        revision,
        source: bytes.map(sha256_hex),
        candidate: candidate.config_sha256.clone(),
    }
}

fn indexed_peers(config: &serde_json::Value) -> Option<BTreeMap<u64, &serde_json::Value>> {
    let peers = config.get("peers")?.as_array()?;
    let mut map = BTreeMap::new();
    for peer in peers {
        if map.insert(peer.get("id")?.as_u64()?, peer).is_some() {
            return None;
        }
    }
    Some(map)
}

pub fn preview(
    cfg: &HubConfig,
    revision: i64,
    candidate: &CompiledHubConfig,
) -> Result<(ReviewBinding, serde_json::Value), ReloadError> {
    let bytes = source(&cfg.config_path)?;
    let guard = binding(revision, bytes.as_deref(), candidate);
    let invalid = || ReloadError::CompileFailed("cannot compare Hub configuration".into());
    let mut installed: serde_json::Value = match &bytes {
        Some(raw) => serde_json::from_slice(raw).map_err(|_| invalid())?,
        None => json!({"peers":[]}),
    };
    let mut next: serde_json::Value =
        serde_json::from_str(&candidate.config_json).map_err(|_| invalid())?;
    let old = indexed_peers(&installed).ok_or_else(invalid)?;
    let new = indexed_peers(&next).ok_or_else(invalid)?;
    let mut changes = Vec::new();
    for id in old
        .keys()
        .chain(new.keys())
        .copied()
        .collect::<BTreeSet<_>>()
    {
        let (kind, peer) = match (old.get(&id), new.get(&id)) {
            (None, Some(p)) => ("add", p),
            (Some(p), None) => ("remove", p),
            (Some(a), Some(b)) if a != b => ("update", b),
            _ => continue,
        };
        changes.push(json!({"kind":kind,"id":id,"name":peer.get("name").and_then(|s| s.as_str()).unwrap_or("")}));
    }
    let (before, after) = (old.len(), new.len());
    let groups_changed = installed.get("lan_groups") != next.get("lan_groups");
    let different = installed != next;
    for doc in [&mut installed, &mut next] {
        let obj = doc.as_object_mut().ok_or_else(invalid)?;
        obj.remove("peers");
        obj.remove("lan_groups");
    }
    Ok((
        guard,
        json!({
            "revision":revision, "initial":bytes.is_none(), "different":different,
            "before":before, "after":after, "changes":changes,
            "groups_changed":groups_changed,
            "settings_changed":installed!=next,
        }),
    ))
}

pub enum Activation {
    Direct,
    Reviewed(ReviewBinding),
    Link(LinkChange, i64),
}

/// Keep the supervisor lock until live verification and revision recording finish.
pub async fn execute_atomic_reload(
    hub_cfg: &HubConfig,
    store_arc: &Arc<Mutex<Store>>,
    master_key: &MasterKey,
    actor_id: &str,
    now: i64,
) -> Result<ReloadOutcome, ReloadError> {
    activate(
        hub_cfg,
        store_arc,
        master_key,
        actor_id,
        now,
        Activation::Direct,
    )
    .await
}

pub async fn activate(
    hub_cfg: &HubConfig,
    store_arc: &Arc<Mutex<Store>>,
    master_key: &MasterKey,
    actor_id: &str,
    now: i64,
    change: Activation,
) -> Result<ReloadOutcome, ReloadError> {
    // A disconnected HTTP client must not cancel a swap between publication and recovery.
    let hub = hub_cfg.clone();
    let store = store_arc.clone();
    let key = master_key.clone();
    let actor = actor_id.to_owned();
    tokio::spawn(async move { apply_hub(&hub, &store, &key, &actor, now, change).await })
        .await
        .map_err(|e| ReloadError::IoFailed(format!("activation task: {e}")))?
}

async fn apply_hub(
    hub_cfg: &HubConfig,
    store_arc: &Arc<Mutex<Store>>,
    master_key: &MasterKey,
    actor_id: &str,
    now: i64,
    change: Activation,
) -> Result<ReloadOutcome, ReloadError> {
    let supervisor = Supervisor {
        config: Path::new(&hub_cfg.config_path),
        socket: Path::new(&hub_cfg.uds_socket),
        validator: Path::new(&hub_cfg.subnetrad_bin),
        helper: Path::new(&hub_cfg.supervisor),
        timeout: CHECK_TIMEOUT,
    };
    let _lock = supervisor.lock().map_err(ReloadError::IoFailed)?;
    let (compiled, prev_revision) = {
        let store = store_arc.lock().expect("store lock");
        let hub = store
            .get_hub(&hub_cfg.id)
            .map_err(|e| ReloadError::CompileFailed(e.to_string()))?;
        let compile = || compile_hub_config(&store, master_key, &hub_cfg.id);
        let compiled = if let Activation::Link(link, rev) = &change {
            if *rev != hub.config_revision {
                return Err(ReloadError::CompileFailed("stale Hub revision".into()));
            }
            // Avoid coupling a key ceremony to unrelated pending changes.
            let base = compile().map_err(ReloadError::CompileFailed)?;
            if std::fs::read(supervisor.config).ok().as_deref() != Some(base.config_json.as_bytes())
            {
                return Err(ReloadError::CompileFailed(
                    "publish outstanding Hub changes first".into(),
                ));
            }
            link.preview(&store, now, compile)
        } else {
            compile()
        }
        .map_err(ReloadError::CompileFailed)?;
        if let Activation::Reviewed(expected) = &change {
            let bytes = source(&hub_cfg.config_path)?;
            if &binding(hub.config_revision, bytes.as_deref(), &compiled) != expected {
                return Err(ReloadError::StaleReview);
            }
        }
        (compiled, hub.config_revision)
    };

    let next_revision = prev_revision + 1;
    let live_verify = supervisor
        .apply_with_history(
            compiled.config_json.as_bytes(),
            !matches!(change, Activation::Link(..)),
            || {
                let store = store_arc.lock().expect("store lock");
                store
                    .record_verified_activation(|store| {
                        if let Activation::Link(link, _) = &change {
                            link.apply(store, actor_id, now)?;
                        }
                        let desired = compile_hub_config(store, master_key, &hub_cfg.id)
                            .map_err(StoreError::InvalidInput)?;
                        if desired.config_sha256 != compiled.config_sha256
                            || desired.policy_json != compiled.policy_json
                            || store.get_hub(&hub_cfg.id)?.config_revision != prev_revision
                        {
                            return Err(StoreError::Conflict(
                                "hub changed during activation".into(),
                            ));
                        }
                        store.set_hub_config_revision(&hub_cfg.id, next_revision)?;
                        store.mark_active_nodes_applied(&hub_cfg.id)?;
                        let snap = store.record_reload_snapshot(
                            &hub_cfg.id,
                            next_revision,
                            &compiled.hub_role,
                            compiled.peer_count,
                            &compiled.config_sha256,
                            &compiled.policy_json,
                            "applied",
                            "",
                            actor_id,
                            now,
                        )?;
                        store.record_audit(
                            actor_id,
                            "hub.reload",
                            "hub",
                            &hub_cfg.id,
                            "ok",
                            &format!(
                                "rev={next_revision} role={} peers={} sha256={}",
                                compiled.hub_role,
                                compiled.peer_count,
                                &compiled.config_sha256[..12]
                            ),
                            now,
                        )?;
                        Ok(snap)
                    })
                    .map_err(|e| e.to_string())
            },
        )
        .await;
    match live_verify {
        Err(ApplyError::Io(reason)) => Err(ReloadError::IoFailed(reason)),
        Err(ApplyError::Check(reason)) => {
            let store = store_arc.lock().expect("store lock");
            let _ = store.record_reload_snapshot(
                &hub_cfg.id,
                prev_revision,
                &compiled.hub_role,
                compiled.peer_count,
                &compiled.config_sha256,
                &compiled.policy_json,
                "failed",
                &reason,
                actor_id,
                now,
            );
            let _ = store.record_audit(
                actor_id,
                "hub.reload",
                "hub",
                &hub_cfg.id,
                "failed",
                &format!("--check failed before swap: {reason}"),
                now,
            );
            Err(ReloadError::CheckFailed(reason))
        }

        Ok((status, snap)) => Ok(ReloadOutcome {
            hub_id: compiled.hub_id,
            revision: next_revision,
            hub_role: compiled.hub_role,
            peer_count: compiled.peer_count,
            config_sha256: compiled.config_sha256,
            snapshot_id: snap.id,
            status,
        }),
        Err(ApplyError::Activation {
            reason,
            rollback_ok,
        }) => {
            let store = store_arc.lock().expect("store lock");

            let _ = store.record_reload_snapshot(
                &hub_cfg.id,
                prev_revision,
                &compiled.hub_role,
                compiled.peer_count,
                &compiled.config_sha256,
                &compiled.policy_json,
                if rollback_ok { "rolled_back" } else { "failed" },
                &format!("{reason} (rollback_ok={rollback_ok})"),
                actor_id,
                now,
            );
            let _ = store.record_audit(
                actor_id,
                "hub.reload_rollback",
                "hub",
                &hub_cfg.id,
                "failed",
                &format!("recovery for rev={prev_revision}: {reason} (rollback_ok={rollback_ok})"),
                now,
            );

            Err(ReloadError::ReloadRolledBack {
                reason,
                rollback_ok,
            })
        }
    }
}

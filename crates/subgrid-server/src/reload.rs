//! Atomic Hub `config.json` compilation, `--check` validation, atomic swap,
//! UDS live reload, `status --json` verification, and automatic rollback.

use crate::config::HubConfig;
use crate::uds::{self, SubnetraStatus};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subgrid_core::crypto::{MasterKey, decrypt_psk, encode_hex};
use subgrid_core::{Ipv4Cidr, SubnetraPeerConfig, build_hub_config, validate_exports};
use subgrid_store::Store;

const CHECK_TIMEOUT: Duration = Duration::from_secs(15);
const UDS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct CompiledHubConfig {
    pub hub_id: String,
    pub local_id: u16,
    pub listen_port: u16,
    pub hub_role: String,
    pub peer_count: usize,
    pub expected_peer_ids: BTreeSet<u32>,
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
    CompileFailed(String),
    IoFailed(String),
    CheckFailed(String),
    ReloadRolledBack { reason: String, rollback_ok: bool },
}

impl fmt::Display for ReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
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
                    "restored file but UDS reload failed"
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

fn write_file_0600_fsync(path: &Path, contents: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    file.write_all(contents)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed to fsync {}: {e}", path.display()))?;
    Ok(())
}

fn fsync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

fn sibling_path(base: &Path, suffix: &str) -> PathBuf {
    let mut name = base
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config.json".to_owned());
    name.push_str(suffix);
    base.with_file_name(name)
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
    let mut expected_peer_ids: BTreeSet<u32> = BTreeSet::new();
    let mut policy_peers = Vec::with_capacity(active_nodes.len());

    for item in &active_nodes {
        active_node_ids.insert(item.node.id.clone());
        expected_peer_ids.insert(u32::from(item.node.peer_id));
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
        let octet = (item.node.peer_id % 253) + 2;
        peers.push(SubnetraPeerConfig {
            id: item.node.peer_id,
            name: item.node.name.clone(),
            // Compatible with both subnetrad v0.9.0 (requires endpoint) and newer
            // receive-first builds; hub learns the real NAT endpoint on first packet.
            endpoint: Some(format!("203.0.113.{octet}:{}", hub.listen_port)),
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

    let hub_cfg = build_hub_config(
        virtual_subnet,
        hub.listen_port,
        1436,
        hub.obfuscate,
        peers,
        lan_groups_opt,
    )
    .map_err(|e| e.to_string())?;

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
        local_id: hub.local_id,
        listen_port: hub.listen_port,
        hub_role,
        peer_count: active_nodes.len(),
        expected_peer_ids,
        config_json,
        config_sha256,
        policy_json,
    })
}

async fn run_check_validator(bin: &str, candidate_path: &Path) -> Result<(), String> {
    let fut = tokio::process::Command::new(bin)
        .arg("--check")
        .arg("--config")
        .arg(candidate_path)
        .output();
    let output = tokio::time::timeout(CHECK_TIMEOUT, fut)
        .await
        .map_err(|_| format!("validator '{bin} --check' timed out"))?
        .map_err(|e| format!("failed to spawn validator '{bin}': {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exited with status {}", output.status)
        };
        return Err(detail);
    }
    Ok(())
}

fn verify_live_status(compiled: &CompiledHubConfig, status: &SubnetraStatus) -> Result<(), String> {
    if status.local_id != u32::from(compiled.local_id) {
        return Err(format!(
            "status local_id mismatch: expected {}, got {}",
            compiled.local_id, status.local_id
        ));
    }
    if status.listen_port != compiled.listen_port {
        return Err(format!(
            "status listen_port mismatch: expected {}, got {}",
            compiled.listen_port, status.listen_port
        ));
    }
    let observed: BTreeSet<u32> = status.peers.iter().map(|p| p.id).collect();
    for expected in &compiled.expected_peer_ids {
        if !observed.contains(expected) {
            return Err(format!(
                "expected active peer_id {expected} missing from live status --json"
            ));
        }
    }
    Ok(())
}

/// Executes the full atomic Hub config reload pipeline:
/// compile -> snapshot previous -> write temp 0600+fsync -> `--check` -> atomic rename ->
/// UDS `reload` -> UDS `status --json` verify -> (on failure: restore previous + UDS reload).
pub async fn execute_atomic_reload(
    hub_cfg: &HubConfig,
    store_arc: &Arc<Mutex<Store>>,
    master_key: &MasterKey,
    actor_id: &str,
    now: i64,
) -> Result<ReloadOutcome, ReloadError> {
    let (compiled, prev_revision) = {
        let store = store_arc.lock().expect("store lock");
        let hub = store
            .get_hub(&hub_cfg.id)
            .map_err(|e| ReloadError::CompileFailed(e.to_string()))?;
        let compiled = compile_hub_config(&store, master_key, &hub_cfg.id)
            .map_err(ReloadError::CompileFailed)?;
        (compiled, hub.config_revision)
    };

    let live_path = PathBuf::from(&hub_cfg.config_path);
    if let Some(parent) = live_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| ReloadError::IoFailed(format!("mkdir {}: {e}", parent.display())))?;
    }

    // 1. Snapshot previous live config on disk if present.
    let prev_path = sibling_path(&live_path, ".prev");
    let had_previous = if live_path.exists() {
        let existing_bytes = fs::read(&live_path)
            .map_err(|e| ReloadError::IoFailed(format!("read {}: {e}", live_path.display())))?;
        write_file_0600_fsync(&prev_path, &existing_bytes).map_err(ReloadError::IoFailed)?;
        true
    } else {
        false
    };

    // 2. Write candidate config to sibling temp file (mode 0600 + fsync).
    let mut rand_bytes = [0u8; 8];
    OsRng.fill_bytes(&mut rand_bytes);
    let tmp_path = sibling_path(&live_path, &format!(".tmp.{}", encode_hex(&rand_bytes)));
    write_file_0600_fsync(&tmp_path, compiled.config_json.as_bytes())
        .map_err(ReloadError::IoFailed)?;

    // 3. Validate candidate with --check before touching live config.
    if let Err(reason) = run_check_validator(&hub_cfg.subnetrad_bin, &tmp_path).await {
        let _ = fs::remove_file(&tmp_path);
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
        return Err(ReloadError::CheckFailed(reason));
    }

    // 4. Atomic swap onto live config path.
    if let Err(e) = fs::rename(&tmp_path, &live_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ReloadError::IoFailed(format!(
            "atomic rename to {} failed: {e}",
            live_path.display()
        )));
    }
    fsync_parent_dir(&live_path);

    // 5. Trigger UDS reload & verify status --json.
    let socket_path = Path::new(&hub_cfg.uds_socket);
    let live_verify = async {
        uds::uds_reload(socket_path, UDS_TIMEOUT).await?;
        let status = uds::uds_status(socket_path, UDS_TIMEOUT).await?;
        verify_live_status(&compiled, &status)?;
        Ok::<SubnetraStatus, String>(status)
    }
    .await;

    match live_verify {
        Ok(status) => {
            let next_revision = prev_revision + 1;
            let store = store_arc.lock().expect("store lock");
            let _ = store.set_hub_config_revision(&hub_cfg.id, next_revision);
            let _ = store.mark_active_nodes_applied(&hub_cfg.id);
            let snap = store
                .record_reload_snapshot(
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
                )
                .map_err(|e| ReloadError::IoFailed(e.to_string()))?;
            let _ = store.record_audit(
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
            );
            Ok(ReloadOutcome {
                hub_id: compiled.hub_id,
                revision: next_revision,
                hub_role: compiled.hub_role,
                peer_count: compiled.peer_count,
                config_sha256: compiled.config_sha256,
                snapshot_id: snap.id,
                status,
            })
        }
        Err(reason) => {
            // 6. Automatic rollback to previous known-good config & policy snapshot.
            let restore_file_ok = if had_previous {
                match fs::read(&prev_path) {
                    Ok(prev_bytes) => {
                        let rb_tmp = sibling_path(&live_path, ".rollback.tmp");
                        if write_file_0600_fsync(&rb_tmp, &prev_bytes).is_ok()
                            && fs::rename(&rb_tmp, &live_path).is_ok()
                        {
                            fsync_parent_dir(&live_path);
                            true
                        } else {
                            let _ = fs::remove_file(&rb_tmp);
                            false
                        }
                    }
                    Err(_) => false,
                }
            } else {
                let _ = fs::remove_file(&live_path);
                fsync_parent_dir(&live_path);
                true
            };

            let rollback_uds_ok = if restore_file_ok {
                uds::uds_reload(socket_path, UDS_TIMEOUT).await.is_ok()
            } else {
                false
            };
            let rollback_ok = restore_file_ok && rollback_uds_ok;

            let store = store_arc.lock().expect("store lock");
            let _ = store.set_hub_config_revision(&hub_cfg.id, prev_revision);
            let _ = store.record_reload_snapshot(
                &hub_cfg.id,
                prev_revision,
                &compiled.hub_role,
                compiled.peer_count,
                &compiled.config_sha256,
                &compiled.policy_json,
                "rolled_back",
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
                &format!(
                    "rolled back to rev={prev_revision}: {reason} (rollback_ok={rollback_ok})"
                ),
                now,
            );

            Err(ReloadError::ReloadRolledBack {
                reason,
                rollback_ok,
            })
        }
    }
}

//! M5 HA Pattern A/B epoch fencing, remote Hub cluster sync envelopes, and
//! Ed25519-signed SQLite backup manifests.

use crate::signing::{HubSigningKey, HubVerifyingKey, hash_config_canonical};
use crate::{CoreError, SubnetraNodeConfig};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const HUB_CLUSTER_SYNC_SCHEMA_VERSION: u32 = 1;
pub const BACKUP_MANIFEST_VERSION: u32 = 1;

const CLUSTER_SYNC_DOMAIN_SEP: &[u8] = b"subgrid:hub-cluster-sync:v1\0";
const BACKUP_MANIFEST_DOMAIN_SEP: &[u8] = b"subgrid:backup-manifest:v1\0";

/// Remote Hub cluster role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterRole {
    Primary,
    Standby,
    Shard,
}

impl ClusterRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Standby => "standby",
            Self::Shard => "shard",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "primary" => Some(Self::Primary),
            "standby" => Some(Self::Standby),
            "shard" => Some(Self::Shard),
            _ => None,
        }
    }
}

impl fmt::Display for ClusterRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// High-Availability deployment pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaPattern {
    /// Active-standby failover guarded by a monotonic fencing epoch.
    PatternA,
    /// Active-active sharded hubs with independent non-overlapping shards.
    PatternB,
}

impl HaPattern {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PatternA => "pattern_a",
            Self::PatternB => "pattern_b",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pattern_a" | "patterna" | "a" => Some(Self::PatternA),
            "pattern_b" | "patternb" | "b" => Some(Self::PatternB),
            _ => None,
        }
    }
}

impl fmt::Display for HaPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of validating an incoming cluster sync epoch and config revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochDecision {
    /// Higher epoch or higher revision within the current epoch: apply update.
    Apply,
    /// Identical `(epoch, revision)`: idempotent no-op.
    NoOp,
}

/// Monotonic fencing validator for HA Pattern A/B split-brain prevention.
pub struct EpochGuard;

impl EpochGuard {
    /// Validate an incoming `(incoming_epoch, incoming_revision)` against the
    /// hub agent's locally persisted `(local_epoch, local_revision)`.
    ///
    /// - Rejects `incoming_epoch < 1` or `incoming_revision < 0`.
    /// - Rejects stale epochs (`incoming_epoch < local_epoch`).
    /// - Rejects split-brain regressions within the same epoch
    ///   (`incoming_epoch == local_epoch && incoming_revision < local_revision`).
    /// - Returns `EpochDecision::NoOp` when both match exactly.
    /// - Returns `EpochDecision::Apply` when advancing to a higher epoch or
    ///   higher revision within the same epoch.
    pub fn validate_incoming_epoch(
        local_epoch: i64,
        local_revision: i64,
        incoming_epoch: i64,
        incoming_revision: i64,
    ) -> Result<EpochDecision, CoreError> {
        if incoming_epoch < 1 {
            return Err(CoreError::Validation(format!(
                "incoming cluster epoch must be >= 1, got {incoming_epoch}"
            )));
        }
        if incoming_revision < 0 {
            return Err(CoreError::Validation(format!(
                "incoming config revision must be >= 0, got {incoming_revision}"
            )));
        }
        if incoming_epoch < local_epoch {
            return Err(CoreError::Validation(format!(
                "stale cluster epoch rejected: incoming {incoming_epoch} < local {local_epoch}"
            )));
        }
        if incoming_epoch == local_epoch && incoming_revision < local_revision {
            return Err(CoreError::Validation(format!(
                "split-brain revision regression rejected in epoch {incoming_epoch}: incoming revision {incoming_revision} < local {local_revision}"
            )));
        }
        if incoming_epoch == local_epoch && incoming_revision == local_revision {
            return Ok(EpochDecision::NoOp);
        }
        Ok(EpochDecision::Apply)
    }
}

/// Normalize and validate a SHA-256 certificate fingerprint (64 hex chars).
/// Accepts optional `sha256:` prefix and `:` separators.
pub fn normalize_cert_fingerprint(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    let without_prefix = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    let cleaned: String = without_prefix
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::Validation(
            "client certificate fingerprint must be a 64-character SHA-256 hex digest".to_owned(),
        ));
    }
    Ok(cleaned)
}

#[derive(Clone, Debug)]
pub struct HubClusterSyncInput {
    pub hub_id: String,
    pub cluster_role: ClusterRole,
    pub ha_pattern: HaPattern,
    pub epoch: i64,
    pub config_revision: i64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub config: SubnetraNodeConfig,
}

/// Domain-separated Ed25519-signed Hub cluster sync envelope (v1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubClusterSyncEnvelope {
    pub schema_version: u32,
    pub hub_id: String,
    pub cluster_role: ClusterRole,
    pub ha_pattern: HaPattern,
    pub epoch: i64,
    pub config_revision: i64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub key_id: String,
    pub public_key: String,
    pub config_sha256: String,
    pub config: SubnetraNodeConfig,
    pub signature: String,
}

impl HubClusterSyncEnvelope {
    pub fn sign(
        signing_key: &HubSigningKey,
        input: HubClusterSyncInput,
    ) -> Result<Self, CoreError> {
        if input.hub_id.trim().is_empty() {
            return Err(CoreError::Validation("hub_id must be non-empty".to_owned()));
        }
        if input.epoch < 1 {
            return Err(CoreError::Validation(
                "cluster epoch must be >= 1".to_owned(),
            ));
        }
        if input.config_revision < 0 {
            return Err(CoreError::Validation(
                "config_revision must be >= 0".to_owned(),
            ));
        }
        if input.expires_at < input.issued_at {
            return Err(CoreError::Validation(
                "cluster sync envelope expires_at must be >= issued_at".to_owned(),
            ));
        }
        let config_sha256 = hash_config_canonical(&input.config)?;
        let mut env = Self {
            schema_version: HUB_CLUSTER_SYNC_SCHEMA_VERSION,
            hub_id: input.hub_id,
            cluster_role: input.cluster_role,
            ha_pattern: input.ha_pattern,
            epoch: input.epoch,
            config_revision: input.config_revision,
            issued_at: input.issued_at,
            expires_at: input.expires_at,
            key_id: signing_key.key_id(),
            public_key: signing_key.public_key_hex(),
            config_sha256,
            config: input.config,
            signature: String::new(),
        };
        let payload = canonical_cluster_sync_bytes(&env);
        env.signature = signing_key.sign_raw_bytes(&payload);
        Ok(env)
    }

    pub fn verify(
        &self,
        verifying_key: &HubVerifyingKey,
        now_unix: Option<i64>,
    ) -> Result<(), CoreError> {
        if self.schema_version != HUB_CLUSTER_SYNC_SCHEMA_VERSION {
            return Err(CoreError::Crypto(format!(
                "unsupported hub cluster sync schema version: {}",
                self.schema_version
            )));
        }
        if self.public_key != verifying_key.to_hex() {
            return Err(CoreError::Crypto(
                "cluster sync envelope public_key does not match pinned key".to_owned(),
            ));
        }
        if self.key_id != verifying_key.key_id() {
            return Err(CoreError::Crypto(
                "cluster sync envelope key_id does not match pinned key".to_owned(),
            ));
        }
        if let Some(now) = now_unix
            && now > self.expires_at
        {
            return Err(CoreError::Crypto(
                "cluster sync envelope has expired".to_owned(),
            ));
        }
        let recomputed = hash_config_canonical(&self.config)?;
        if recomputed != self.config_sha256 {
            return Err(CoreError::Crypto(
                "cluster sync envelope config_sha256 mismatch (tampered config)".to_owned(),
            ));
        }
        let payload = canonical_cluster_sync_bytes(self);
        verifying_key.verify_raw_bytes(&payload, &self.signature)
    }
}

#[derive(Clone, Debug)]
pub struct BackupManifestInput {
    pub schema_version: i64,
    pub hub_id: String,
    pub cluster_epoch: i64,
    pub config_revision: i64,
    pub db_sha256: String,
    pub db_size_bytes: u64,
    pub created_at: i64,
}

/// Ed25519-signed manifest accompanying a verified SQLite online backup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub manifest_version: u32,
    pub schema_version: i64,
    pub hub_id: String,
    pub cluster_epoch: i64,
    pub config_revision: i64,
    pub db_sha256: String,
    pub db_size_bytes: u64,
    pub created_at: i64,
    pub key_id: String,
    pub public_key: String,
    pub signature: String,
}

impl BackupManifest {
    pub fn sign(
        signing_key: &HubSigningKey,
        input: BackupManifestInput,
    ) -> Result<Self, CoreError> {
        if input.hub_id.trim().is_empty() {
            return Err(CoreError::Validation("hub_id must be non-empty".to_owned()));
        }
        if input.schema_version < 1 {
            return Err(CoreError::Validation(
                "backup manifest schema_version must be >= 1".to_owned(),
            ));
        }
        if input.cluster_epoch < 1 {
            return Err(CoreError::Validation(
                "backup manifest cluster_epoch must be >= 1".to_owned(),
            ));
        }
        if input.config_revision < 0 {
            return Err(CoreError::Validation(
                "backup manifest config_revision must be >= 0".to_owned(),
            ));
        }
        let db_sha256 = normalize_cert_fingerprint(&input.db_sha256).map_err(|_| {
            CoreError::Validation("backup db_sha256 must be 64 lowercase hex chars".to_owned())
        })?;
        let mut manifest = Self {
            manifest_version: BACKUP_MANIFEST_VERSION,
            schema_version: input.schema_version,
            hub_id: input.hub_id,
            cluster_epoch: input.cluster_epoch,
            config_revision: input.config_revision,
            db_sha256,
            db_size_bytes: input.db_size_bytes,
            created_at: input.created_at,
            key_id: signing_key.key_id(),
            public_key: signing_key.public_key_hex(),
            signature: String::new(),
        };
        let payload = canonical_backup_manifest_bytes(&manifest);
        manifest.signature = signing_key.sign_raw_bytes(&payload);
        Ok(manifest)
    }

    pub fn verify(&self, verifying_key: &HubVerifyingKey) -> Result<(), CoreError> {
        if self.manifest_version != BACKUP_MANIFEST_VERSION {
            return Err(CoreError::Crypto(format!(
                "unsupported backup manifest version: {}",
                self.manifest_version
            )));
        }
        if self.public_key != verifying_key.to_hex() {
            return Err(CoreError::Crypto(
                "backup manifest public_key does not match pinned key".to_owned(),
            ));
        }
        if self.key_id != verifying_key.key_id() {
            return Err(CoreError::Crypto(
                "backup manifest key_id does not match pinned key".to_owned(),
            ));
        }
        let payload = canonical_backup_manifest_bytes(self);
        verifying_key.verify_raw_bytes(&payload, &self.signature)
    }

    /// Check schema version compatibility and freshness against the current database.
    pub fn validate_restore_compatibility(
        &self,
        expected_schema_version: i64,
        current_cluster_epoch: Option<i64>,
        current_config_revision: Option<i64>,
        allow_stale: bool,
    ) -> Result<(), CoreError> {
        if self.schema_version != expected_schema_version {
            return Err(CoreError::Validation(format!(
                "backup schema_version {} does not match expected schema_version {expected_schema_version}",
                self.schema_version
            )));
        }
        if !allow_stale {
            if let Some(cur_epoch) = current_cluster_epoch {
                if self.cluster_epoch < cur_epoch {
                    return Err(CoreError::Validation(format!(
                        "stale backup refused: backup cluster_epoch {} < current cluster_epoch {cur_epoch}",
                        self.cluster_epoch
                    )));
                }
                if self.cluster_epoch == cur_epoch
                    && let Some(cur_rev) = current_config_revision
                    && self.config_revision < cur_rev
                {
                    return Err(CoreError::Validation(format!(
                        "stale backup refused: backup config_revision {} < current config_revision {cur_rev} in epoch {cur_epoch}",
                        self.config_revision
                    )));
                }
            } else if let Some(cur_rev) = current_config_revision
                && self.config_revision < cur_rev
            {
                return Err(CoreError::Validation(format!(
                    "stale backup refused: backup config_revision {} < current config_revision {cur_rev}",
                    self.config_revision
                )));
            }
        }
        Ok(())
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn canonical_cluster_sync_bytes(env: &HubClusterSyncEnvelope) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(CLUSTER_SYNC_DOMAIN_SEP);
    out.extend_from_slice(&env.schema_version.to_be_bytes());
    push_len_prefixed(&mut out, env.hub_id.as_bytes());
    push_len_prefixed(&mut out, env.cluster_role.as_str().as_bytes());
    push_len_prefixed(&mut out, env.ha_pattern.as_str().as_bytes());
    out.extend_from_slice(&env.epoch.to_be_bytes());
    out.extend_from_slice(&env.config_revision.to_be_bytes());
    out.extend_from_slice(&env.issued_at.to_be_bytes());
    out.extend_from_slice(&env.expires_at.to_be_bytes());
    push_len_prefixed(&mut out, env.key_id.as_bytes());
    push_len_prefixed(&mut out, env.public_key.as_bytes());
    push_len_prefixed(&mut out, env.config_sha256.as_bytes());
    out
}

fn canonical_backup_manifest_bytes(m: &BackupManifest) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(BACKUP_MANIFEST_DOMAIN_SEP);
    out.extend_from_slice(&m.manifest_version.to_be_bytes());
    out.extend_from_slice(&m.schema_version.to_be_bytes());
    push_len_prefixed(&mut out, m.hub_id.as_bytes());
    out.extend_from_slice(&m.cluster_epoch.to_be_bytes());
    out.extend_from_slice(&m.config_revision.to_be_bytes());
    push_len_prefixed(&mut out, m.db_sha256.as_bytes());
    out.extend_from_slice(&m.db_size_bytes.to_be_bytes());
    out.extend_from_slice(&m.created_at.to_be_bytes());
    push_len_prefixed(&mut out, m.key_id.as_bytes());
    push_len_prefixed(&mut out, m.public_key.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SubnetraNodeConfig;

    fn sample_hub_config() -> SubnetraNodeConfig {
        SubnetraNodeConfig {
            role: "hub".to_owned(),
            local_id: 1,
            virtual_subnet: "10.70.0.0/24".to_owned(),
            local_tun_ip: Some("10.70.0.1/24".to_owned()),
            local_tun_mtu: 1400,
            listen_port: 18020,
            listen_ports: None,
            obfuscate: true,
            local_routes: None,
            remote_routes: None,
            lan_groups: None,
            peers: vec![],
        }
    }

    #[test]
    fn epoch_guard_enforces_monotonic_fencing() {
        assert_eq!(
            EpochGuard::validate_incoming_epoch(1, 0, 1, 1).unwrap(),
            EpochDecision::Apply
        );
        assert_eq!(
            EpochGuard::validate_incoming_epoch(1, 3, 1, 3).unwrap(),
            EpochDecision::NoOp
        );
        assert_eq!(
            EpochGuard::validate_incoming_epoch(1, 5, 2, 0).unwrap(),
            EpochDecision::Apply
        );
        assert!(EpochGuard::validate_incoming_epoch(2, 1, 1, 99).is_err());
        assert!(EpochGuard::validate_incoming_epoch(2, 5, 2, 4).is_err());
        assert!(EpochGuard::validate_incoming_epoch(1, 0, 0, 1).is_err());
    }

    #[test]
    fn cluster_sync_envelope_roundtrip_and_tamper_rejection() {
        let key = HubSigningKey::generate();
        let vk = key.verifying_key();
        let mut env = HubClusterSyncEnvelope::sign(
            &key,
            HubClusterSyncInput {
                hub_id: "hub-default".to_owned(),
                cluster_role: ClusterRole::Standby,
                ha_pattern: HaPattern::PatternA,
                epoch: 3,
                config_revision: 7,
                issued_at: 1000,
                expires_at: 2000,
                config: sample_hub_config(),
            },
        )
        .unwrap();

        env.verify(&vk, Some(1500)).unwrap();
        assert!(env.verify(&vk, Some(2001)).is_err());

        let wrong_vk = HubSigningKey::generate().verifying_key();
        assert!(env.verify(&wrong_vk, Some(1500)).is_err());

        env.epoch = 4;
        assert!(env.verify(&vk, Some(1500)).is_err());
    }

    #[test]
    fn backup_manifest_sign_verify_and_compatibility() {
        let key = HubSigningKey::generate();
        let vk = key.verifying_key();
        let manifest = BackupManifest::sign(
            &key,
            BackupManifestInput {
                schema_version: 6,
                hub_id: "hub-default".to_owned(),
                cluster_epoch: 2,
                config_revision: 5,
                db_sha256: "a".repeat(64),
                db_size_bytes: 4096,
                created_at: 1700000000,
            },
        )
        .unwrap();

        manifest.verify(&vk).unwrap();
        manifest
            .validate_restore_compatibility(6, Some(2), Some(5), false)
            .unwrap();
        assert!(
            manifest
                .validate_restore_compatibility(5, Some(2), Some(5), false)
                .is_err()
        );
        assert!(
            manifest
                .validate_restore_compatibility(6, Some(3), Some(1), false)
                .is_err()
        );
        assert!(
            manifest
                .validate_restore_compatibility(6, Some(2), Some(6), false)
                .is_err()
        );
        manifest
            .validate_restore_compatibility(6, Some(3), Some(9), true)
            .unwrap();
    }
}

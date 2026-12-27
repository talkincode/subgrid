//! Ed25519 signing and verification for canonical Subgrid config sync envelopes.
//!
//! The control plane signs every spoke `config.json` payload with the Hub's
//! Ed25519 private key (`0400`/`0600` file). `subgrid-ctl` verifies the
//! signature against its pinned Hub Ed25519 public key before touching disk.

use crate::crypto::{decode_hex_32, encode_hex};
use crate::{CoreError, SubnetraNodeConfig};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::path::Path;
use zeroize::Zeroize;

pub const SYNC_ENVELOPE_SCHEMA_VERSION: u32 = 1;
const SYNC_DOMAIN_SEP: &[u8] = b"subgrid:sync-envelope:v1\0";

/// Hub Ed25519 signing key used to sign canonical `SignedSyncEnvelope` payloads.
#[derive(Clone)]
pub struct HubSigningKey {
    inner: SigningKey,
}

impl fmt::Debug for HubSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HubSigningKey([REDACTED])")
    }
}

impl HubSigningKey {
    pub fn generate() -> Self {
        Self {
            inner: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            inner: SigningKey::from_bytes(&bytes),
        }
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, CoreError> {
        let mut bytes = decode_hex_32(hex_str.trim())
            .ok_or_else(|| CoreError::Crypto("signing key must be 64 hex chars".to_owned()))?;
        let key = Self::from_bytes(bytes);
        bytes.zeroize();
        Ok(key)
    }

    /// Load an Ed25519 signing key from disk (32 raw bytes or 64 hex chars).
    /// When `enforce_permissions` is true on Unix, rejects files readable by
    /// group or others (`mode & 0o077 != 0`).
    pub fn load_file(path: impl AsRef<Path>, enforce_permissions: bool) -> Result<Self, CoreError> {
        let path = path.as_ref();
        #[cfg(unix)]
        if enforce_permissions {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(path).map_err(|e| {
                CoreError::Crypto(format!(
                    "failed to stat signing key {}: {e}",
                    path.display()
                ))
            })?;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(CoreError::Crypto(format!(
                    "signing key {} has overly permissive mode {:04o}; expected 0400 or 0600",
                    path.display(),
                    mode
                )));
            }
        }
        #[cfg(not(unix))]
        let _ = enforce_permissions;

        let mut raw = fs::read(path).map_err(|e| {
            CoreError::Crypto(format!(
                "failed to read signing key {}: {e}",
                path.display()
            ))
        })?;
        if raw.len() == 32 {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&raw);
            raw.zeroize();
            let key = Self::from_bytes(bytes);
            bytes.zeroize();
            return Ok(key);
        }
        let res = std::str::from_utf8(&raw)
            .map_err(|_| {
                CoreError::Crypto(
                    "signing key file must contain 32 raw bytes or 64 hex chars".to_owned(),
                )
            })
            .and_then(Self::from_hex);
        raw.zeroize();
        res
    }

    /// Persist the Ed25519 seed as 64 lowercase hex chars with `0600` permissions.
    pub fn save_file(&self, path: impl AsRef<Path>) -> Result<(), CoreError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                CoreError::Crypto(format!(
                    "failed to create signing key directory {}: {e}",
                    parent.display()
                ))
            })?;
        }
        let mut seed = self.inner.to_bytes();
        let mut hex = encode_hex(&seed);
        seed.zeroize();
        hex.push('\n');

        let tmp = path.with_extension("key.tmp");
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| CoreError::Crypto(format!("failed to open {}: {e}", tmp.display())))?;
            file.write_all(hex.as_bytes()).map_err(|e| {
                CoreError::Crypto(format!("failed to write {}: {e}", tmp.display()))
            })?;
            file.sync_all().map_err(|e| {
                CoreError::Crypto(format!("failed to fsync {}: {e}", tmp.display()))
            })?;
        }
        #[cfg(not(unix))]
        {
            fs::write(&tmp, hex.as_bytes()).map_err(|e| {
                CoreError::Crypto(format!("failed to write {}: {e}", tmp.display()))
            })?;
        }
        hex.zeroize();
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            CoreError::Crypto(format!(
                "failed to atomically move signing key to {}: {e}",
                path.display()
            ))
        })?;
        Ok(())
    }

    pub fn verifying_key(&self) -> HubVerifyingKey {
        HubVerifyingKey {
            inner: self.inner.verifying_key(),
        }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.inner.verifying_key().to_bytes()
    }

    pub fn public_key_hex(&self) -> String {
        encode_hex(&self.public_key_bytes())
    }

    pub fn key_id(&self) -> String {
        key_id_from_pubkey(&self.public_key_bytes())
    }

    /// Domain-separated, exact UTF-8 JSON for the Linux management guard.
    pub fn sign_management(&self, payload: &str) -> String {
        self.sign_raw_bytes(format!("subgrid.management.v1\n{payload}").as_bytes())
    }

    pub(crate) fn sign_raw_bytes(&self, payload: &[u8]) -> String {
        let sig: Signature = self.inner.sign(payload);
        encode_hex(&sig.to_bytes())
    }

    /// Sign a spoke `SubnetraNodeConfig` into a canonical `SignedSyncEnvelope`.
    pub fn sign_sync_envelope(
        &self,
        input: SyncEnvelopeInput,
    ) -> Result<SignedSyncEnvelope, CoreError> {
        if input.hub_id.is_empty() || input.node_id.is_empty() || input.node_name.is_empty() {
            return Err(CoreError::Crypto(
                "hub_id, node_id, and node_name must be non-empty".to_owned(),
            ));
        }
        if input.expires_at < input.issued_at {
            return Err(CoreError::Crypto(
                "sync envelope expires_at must be >= issued_at".to_owned(),
            ));
        }
        let config_sha256 = hash_config_canonical(&input.config)?;
        let public_key = self.public_key_hex();
        let key_id = self.key_id();

        let mut env = SignedSyncEnvelope {
            schema_version: SYNC_ENVELOPE_SCHEMA_VERSION,
            hub_id: input.hub_id,
            peer_id: input.peer_id,
            node_id: input.node_id,
            node_name: input.node_name,
            config_version: input.config_version,
            hub_revision: input.hub_revision,
            issued_at: input.issued_at,
            expires_at: input.expires_at,
            key_id,
            public_key,
            config: input.config,
            config_sha256,
            signature: String::new(),
        };
        let payload = canonical_signing_bytes(&env);
        let sig: Signature = self.inner.sign(&payload);
        env.signature = encode_hex(&sig.to_bytes());
        Ok(env)
    }
}

/// Pinned Hub Ed25519 public key used by `subgrid-ctl` to verify sync envelopes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubVerifyingKey {
    inner: VerifyingKey,
}

impl HubVerifyingKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CoreError> {
        let inner = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| CoreError::Crypto(format!("invalid Ed25519 public key: {e}")))?;
        Ok(Self { inner })
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, CoreError> {
        let bytes = decode_hex_32(hex_str.trim())
            .ok_or_else(|| CoreError::Crypto("public key must be 64 hex chars".to_owned()))?;
        Self::from_bytes(bytes)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    pub fn to_hex(&self) -> String {
        encode_hex(&self.to_bytes())
    }

    pub fn key_id(&self) -> String {
        key_id_from_pubkey(&self.to_bytes())
    }

    pub(crate) fn verify_raw_bytes(
        &self,
        payload: &[u8],
        signature_hex: &str,
    ) -> Result<(), CoreError> {
        let sig_bytes = decode_hex_64(signature_hex.trim())
            .ok_or_else(|| CoreError::Crypto("signature must be 128 hex chars".to_owned()))?;
        let signature = Signature::from_bytes(&sig_bytes);
        self.inner
            .verify_strict(payload, &signature)
            .map_err(|_| CoreError::Crypto("Ed25519 signature verification failed".to_owned()))
    }

    /// Strictly verify a `SignedSyncEnvelope` against this pinned public key.
    /// Rejects wrong schema version, mismatched key/key_id, tampered config or
    /// metadata, malleable/invalid signatures, and (when `now_unix` is `Some`)
    /// expired envelopes.
    pub fn verify_sync_envelope(
        &self,
        envelope: &SignedSyncEnvelope,
        now_unix: Option<i64>,
    ) -> Result<(), CoreError> {
        if envelope.schema_version != SYNC_ENVELOPE_SCHEMA_VERSION {
            return Err(CoreError::Crypto(format!(
                "unsupported sync envelope schema version: {}",
                envelope.schema_version
            )));
        }
        let expected_pub = self.to_hex();
        if envelope.public_key != expected_pub {
            return Err(CoreError::Crypto(
                "sync envelope public_key does not match pinned hub key".to_owned(),
            ));
        }
        let expected_kid = self.key_id();
        if envelope.key_id != expected_kid {
            return Err(CoreError::Crypto(
                "sync envelope key_id does not match pinned hub key".to_owned(),
            ));
        }
        if let Some(now) = now_unix
            && now > envelope.expires_at
        {
            return Err(CoreError::Crypto("sync envelope has expired".to_owned()));
        }
        let recomputed = hash_config_canonical(&envelope.config)?;
        if recomputed != envelope.config_sha256 {
            return Err(CoreError::Crypto(
                "sync envelope config payload hash mismatch (tampered config)".to_owned(),
            ));
        }
        let sig_bytes = decode_hex_64(envelope.signature.trim())
            .ok_or_else(|| CoreError::Crypto("signature must be 128 hex chars".to_owned()))?;
        let signature = Signature::from_bytes(&sig_bytes);
        let payload = canonical_signing_bytes(envelope);
        self.inner
            .verify_strict(&payload, &signature)
            .map_err(|_| CoreError::Crypto("Ed25519 signature verification failed".to_owned()))
    }
}

#[derive(Clone, Debug)]
pub struct SyncEnvelopeInput {
    pub hub_id: String,
    pub peer_id: u16,
    pub node_id: String,
    pub node_name: String,
    pub config_version: i64,
    pub hub_revision: i64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub config: SubnetraNodeConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSyncEnvelope {
    pub schema_version: u32,
    pub hub_id: String,
    pub peer_id: u16,
    pub node_id: String,
    pub node_name: String,
    pub config_version: i64,
    pub hub_revision: i64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub key_id: String,
    pub public_key: String,
    pub config: SubnetraNodeConfig,
    pub config_sha256: String,
    pub signature: String,
}

pub fn key_id_from_pubkey(pubkey_bytes: &[u8; 32]) -> String {
    let digest = Sha256::digest(pubkey_bytes);
    encode_hex(&digest[..8])
}

pub fn hash_config_canonical(config: &SubnetraNodeConfig) -> Result<String, CoreError> {
    let bytes = serde_json::to_vec(config)
        .map_err(|e| CoreError::Crypto(format!("failed to serialize config: {e}")))?;
    Ok(encode_hex(&Sha256::digest(&bytes)))
}

fn canonical_signing_bytes(env: &SignedSyncEnvelope) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(SYNC_DOMAIN_SEP);
    out.extend_from_slice(&env.schema_version.to_be_bytes());
    push_len_prefixed(&mut out, env.hub_id.as_bytes());
    out.extend_from_slice(&env.peer_id.to_be_bytes());
    push_len_prefixed(&mut out, env.node_id.as_bytes());
    push_len_prefixed(&mut out, env.node_name.as_bytes());
    out.extend_from_slice(&env.config_version.to_be_bytes());
    out.extend_from_slice(&env.hub_revision.to_be_bytes());
    out.extend_from_slice(&env.issued_at.to_be_bytes());
    out.extend_from_slice(&env.expires_at.to_be_bytes());
    push_len_prefixed(&mut out, env.key_id.as_bytes());
    push_len_prefixed(&mut out, env.public_key.as_bytes());
    push_len_prefixed(&mut out, env.config_sha256.as_bytes());
    out
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn decode_hex_64(input: &str) -> Option<[u8; 64]> {
    if input.len() != 128 {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = [0u8; 64];
    for (i, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = from_hex_nibble(chunk[0])?;
        let lo = from_hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

const fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Ipv4Cidr, NodeType, SpokeBundleInput, build_spoke_config, crypto::generate_psk_hex,
    };

    fn sample_config() -> SubnetraNodeConfig {
        build_spoke_config(&SpokeBundleInput {
            hub_id: "hub-default".to_owned(),
            hub_local_id: 1,
            hub_endpoint: "203.0.113.10:18020".to_owned(),
            virtual_subnet: Ipv4Cidr::parse_rfc1918("10.70.0.0/24").unwrap(),
            obfuscate: true,
            peer_id: 3,
            node_name: "edge-01".to_owned(),
            node_type: NodeType::EdgeNode,
            overlay_ip: Ipv4Cidr::parse_rfc1918("10.70.0.3/32").unwrap(),
            mtu: 1400,
            psk: generate_psk_hex(),
            local_routes: vec!["192.168.10.0/24".to_owned()],
            remote_routes: vec!["192.168.20.0/24".to_owned()],
        })
        .unwrap()
    }

    #[test]
    fn ed25519_sign_and_verify_envelope_rejects_tampering_and_wrong_key() {
        let sk = HubSigningKey::generate();
        let vk = sk.verifying_key();
        let other_vk = HubSigningKey::generate().verifying_key();

        let env = sk
            .sign_sync_envelope(SyncEnvelopeInput {
                hub_id: "hub-default".to_owned(),
                peer_id: 3,
                node_id: "node-abc".to_owned(),
                node_name: "edge-01".to_owned(),
                config_version: 2,
                hub_revision: 5,
                issued_at: 1_700_000_000,
                expires_at: 1_700_003_600,
                config: sample_config(),
            })
            .unwrap();

        assert!(vk.verify_sync_envelope(&env, Some(1_700_000_100)).is_ok());

        // Expired envelope must fail.
        assert!(vk.verify_sync_envelope(&env, Some(1_700_003_601)).is_err());

        // Wrong pinned public key must fail.
        assert!(
            other_vk
                .verify_sync_envelope(&env, Some(1_700_000_100))
                .is_err()
        );

        // Tampering with config payload must fail.
        let mut tampered_cfg = env.clone();
        tampered_cfg.config.local_tun_mtu = 1280;
        assert!(
            vk.verify_sync_envelope(&tampered_cfg, Some(1_700_000_100))
                .is_err()
        );

        // Tampering with metadata must fail.
        let mut tampered_meta = env.clone();
        tampered_meta.config_version = 99;
        assert!(
            vk.verify_sync_envelope(&tampered_meta, Some(1_700_000_100))
                .is_err()
        );

        // Tampering with signature must fail.
        let mut tampered_sig = env.clone();
        let first = tampered_sig.signature.chars().next().unwrap();
        let flipped = if first == 'a' { 'b' } else { 'a' };
        tampered_sig
            .signature
            .replace_range(0..1, &flipped.to_string());
        assert!(
            vk.verify_sync_envelope(&tampered_sig, Some(1_700_000_100))
                .is_err()
        );

        // Debug must redact key material.
        assert_eq!(format!("{sk:?}"), "HubSigningKey([REDACTED])");
    }

    #[cfg(unix)]
    #[test]
    fn signing_key_file_enforces_strict_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("subgrid-sk-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let key_path = dir.join("signing.key");

        let sk = HubSigningKey::generate();
        sk.save_file(&key_path).unwrap();
        let loaded = HubSigningKey::load_file(&key_path, true).unwrap();
        assert_eq!(loaded.public_key_hex(), sk.public_key_hex());

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(HubSigningKey::load_file(&key_path, true).is_err());

        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        let _ = fs::remove_dir_all(&dir);
    }
}

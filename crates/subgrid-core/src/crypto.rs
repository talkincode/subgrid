//! Envelope encryption at rest for Subnetra link PSKs.
//!
//! Security invariant #1: link PSKs are never stored in plaintext in SQLite.
//! Each 256-bit PSK is encrypted with ChaCha20-Poly1305 using an external
//! 256-bit master key (`0400` file) and AEAD associated data bound to
//! `hub_id || peer_id || key_version`.

use crate::{CoreError, validate_psk};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use rand::rngs::OsRng;
use std::fmt;
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

const NONCE_LEN: usize = 12;
const PSK_RAW_LEN: usize = 32;
const TAG_LEN: usize = 16;
const ENVELOPE_LEN: usize = NONCE_LEN + PSK_RAW_LEN + TAG_LEN;
const AAD_DOMAIN: &[u8] = b"subgrid:psk:v1\0";

/// External 256-bit master key used for envelope encryption of link PSKs.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    bytes: [u8; 32],
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, CoreError> {
        let trimmed = hex_str.trim();
        let bytes = decode_hex_32(trimmed)
            .ok_or_else(|| CoreError::Crypto("master key must be 64 hex chars".to_owned()))?;
        Ok(Self { bytes })
    }

    /// Load a master key from disk (either 32 raw bytes or 64 hex chars).
    /// When `enforce_permissions` is true on Unix, rejects files readable by
    /// group or others (`mode & 0o077 != 0`).
    pub fn load_file(path: impl AsRef<Path>, enforce_permissions: bool) -> Result<Self, CoreError> {
        let path = path.as_ref();
        #[cfg(unix)]
        if enforce_permissions {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(path).map_err(|e| {
                CoreError::Crypto(format!("failed to stat master key {}: {e}", path.display()))
            })?;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(CoreError::Crypto(format!(
                    "master key {} has overly permissive mode {:04o}; expected 0400 or 0600",
                    path.display(),
                    mode
                )));
            }
        }
        #[cfg(not(unix))]
        let _ = enforce_permissions;

        let raw = fs::read(path).map_err(|e| {
            CoreError::Crypto(format!("failed to read master key {}: {e}", path.display()))
        })?;
        if raw.len() == 32 {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&raw);
            return Ok(Self { bytes });
        }
        let text = std::str::from_utf8(&raw).map_err(|_| {
            CoreError::Crypto(
                "master key file must contain 32 raw bytes or 64 hex chars".to_owned(),
            )
        })?;
        Self::from_hex(text)
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(Key::from_slice(&self.bytes))
    }
}

/// Generate a fresh unique 256-bit random link PSK encoded as 64 lowercase hex chars.
pub fn generate_psk_hex() -> String {
    let mut raw = [0u8; PSK_RAW_LEN];
    OsRng.fill_bytes(&mut raw);
    encode_hex(&raw)
}

fn build_aad(hub_id: &str, peer_id: u16, key_version: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + hub_id.len() + 1 + 2 + 4);
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(hub_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&peer_id.to_be_bytes());
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad
}

/// Encrypt a 64-hex-char link PSK bound to `hub_id || peer_id || key_version`.
pub fn encrypt_psk(
    master_key: &MasterKey,
    hub_id: &str,
    peer_id: u16,
    key_version: u32,
    psk_hex: &str,
) -> Result<Vec<u8>, CoreError> {
    validate_psk(psk_hex)?;
    if hub_id.is_empty() || key_version == 0 {
        return Err(CoreError::Crypto(
            "hub_id must be non-empty and key_version >= 1".to_owned(),
        ));
    }
    let mut raw = decode_hex_32(psk_hex)
        .ok_or_else(|| CoreError::InvalidPsk("expected 64 hex chars".to_owned()))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = build_aad(hub_id, peer_id, key_version);

    let ciphertext = master_key
        .cipher()
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &raw,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::Crypto("AEAD encryption failed".to_owned()));
    raw.zeroize();
    let ciphertext = ciphertext?;

    let mut out = Vec::with_capacity(ENVELOPE_LEN);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt an envelope-encrypted link PSK, verifying its `hub_id || peer_id || key_version` AAD.
pub fn decrypt_psk(
    master_key: &MasterKey,
    hub_id: &str,
    peer_id: u16,
    key_version: u32,
    envelope: &[u8],
) -> Result<String, CoreError> {
    if envelope.len() != ENVELOPE_LEN {
        return Err(CoreError::Crypto(format!(
            "invalid PSK envelope length: expected {ENVELOPE_LEN}, got {}",
            envelope.len()
        )));
    }
    let (nonce_bytes, ciphertext) = envelope.split_at(NONCE_LEN);
    let aad = build_aad(hub_id, peer_id, key_version);
    let mut plaintext = master_key
        .cipher()
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            CoreError::Crypto("PSK authentication failed (wrong key or AAD)".to_owned())
        })?;
    if plaintext.len() != PSK_RAW_LEN {
        plaintext.zeroize();
        return Err(CoreError::Crypto(
            "unexpected plaintext PSK length".to_owned(),
        ));
    }
    let hex = encode_hex(&plaintext);
    plaintext.zeroize();
    Ok(hex)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex_32(input: &str) -> Option<[u8; 32]> {
    if input.len() != 64 {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = [0u8; 32];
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

    #[test]
    fn envelope_encrypts_and_binds_aad() {
        let mk = MasterKey::generate();
        let psk = generate_psk_hex();
        let blob = encrypt_psk(&mk, "hub-default", 3, 1, &psk).unwrap();
        assert_eq!(blob.len(), ENVELOPE_LEN);
        assert_ne!(blob, psk.as_bytes());

        let recovered = decrypt_psk(&mk, "hub-default", 3, 1, &blob).unwrap();
        assert_eq!(recovered, psk);

        // Wrong hub_id, peer_id, key_version, or master key must fail.
        assert!(decrypt_psk(&mk, "hub-other", 3, 1, &blob).is_err());
        assert!(decrypt_psk(&mk, "hub-default", 4, 1, &blob).is_err());
        assert!(decrypt_psk(&mk, "hub-default", 3, 2, &blob).is_err());
        let other_mk = MasterKey::generate();
        assert!(decrypt_psk(&other_mk, "hub-default", 3, 1, &blob).is_err());

        // Tampered ciphertext must fail.
        let mut tampered = blob.clone();
        tampered[20] ^= 0xff;
        assert!(decrypt_psk(&mk, "hub-default", 3, 1, &tampered).is_err());

        // Debug must redact key material.
        assert_eq!(format!("{mk:?}"), "MasterKey([REDACTED])");
    }

    #[cfg(unix)]
    #[test]
    fn enforces_0400_master_key_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("subgrid-mk-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let key_path = dir.join("master.key");
        let hex = encode_hex(&[0x42u8; 32]);
        fs::write(&key_path, &hex).unwrap();

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(MasterKey::load_file(&key_path, true).is_err());

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400)).unwrap();
        let loaded = MasterKey::load_file(&key_path, true).unwrap();
        let psk = generate_psk_hex();
        let blob = encrypt_psk(&loaded, "hub-1", 3, 1, &psk).unwrap();
        assert_eq!(decrypt_psk(&loaded, "hub-1", 3, 1, &blob).unwrap(), psk);

        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        let _ = fs::remove_dir_all(&dir);
    }
}

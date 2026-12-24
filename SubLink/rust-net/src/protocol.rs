//! Userspace Subnetra Wire Protocol v1 codec (blake2b-256 keyed KDF +
//! ChaCha20-Poly1305 AEAD + optional header obfuscation + 64-entry anti-replay).

use blake2::digest::consts::U32;
use blake2::digest::Mac;
use blake2::Blake2bMac;
type Blake2bMac256 = Blake2bMac<U32>;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use std::time::{SystemTime, UNIX_EPOCH};

pub const WIRE_VERSION: u8 = 1;
pub const FLAG_KEEPALIVE: u8 = 0x01;
pub const HEADER_LEN: usize = 20;
pub const TAG_LEN: usize = 16;
pub const KEEPALIVE_LEN: usize = HEADER_LEN + TAG_LEN;
pub const MAX_PLAINTEXT: usize = 1452;
pub const MIN_VALID_EPOCH_NS: u64 = 1_704_067_200_000_000_000;

const LABEL_LINK: &[u8] = b"subnetra-v1-link";
const LABEL_SESSION: &[u8] = b"subnetra-v1-session";
const LABEL_OBFS: &[u8] = b"subnetra-v1-obfs";

fn blake2b_keyed(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut mac = <Blake2bMac256 as Mac>::new_from_slice(key).expect("32-byte blake2b key");
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

pub fn link_key(psk: &[u8; 32], from_id: u32, to_id: u32) -> [u8; 32] {
    let mut msg = Vec::with_capacity(LABEL_LINK.len() + 8);
    msg.extend_from_slice(LABEL_LINK);
    msg.extend_from_slice(&from_id.to_be_bytes());
    msg.extend_from_slice(&to_id.to_be_bytes());
    blake2b_keyed(psk, &msg)
}

pub fn session_key(lk: &[u8; 32], epoch: u64) -> [u8; 32] {
    let mut msg = Vec::with_capacity(LABEL_SESSION.len() + 8);
    msg.extend_from_slice(LABEL_SESSION);
    msg.extend_from_slice(&epoch.to_be_bytes());
    blake2b_keyed(lk, &msg)
}

fn obfs_pad(lk: &[u8; 32], tag: &[u8]) -> [u8; HEADER_LEN] {
    let mut msg = Vec::with_capacity(LABEL_OBFS.len() + TAG_LEN);
    msg.extend_from_slice(LABEL_OBFS);
    msg.extend_from_slice(tag);
    let hash = blake2b_keyed(lk, &msg);
    let mut pad = [0u8; HEADER_LEN];
    pad.copy_from_slice(&hash[..HEADER_LEN]);
    pad
}

fn nonce_from_seq(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&seq.to_le_bytes());
    n
}

pub fn current_epoch_ns() -> Result<u64, String> {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before unix epoch".to_owned())?
        .as_nanos() as u64;
    if ns < MIN_VALID_EPOCH_NS {
        return Err("system clock before 2024-01-01; refusing to start session".to_owned());
    }
    Ok(ns)
}

pub fn decode_psk_hex(hex: &str) -> Result<[u8; 32], String> {
    let clean = hex.trim();
    if clean.len() != 64 {
        return Err("PSK must be 64 hex chars".to_owned());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let b = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid hex char in PSK".to_owned())?;
        out[i] = b;
    }
    Ok(out)
}

pub struct Sender {
    lk: [u8; 32],
    cipher: ChaCha20Poly1305,
    local_id: u16,
    epoch: u64,
    next_seq: u64,
    obfuscate: bool,
}

impl Sender {
    pub fn new(psk: &[u8; 32], local_id: u16, peer_id: u16, obfuscate: bool) -> Result<Self, String> {
        let epoch = current_epoch_ns()?;
        let lk = link_key(psk, u32::from(local_id), u32::from(peer_id));
        let sk = session_key(&lk, epoch);
        let cipher = ChaCha20Poly1305::new((&sk).into());
        Ok(Self {
            lk,
            cipher,
            local_id,
            epoch,
            next_seq: 1,
            obfuscate,
        })
    }

    pub fn seal_data(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.seal(0, plaintext)
    }

    pub fn seal_keepalive(&mut self) -> Vec<u8> {
        self.seal(FLAG_KEEPALIVE, &[])
    }

    fn seal(&mut self, flags: u8, plaintext: &[u8]) -> Vec<u8> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);

        let mut header = [0u8; HEADER_LEN];
        header[0] = WIRE_VERSION;
        header[1] = flags;
        header[2..4].copy_from_slice(&self.local_id.to_le_bytes());
        header[4..12].copy_from_slice(&self.epoch.to_le_bytes());
        header[12..20].copy_from_slice(&seq.to_le_bytes());

        let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
        out.extend_from_slice(&header);
        out.extend_from_slice(plaintext);

        let nonce = nonce_from_seq(seq);
        let tag = self
            .cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &[], &mut out[HEADER_LEN..])
            .expect("chacha20poly1305 seal");
        out.extend_from_slice(tag.as_slice());

        if self.obfuscate {
            let pad = obfs_pad(&self.lk, tag.as_slice());
            for i in 0..HEADER_LEN {
                out[i] ^= pad[i];
            }
        }
        out
    }
}

pub enum OpenOutcome {
    Data(Vec<u8>),
    Keepalive,
    DropAuth,
    DropReplay,
    DropOther,
}

pub struct Receiver {
    lk: [u8; 32],
    expected_peer_id: u16,
    obfuscate: bool,
    current_epoch: u64,
    cached_cipher: Option<ChaCha20Poly1305>,
    has_received: bool,
    highest_seq: u64,
    bitmap: u64,
}

impl Receiver {
    pub fn new(psk: &[u8; 32], peer_id: u16, local_id: u16, obfuscate: bool) -> Self {
        let lk = link_key(psk, u32::from(peer_id), u32::from(local_id));
        Self {
            lk,
            expected_peer_id: peer_id,
            obfuscate,
            current_epoch: 0,
            cached_cipher: None,
            has_received: false,
            highest_seq: 0,
            bitmap: 0,
        }
    }

    pub fn open(&mut self, datagram: &[u8]) -> OpenOutcome {
        let len = datagram.len();
        if len < HEADER_LEN + TAG_LEN {
            return OpenOutcome::DropOther;
        }
        let tag_slice = &datagram[len - TAG_LEN..len];
        let mut header = [0u8; HEADER_LEN];
        header.copy_from_slice(&datagram[..HEADER_LEN]);
        if self.obfuscate {
            let pad = obfs_pad(&self.lk, tag_slice);
            for i in 0..HEADER_LEN {
                header[i] ^= pad[i];
            }
        }

        if header[0] != WIRE_VERSION {
            return OpenOutcome::DropOther;
        }
        let flags = header[1];
        if (flags & !FLAG_KEEPALIVE) != 0 {
            return OpenOutcome::DropOther;
        }
        let is_ka = (flags & FLAG_KEEPALIVE) != 0;
        if is_ka && len != KEEPALIVE_LEN {
            return OpenOutcome::DropOther;
        }
        let key_id = u16::from_le_bytes([header[2], header[3]]);
        if key_id != self.expected_peer_id {
            return OpenOutcome::DropOther;
        }
        let epoch = u64::from_le_bytes(header[4..12].try_into().unwrap());
        let seq = u64::from_le_bytes(header[12..20].try_into().unwrap());
        if epoch == 0 || epoch < self.current_epoch {
            return OpenOutcome::DropOther;
        }
        if epoch == self.current_epoch && self.has_received && !self.would_accept(seq) {
            return OpenOutcome::DropReplay;
        }

        let new_epoch = epoch > self.current_epoch;
        let cipher = if !new_epoch {
            self.cached_cipher.clone().unwrap()
        } else {
            let sk = session_key(&self.lk, epoch);
            ChaCha20Poly1305::new((&sk).into())
        };

        let mut body = datagram[HEADER_LEN..len - TAG_LEN].to_vec();
        let nonce = nonce_from_seq(seq);
        if cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &[],
                &mut body,
                Tag::from_slice(tag_slice),
            )
            .is_err()
        {
            return OpenOutcome::DropAuth;
        }

        if new_epoch {
            self.current_epoch = epoch;
            self.cached_cipher = Some(cipher);
            self.has_received = false;
            self.highest_seq = 0;
            self.bitmap = 0;
        }
        if !self.commit_replay(seq) {
            return OpenOutcome::DropReplay;
        }

        if is_ka {
            OpenOutcome::Keepalive
        } else {
            OpenOutcome::Data(body)
        }
    }

    fn would_accept(&self, seq: u64) -> bool {
        if !self.has_received || seq > self.highest_seq {
            return true;
        }
        let diff = self.highest_seq - seq;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    fn commit_replay(&mut self, seq: u64) -> bool {
        if !self.has_received {
            self.has_received = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return true;
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest_seq = seq;
            return true;
        }
        let diff = self.highest_seq - seq;
        if diff >= 64 {
            return false;
        }
        let bit = 1u64 << diff;
        if (self.bitmap & bit) != 0 {
            return false;
        }
        self.bitmap |= bit;
        true
    }
}

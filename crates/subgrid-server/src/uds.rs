//! Data model matching Subnetra's `status --json` (schema_version = 1)
//! from `docs/CONTROL-PROTOCOL.md`. No secrets are ever present.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[allow(dead_code)]
pub const STATUS_SCHEMA_VERSION: u32 = 1;

#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SubnetraStatus {
    pub schema_version: u32,
    pub version: String,
    pub mode: String,
    pub local_id: u32,
    pub listen_port: u16,
    pub tun: String,
    #[serde(default)]
    pub peers: Vec<SubnetraPeerStatus>,
    #[serde(default)]
    pub counters: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SubnetraPeerStatus {
    pub id: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub endpoint_known: bool,
    pub allowed_src: String,
    #[serde(default)]
    pub lan_sources: Vec<String>,
    #[serde(default)]
    pub last_seen_wall_ns: u64,
    pub last_seen_age_seconds: Option<u64>,
    #[serde(default)]
    pub online: bool,
}

#[allow(dead_code)]
impl SubnetraStatus {
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|e| format!("invalid subnetra status JSON: {e}"))?;
        if parsed.schema_version != STATUS_SCHEMA_VERSION {
            return Err(format!(
                "unsupported subnetra status schema_version: {}",
                parsed.schema_version
            ));
        }
        Ok(parsed)
    }

    pub fn drop_counter(&self, name: &str) -> u64 {
        self.counters.get(name).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_subnetra_status_v1() {
        let sample = r#"{
            "schema_version": 1,
            "version": "0.10.0",
            "mode": "raw_direct",
            "local_id": 1,
            "listen_port": 18020,
            "tun": "snr0",
            "peers": [
                {
                    "id": 3,
                    "name": "bj-office-gw",
                    "endpoint": "203.0.113.7:51822",
                    "endpoint_known": true,
                    "allowed_src": "10.70.0.3/32",
                    "lan_sources": ["192.168.10.0/24"],
                    "last_seen_wall_ns": 1700000095000000000,
                    "last_seen_age_seconds": 5,
                    "online": true
                }
            ],
            "counters": {
                "auth_or_invalid": 14,
                "spoof": 0
            }
        }"#;
        let status = SubnetraStatus::from_json(sample).unwrap();
        assert_eq!(status.local_id, 1);
        assert_eq!(status.peers.len(), 1);
        assert!(status.peers[0].online);
        assert_eq!(status.drop_counter("auth_or_invalid"), 14);
    }
}

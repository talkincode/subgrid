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
    #[serde(default)]
    pub rx_packets: u64,
    #[serde(default)]
    pub tx_packets: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub counters: BTreeMap<String, u64>,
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

#[cfg(unix)]
pub async fn send_uds_command(
    socket_path: &std::path::Path,
    command: &str,
    timeout: std::time::Duration,
) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    let fut = async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(|e| format!("failed to connect to UDS {}: {e}", socket_path.display()))?;
        let line = format!("{command}\n");
        stream
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("failed to write UDS command '{command}': {e}"))?;
        stream
            .shutdown()
            .await
            .map_err(|e| format!("failed to finish UDS write: {e}"))?;

        let mut buf = Vec::new();
        let mut limited = stream.take(1024 * 1024);
        limited
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("failed to read UDS response for '{command}': {e}"))?;
        String::from_utf8(buf)
            .map(|s| s.trim().to_owned())
            .map_err(|e| format!("UDS response was not valid UTF-8: {e}"))
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("UDS command '{command}' timed out"))?
}

#[cfg(unix)]
pub async fn uds_reload(
    socket_path: &std::path::Path,
    timeout: std::time::Duration,
) -> Result<String, String> {
    let resp = send_uds_command(socket_path, "reload", timeout).await?;
    if resp.is_empty() {
        return Err("empty UDS reload response".to_owned());
    }
    let lower = resp.to_ascii_lowercase();
    if lower.starts_with("err") || lower.starts_with("fail") {
        return Err(format!("UDS reload rejected: {resp}"));
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&resp)
        && val.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
    {
        let msg = val
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&resp);
        return Err(format!("UDS reload rejected: {msg}"));
    }
    Ok(resp)
}

#[cfg(unix)]
pub async fn uds_status(
    socket_path: &std::path::Path,
    timeout: std::time::Duration,
) -> Result<SubnetraStatus, String> {
    let resp = send_uds_command(socket_path, "status --json", timeout).await?;
    SubnetraStatus::from_json(&resp)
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

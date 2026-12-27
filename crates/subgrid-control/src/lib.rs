#![forbid(unsafe_code)]
//! Data model matching Subnetra's `status --json` (schema_version = 1)
//! from `docs/CONTROL-PROTOCOL.md`. No secrets are ever present.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const STATUS_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SubnetraStatus {
    pub schema_version: u32,
    pub version: String,
    pub mode: String,
    pub local_id: u32,
    pub listen_port: u16,
    pub tun: String,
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

pub async fn uds_status(
    socket_path: &std::path::Path,
    timeout: std::time::Duration,
) -> Result<SubnetraStatus, String> {
    let resp = status_datagram(socket_path, timeout).await?;
    SubnetraStatus::from_json(&resp)
}

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::{net::UnixDatagram, process::Command, time};

struct ReplyDir(PathBuf);
impl Drop for ReplyDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("r"));
        let _ = fs::remove_dir(&self.0);
    }
}

fn socket_identity(path: &Path) -> io::Result<(u64, u64, i64, i64)> {
    let m = fs::symlink_metadata(path)?;
    if !m.file_type().is_socket() || m.mode() & 0o777 != 0o600 {
        return Err(io::Error::other("expected a 0600 Subnetra control socket"));
    }
    Ok((m.dev(), m.ino(), m.ctime(), m.ctime_nsec()))
}

async fn status_datagram(path: &Path, timeout: Duration) -> Result<String, String> {
    // One connected socket per request. The private directory also protects the
    // reply address during bind, before chmod, and works on Darwin and Linux.
    let request = async {
        socket_identity(path)?;
        // The daemon must see the reply pathname even with systemd PrivateTmp.
        let base = if cfg!(target_os = "linux") {
            path.parent().unwrap_or(Path::new("."))
        } else {
            Path::new("/tmp")
        };
        let dir = base
            .canonicalize()?
            .join(format!(".sg-{:016x}", rand::random::<u64>()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let guard = ReplyDir(dir);
        let client = guard.0.join("r");
        let socket = UnixDatagram::bind(&client)?;
        fs::set_permissions(&client, fs::Permissions::from_mode(0o600))?;
        socket.connect(path)?;
        socket.send(b"status --json\n").await?;
        let mut buf = vec![0u8; 65537];
        let n = socket.recv(&mut buf).await?;
        if n == 0 || n == buf.len() {
            return Err(io::Error::other("empty or oversized status datagram"));
        }
        buf.truncate(n);
        String::from_utf8(buf).map_err(io::Error::other)
    };
    time::timeout(timeout, request)
        .await
        .map_err(|_| "UDS status timed out".to_owned())?
        .map_err(|e| format!("UDS status {}: {e}", path.display()))
}

#[derive(Debug)]
pub enum ApplyError {
    Io(String),
    Check(String),
    Activation { reason: String, rollback_ok: bool },
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) | Self::Check(e) => f.write_str(e),
            Self::Activation {
                reason,
                rollback_ok,
            } => write!(
                f,
                "activation failed: {reason}; {}",
                if *rollback_ok {
                    "rolled back"
                } else {
                    "rollback unverified"
                }
            ),
        }
    }
}

pub struct Supervisor<'a> {
    pub config: &'a Path,
    pub socket: &'a Path,
    pub validator: &'a Path,
    pub helper: &'a Path,
    pub timeout: Duration,
}

#[derive(Deserialize)]
struct ExpectedHub {
    local_id: u32,
    listen_port: Option<u16>,
    listen_ports: Option<Vec<u16>>,
    peers: Vec<SubnetraPeerStatus>,
}

fn verify(config: &[u8], status: &SubnetraStatus) -> Result<(), String> {
    let expected: ExpectedHub = serde_json::from_slice(config)
        .map_err(|_| "cannot determine expected hub identity".to_owned())?;
    let port = expected
        .listen_ports
        .as_ref()
        .and_then(|p| p.first().copied())
        .or(expected.listen_port)
        .unwrap_or(18020);
    if status.local_id != expected.local_id || status.listen_port != port {
        return Err("live hub identity or listen port mismatch".into());
    }
    let mut observed: BTreeMap<_, _> = status.peers.iter().map(|p| (p.id, p)).collect();
    if observed.len() != status.peers.len() || observed.len() != expected.peers.len() {
        return Err("live peer set mismatch".into());
    }
    for p in expected.peers {
        let Some(actual) = observed.remove(&p.id) else {
            return Err(format!("missing peer {}", p.id));
        };
        if actual.allowed_src != p.allowed_src
            || actual.lan_sources != p.lan_sources
            || actual.name != p.name
        {
            return Err(format!("live peer {} attributes mismatch", p.id));
        }
    }
    Ok(())
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

struct Temporary(PathBuf);
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
impl Temporary {
    fn stage(path: &Path, bytes: &[u8]) -> io::Result<Self> {
        let tmp = sibling(path, &format!(".tmp.{:032x}", rand::random::<u128>()));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        let guard = Self(tmp);
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(guard)
    }
    fn publish(self, path: &Path) -> io::Result<()> {
        fs::rename(&self.0, path)?;
        sync_parent(path)
    }
}
fn sync_parent(path: &Path) -> io::Result<()> {
    File::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()
}

// A prior file may contain retired PSKs, including on a remote Hub.
// Retain it only when every old identity still has the same key.
fn preserves_links(previous: &[u8], candidate: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Link {
        id: u32,
        psk: String,
    }
    #[derive(Deserialize)]
    struct Links {
        peers: Vec<Link>,
    }
    let (Ok(old), Ok(new)) = (
        serde_json::from_slice::<Links>(previous),
        serde_json::from_slice::<Links>(candidate),
    ) else {
        return false;
    };
    old.peers
        .iter()
        .all(|p| new.peers.iter().any(|n| p.id == n.id && p.psk == n.psk))
}

impl Supervisor<'_> {
    /// Keep this lock through revision/epoch persistence. Separate writers must
    /// never interleave swaps, restarts or compensating actions.
    pub fn lock(&self) -> Result<File, String> {
        if !self.helper.is_absolute()
            || !self.helper.is_file()
            || !fs::metadata(self.helper).is_ok_and(|m| m.mode() & 0o111 != 0)
        {
            return Err(
                "configure an absolute subnetrad supervisor helper path before applying changes"
                    .into(),
            );
        }
        if let Some(parent) = self.config.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(sibling(self.config, ".lock"))
            .map_err(|e| format!("config lock: {e}"))?;
        file.try_lock()
            .map_err(|e| format!("hub config is busy: {e}"))?;
        Ok(file)
    }

    async fn run(&self, mut cmd: Command, label: &str) -> Result<(), String> {
        let result = time::timeout(
            self.timeout,
            cmd.kill_on_drop(true)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await
        .map_err(|_| format!("{label} timed out"))?
        .map_err(|e| format!("{label}: {e}"))?;
        if !result.success() {
            return Err(format!("{label} failed: {result}"));
        }
        Ok(())
    }

    async fn supervise(&self, action: &str) -> Result<(), String> {
        let mut cmd = Command::new(self.helper);
        cmd.arg(action)
            .env("SUBNETRA_CONFIG", self.config)
            .env("SUBNETRA_SOCK", self.socket);
        self.run(cmd, action).await
    }

    async fn restart(&self, bytes: &[u8]) -> Result<SubnetraStatus, String> {
        let before = match socket_identity(self.socket) {
            Ok(id) => Some(id),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.to_string()),
        };
        self.supervise("restart").await?;
        time::timeout(self.timeout, async {
            loop {
                if let Ok(id) = socket_identity(self.socket)
                    && Some(id) != before
                    && let Ok(status) = uds_status(self.socket, Duration::from_millis(500)).await
                {
                    verify(bytes, &status)?;
                    return Ok(status);
                }
                time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .map_err(|_| "no fresh verified subnetrad socket after restart".to_owned())?
    }

    /// Check the last acknowledged snapshot without restarting the service.
    pub async fn check_running(&self, bytes: &[u8]) -> Result<(), String> {
        if fs::read(self.config).map_err(|e| format!("live config: {e}"))? != bytes {
            return Err("live config differs from signed revision".into());
        }
        let status = uds_status(self.socket, self.timeout).await?;
        verify(bytes, &status)
    }

    async fn restore(&self, old: Option<&[u8]>) -> Result<(), String> {
        if let Some(bytes) = old {
            Temporary::stage(self.config, bytes)
                .and_then(|tmp| tmp.publish(self.config))
                .map_err(|e| e.to_string())?;
            self.restart(bytes).await?;
        } else {
            fs::remove_file(self.config)
                .and_then(|_| sync_parent(self.config))
                .map_err(|e| e.to_string())?;
            self.supervise("stop").await?;
            if self.socket.exists() {
                return Err("unexpected socket after stop".into());
            }
        }
        Ok(())
    }

    /// Local revision or remote epoch persistence is part of the activation.
    pub async fn apply<T>(
        &self,
        bytes: &[u8],
        commit: impl FnOnce() -> Result<T, String>,
    ) -> Result<(SubnetraStatus, T), ApplyError> {
        self.apply_with_history(bytes, true, commit).await
    }

    /// During link retirement or rotation the old configuration is available
    /// only for in-process compensation, never as a reusable .prev file.
    pub async fn apply_with_history<T>(
        &self,
        bytes: &[u8],
        retain_previous: bool,
        commit: impl FnOnce() -> Result<T, String>,
    ) -> Result<(SubnetraStatus, T), ApplyError> {
        let io_error = |e: io::Error| ApplyError::Io(e.to_string());
        if let Err(e) = socket_identity(self.socket)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(io_error(e));
        }
        let previous = match fs::read(self.config) {
            Ok(data) => Some(data),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !self.socket.exists() => None,
            Err(e) => return Err(io_error(e)),
        };
        let staged = Temporary::stage(self.config, bytes).map_err(io_error)?;
        let mut check = Command::new(self.validator);
        check.arg("--check").arg("--config").arg(&staged.0);
        self.run(check, "subnetrad --check")
            .await
            .map_err(ApplyError::Check)?;
        let backup = sibling(self.config, ".prev");
        if !retain_previous
            || previous
                .as_deref()
                .is_none_or(|old| !preserves_links(old, bytes))
        {
            match fs::remove_file(&backup) {
                Ok(()) => sync_parent(&backup).map_err(io_error)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(io_error(e)),
            }
        } else if let Some(old) = &previous {
            Temporary::stage(&backup, old)
                .and_then(|tmp| tmp.publish(&backup))
                .map_err(io_error)?;
        }
        fs::rename(&staged.0, self.config).map_err(io_error)?;
        let result = match sync_parent(self.config) {
            Ok(()) => self.restart(bytes).await,
            Err(e) => Err(e.to_string()),
        };
        let result = result.and_then(|status| {
            if fs::read(self.config).map_err(|e| e.to_string())? != bytes {
                return Err("config changed during activation".into());
            }
            commit().map(|receipt| (status, receipt))
        });
        match result {
            Ok(verified) => Ok(verified),
            Err(reason) => {
                let restored = self.restore(previous.as_deref()).await;
                let rollback_ok = restored.is_ok();
                let reason = match restored {
                    Ok(()) => reason,
                    Err(e) => format!("{reason}; recovery: {e}"),
                };
                Err(ApplyError::Activation {
                    reason,
                    rollback_ok,
                })
            }
        }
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

    #[test]
    fn rejects_unexpected_peer_and_route_drift() {
        let config=br#"{"local_id":1,"listen_ports":[18021],"peers":[{"id":3,"allowed_src":"10.70.0.3/32"}]}"#;
        let mut status=SubnetraStatus::from_json(r#"{"schema_version":1,"version":"0.11.3","mode":"raw_direct","local_id":1,"listen_port":18021,"tun":"snr0","peers":[{"id":3,"allowed_src":"10.70.0.3/32"}]}"#).unwrap();
        verify(config, &status).unwrap();
        status.peers.push(status.peers[0].clone());
        assert!(verify(config, &status).is_err());
        status.peers[1].id = 4;
        assert!(verify(config, &status).is_err());
        status.peers.pop();
        status.peers[0].lan_sources.push("192.168.1.0/24".into());
        assert!(verify(config, &status).is_err());
        status.peers.clear();
        assert!(verify(config, &status).is_err());
    }

    #[test]
    fn timeout_removes_reply_socket_and_insecure_mode_is_refused() {
        let dir = std::env::temp_dir().join(format!("sg-v1-{:08x}", rand::random::<u32>()));
        fs::create_dir(&dir).unwrap();
        let sock = dir.join("s");
        let listener = std::os::unix::net::UnixDatagram::bind(&sock).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        fs::set_permissions(&sock, fs::Permissions::from_mode(0o660)).unwrap();
        let poll = || {
            runtime
                .block_on(uds_status(&sock, Duration::from_millis(60)))
                .unwrap_err()
        };
        assert!(poll().contains("0600"));
        fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(poll().contains("timed out"));
        listener.set_nonblocking(true).unwrap();
        let (_, from) = listener.recv_from(&mut [0u8; 128]).unwrap();
        assert!(!from.as_pathname().unwrap().exists());
        fs::remove_dir_all(dir).unwrap();
    }
}

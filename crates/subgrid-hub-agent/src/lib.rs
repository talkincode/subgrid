//! Remote Hub mTLS sync agent for Subgrid M5.
//!
//! Connects to `subgrid-server` over strict TLS 1.3 mTLS, verifies Ed25519
//! signed `HubClusterSyncEnvelope` payloads, enforces monotonic HA fencing via
//! `EpochGuard` persisted across restarts, applies updates atomically with
//! `--check` + UDS `reload` + `status --json` rollback, and keeps the data plane
//! completely untouched during control-plane outages.

#![forbid(unsafe_code)]

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subgrid_core::cluster::{EpochDecision, EpochGuard, HubClusterSyncEnvelope};
use subgrid_core::signing::HubVerifyingKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::process::Command;
use tokio_rustls::TlsConnector;

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub server_url: String,
    pub ca_cert_path: PathBuf,
    pub client_cert_path: PathBuf,
    pub client_key_path: PathBuf,
    pub signing_public_key_hex: String,
    pub config_path: PathBuf,
    pub state_path: PathBuf,
    pub uds_socket: PathBuf,
    pub subnetrad_bin: PathBuf,
    pub interval_secs: u64,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentEpochState {
    pub last_epoch: i64,
    pub last_revision: i64,
    pub last_config_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SyncOutcome {
    Applied {
        epoch: i64,
        revision: i64,
        config_sha256: String,
    },
    NoOp {
        epoch: i64,
        revision: i64,
    },
    OutageKeptLive {
        reason: String,
    },
    Rejected {
        reason: String,
    },
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(1))
        .unwrap_or(1)
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let f = File::open(path)
        .map_err(|e| format!("failed to open certificate {}: {e}", path.display()))?;
    let mut reader = BufReader::new(f);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse PEM certificate {}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("certificate file {} is empty", path.display()));
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let f = File::open(path)
        .map_err(|e| format!("failed to open private key {}: {e}", path.display()))?;
    let mut reader = BufReader::new(f);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| format!("failed to parse private key {}: {e}", path.display()))?
        .ok_or_else(|| format!("private key file {} contains no key", path.display()))
}

/// Build a strict TLS 1.3-only mTLS `ClientConfig`.
pub fn build_mtls_client_config(
    ca_cert_path: &Path,
    client_cert_path: &Path,
    client_key_path: &Path,
) -> Result<Arc<ClientConfig>, String> {
    let ca_certs = load_certs(ca_cert_path)?;
    let mut roots = RootCertStore::empty();
    for ca in ca_certs {
        roots
            .add(ca)
            .map_err(|e| format!("invalid CA certificate: {e}"))?;
    }
    let client_certs = load_certs(client_cert_path)?;
    let client_key = load_key(client_key_path)?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("failed to lock client to TLS 1.3: {e}"))?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| format!("invalid client mTLS certificate/key: {e}"))?;
    Ok(Arc::new(cfg))
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "server URL must use https:// (strict TLS 1.3 mTLS)".to_owned())?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, String::new()),
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, tail) = stripped
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 authority".to_owned())?;
        let p = tail
            .strip_prefix(':')
            .map(|s| s.parse::<u16>())
            .transpose()
            .map_err(|_| "invalid port".to_owned())?
            .unwrap_or(443);
        (h.to_owned(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| "invalid port".to_owned())?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), 443)
    };
    Ok((host, port, path.trim_end_matches('/').to_owned()))
}

enum HttpCallError {
    Outage(String),
    Rejected(String),
}

async fn mtls_request(
    tls_cfg: Arc<ClientConfig>,
    server_url: &str,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), HttpCallError> {
    let (host, port, base_path) = parse_https_url(server_url).map_err(HttpCallError::Rejected)?;
    let full_path = format!("{base_path}{path}");
    let addr = format!("{host}:{port}");
    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| HttpCallError::Rejected(format!("invalid TLS server name: {host}")))?;

    let fut = async {
        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|e| HttpCallError::Outage(format!("connect {addr} failed: {e}")))?;
        let connector = TlsConnector::from(tls_cfg);
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| HttpCallError::Outage(format!("TLS 1.3 mTLS handshake failed: {e}")))?;
        let io = TokioIo::new(tls);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| HttpCallError::Outage(format!("HTTP/1.1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req_body = Full::new(Bytes::from(body.unwrap_or_default()));
        let mut builder = Request::builder()
            .method(method)
            .uri(&full_path)
            .header("Host", &addr);
        if !full_path.is_empty() {
            builder = builder.header("Content-Type", "application/json");
        }
        let req = builder
            .body(req_body)
            .map_err(|e| HttpCallError::Rejected(format!("build request failed: {e}")))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| HttpCallError::Outage(format!("HTTP request failed: {e}")))?;
        let status = resp.status().as_u16();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| HttpCallError::Outage(format!("HTTP body read failed: {e}")))?
            .to_bytes()
            .to_vec();
        Ok((status, bytes))
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| HttpCallError::Outage("control-plane request timed out".to_owned()))?
}

pub fn load_epoch_state(path: &Path) -> AgentEpochState {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<AgentEpochState>(&raw).ok())
        .unwrap_or_default()
}

fn write_file_0600_fsync(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    f.sync_all()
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

pub fn save_epoch_state(path: &Path, state: &AgentEpochState) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("serialize epoch state failed: {e}"))?;
    let tmp = sibling_path(path, ".tmp");
    write_file_0600_fsync(&tmp, &bytes)?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("atomic move of state file {} failed: {e}", path.display())
    })?;
    fsync_parent_dir(path);
    Ok(())
}

async fn send_uds_command(
    socket_path: &Path,
    command: &str,
    timeout: Duration,
) -> Result<String, String> {
    let fut = async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(|e| format!("UDS connect {} failed: {e}", socket_path.display()))?;
        stream
            .write_all(format!("{command}\n").as_bytes())
            .await
            .map_err(|e| format!("UDS write failed: {e}"))?;
        stream
            .shutdown()
            .await
            .map_err(|e| format!("UDS shutdown failed: {e}"))?;
        let mut buf = Vec::new();
        stream
            .take(1024 * 1024)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("UDS read failed: {e}"))?;
        String::from_utf8(buf)
            .map(|s| s.trim().to_owned())
            .map_err(|e| format!("UDS UTF-8 error: {e}"))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("UDS command '{command}' timed out"))?
}

async fn run_check_validator(
    bin: &Path,
    candidate: &Path,
    timeout: Duration,
) -> Result<(), String> {
    let fut = async {
        let output = Command::new(bin)
            .arg("--check")
            .arg("--config")
            .arg(candidate)
            .output()
            .await
            .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "validator --check exited with {}: {}",
                output.status,
                stderr.trim()
            ));
        }
        Ok(())
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "validator --check timed out".to_owned())?
}

async fn apply_config_atomic_with_rollback(
    cfg: &AgentConfig,
    candidate_json: &[u8],
) -> Result<(), String> {
    let timeout = Duration::from_secs(cfg.timeout_secs.max(2));
    let prev_path = sibling_path(&cfg.config_path, ".prev");
    let tmp_path = sibling_path(&cfg.config_path, ".tmp");

    let had_prev = if cfg.config_path.exists() {
        let existing =
            fs::read(&cfg.config_path).map_err(|e| format!("failed to read live config: {e}"))?;
        write_file_0600_fsync(&prev_path, &existing)?;
        true
    } else {
        false
    };

    write_file_0600_fsync(&tmp_path, candidate_json)?;
    if let Err(err) = run_check_validator(&cfg.subnetrad_bin, &tmp_path, timeout).await {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    fs::rename(&tmp_path, &cfg.config_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("atomic swap of {} failed: {e}", cfg.config_path.display())
    })?;
    fsync_parent_dir(&cfg.config_path);

    // Reload and verify status --json over UDS; roll back on any error.
    let reload_ok = async {
        let resp = send_uds_command(&cfg.uds_socket, "reload", timeout).await?;
        let lower = resp.to_ascii_lowercase();
        if resp.is_empty() || lower.starts_with("err") || lower.starts_with("fail") {
            return Err(format!("UDS reload rejected: {resp}"));
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&resp)
            && val.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
        {
            return Err(format!("UDS reload error: {resp}"));
        }
        let status_raw = send_uds_command(&cfg.uds_socket, "status --json", timeout).await?;
        let status_val: serde_json::Value = serde_json::from_str(&status_raw)
            .map_err(|e| format!("invalid status --json response: {e}"))?;
        if status_val
            .get("schema_version")
            .and_then(serde_json::Value::as_u64)
            != Some(1)
        {
            return Err("unexpected status --json schema_version".to_owned());
        }
        Ok(())
    }
    .await;

    if let Err(err) = reload_ok {
        if had_prev && prev_path.exists() {
            let _ = fs::copy(&prev_path, &cfg.config_path);
            fsync_parent_dir(&cfg.config_path);
            let _ = send_uds_command(&cfg.uds_socket, "reload", timeout).await;
        }
        return Err(format!("live reload failed and rolled back: {err}"));
    }

    Ok(())
}

async fn send_heartbeat_best_effort(
    tls_cfg: Arc<ClientConfig>,
    cfg: &AgentConfig,
    status: &str,
    epoch: i64,
    revision: i64,
    last_error: &str,
) {
    let payload = serde_json::to_vec(&json!({
        "status": status,
        "current_epoch": epoch,
        "last_applied_revision": revision,
        "last_error": last_error,
    }))
    .unwrap_or_default();
    let _ = mtls_request(
        tls_cfg,
        &cfg.server_url,
        Method::POST,
        "/api/v1/cluster/agent/heartbeat",
        Some(payload),
        Duration::from_secs(cfg.timeout_secs.max(2)),
    )
    .await;
}

/// Perform one full mTLS sync cycle with Ed25519 verification, `EpochGuard`
/// fencing, atomic UDS reload, rollback on error, and outage survival.
pub async fn sync_once(cfg: &AgentConfig) -> SyncOutcome {
    let tls_cfg = match build_mtls_client_config(
        &cfg.ca_cert_path,
        &cfg.client_cert_path,
        &cfg.client_key_path,
    ) {
        Ok(c) => c,
        Err(reason) => return SyncOutcome::Rejected { reason },
    };
    let verifying_key = match HubVerifyingKey::from_hex(&cfg.signing_public_key_hex) {
        Ok(k) => k,
        Err(e) => {
            return SyncOutcome::Rejected {
                reason: format!("invalid pinned signing public key: {e}"),
            };
        }
    };

    let mut state = load_epoch_state(&cfg.state_path);
    let timeout = Duration::from_secs(cfg.timeout_secs.max(2));

    let (status, body) = match mtls_request(
        tls_cfg.clone(),
        &cfg.server_url,
        Method::GET,
        "/api/v1/cluster/agent/sync",
        None,
        timeout,
    )
    .await
    {
        Ok(v) => v,
        Err(HttpCallError::Outage(reason)) => {
            return SyncOutcome::OutageKeptLive { reason };
        }
        Err(HttpCallError::Rejected(reason)) => {
            return SyncOutcome::Rejected { reason };
        }
    };

    if status >= 500 {
        return SyncOutcome::OutageKeptLive {
            reason: format!("control plane returned HTTP {status}; keeping live data plane"),
        };
    }
    if status != 200 {
        return SyncOutcome::Rejected {
            reason: format!(
                "control plane rejected sync with HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            ),
        };
    }

    let envelope: HubClusterSyncEnvelope = match serde_json::from_slice(&body) {
        Ok(e) => e,
        Err(e) => {
            return SyncOutcome::Rejected {
                reason: format!("invalid cluster sync envelope JSON: {e}"),
            };
        }
    };

    if let Err(e) = envelope.verify(&verifying_key, Some(now_unix())) {
        let reason = format!("Ed25519 cluster envelope verification failed: {e}");
        send_heartbeat_best_effort(
            tls_cfg,
            cfg,
            "degraded",
            state.last_epoch,
            state.last_revision,
            &reason,
        )
        .await;
        return SyncOutcome::Rejected { reason };
    }

    let decision = match EpochGuard::validate_incoming_epoch(
        state.last_epoch,
        state.last_revision,
        envelope.epoch,
        envelope.config_revision,
    ) {
        Ok(d) => d,
        Err(e) => {
            let reason = e.to_string();
            send_heartbeat_best_effort(
                tls_cfg,
                cfg,
                "degraded",
                state.last_epoch,
                state.last_revision,
                &reason,
            )
            .await;
            return SyncOutcome::Rejected { reason };
        }
    };

    if decision == EpochDecision::NoOp {
        send_heartbeat_best_effort(
            tls_cfg,
            cfg,
            "synced",
            state.last_epoch,
            state.last_revision,
            "",
        )
        .await;
        return SyncOutcome::NoOp {
            epoch: envelope.epoch,
            revision: envelope.config_revision,
        };
    }

    let pretty = match serde_json::to_vec_pretty(&envelope.config) {
        Ok(v) => v,
        Err(e) => {
            return SyncOutcome::Rejected {
                reason: format!("failed to render hub config.json: {e}"),
            };
        }
    };

    if let Err(reason) = apply_config_atomic_with_rollback(cfg, &pretty).await {
        send_heartbeat_best_effort(
            tls_cfg,
            cfg,
            "degraded",
            state.last_epoch,
            state.last_revision,
            &reason,
        )
        .await;
        return SyncOutcome::Rejected { reason };
    }

    state.last_epoch = envelope.epoch;
    state.last_revision = envelope.config_revision;
    state.last_config_sha256 = envelope.config_sha256.clone();
    if let Err(reason) = save_epoch_state(&cfg.state_path, &state) {
        return SyncOutcome::Rejected { reason };
    }

    send_heartbeat_best_effort(
        tls_cfg,
        cfg,
        "synced",
        state.last_epoch,
        state.last_revision,
        "",
    )
    .await;

    SyncOutcome::Applied {
        epoch: state.last_epoch,
        revision: state.last_revision,
        config_sha256: state.last_config_sha256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_state_persists_across_restarts() {
        let dir = std::env::temp_dir().join("subgrid-hub-agent-state-test");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("state.json");
        let st = AgentEpochState {
            last_epoch: 4,
            last_revision: 9,
            last_config_sha256: "b".repeat(64),
        };
        save_epoch_state(&path, &st).unwrap();
        assert_eq!(load_epoch_state(&path), st);
        let _ = fs::remove_dir_all(&dir);
    }
}

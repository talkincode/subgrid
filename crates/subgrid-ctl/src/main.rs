//! Client CLI and remote hub agent entry point for Subgrid.
//!
//! Supports:
//! - `subgrid-ctl doctor`: read-only host preflight
//! - `subgrid-ctl enroll` (aliases: `login`, `join`): RFC 8628 Device Flow or Scoped Pre-Auth Token onboarding
//! - `subgrid-ctl sync`: Ed25519-verified atomic `config.json` synchronization

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subgrid_core::signing::{HubVerifyingKey, SignedSyncEnvelope};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
subgrid-ctl — client onboarding and signed config sync for Subgrid

Usage:
  subgrid-ctl backup-verify --db PATH --manifest PATH --public-key HEX [--allow-stale]
  subgrid-ctl restore --backup-db PATH --manifest PATH --target-db PATH --public-key HEX [--allow-stale]
  subgrid-ctl doctor [--config PATH]
      Read-only host preflight (TUN, permissions, default config, platform)
  subgrid-ctl enroll --server URL --name NAME [OPTIONS]
      Onboard a node via RFC 8628 Device Flow (default) or Scoped Pre-Auth Token (--token)
      Options:
        --server URL           Control-plane base URL (http:// or https://)
        --name NAME            Requested node name (lowercase [a-z][a-z0-9_-]*)
        --display-name NAME    Optional display name
        --node-type TYPE       general_host | network_device | edge_node (default: general_host)
        --lan-group ID         Optional LAN group ID
        --export CIDR          Exported RFC 1918 LAN subnet (repeatable)
        --underlay CIDR        Local host underlay subnet for conflict check (repeatable)
        --token TOKEN          Scoped Pre-Auth Token (non-interactive enrollment)
        --hub-pubkey HEX       Pinned Hub Ed25519 public key (64 hex chars)
        --next-hub-pubkey HEX  Next Hub key to also trust during signing-key rollover
        --ca-cert PATH         Optional PEM CA certificate for TLS 1.3 verification
        --config PATH          Output path for Subnetra config.json (default: /etc/subnetra/config.json)
        --state PATH           Output path for subgrid-ctl sync state (default: alongside config.json)
        --poll-interval SECS   Override Device Flow polling interval (seconds)
  subgrid-ctl login ...        Alias for `subgrid-ctl enroll` (Device Flow)
  subgrid-ctl join ...         Alias for `subgrid-ctl enroll` (Pre-Auth Token)
  subgrid-ctl trust-keys --state PATH [--next-hub-pubkey HEX | --clear-next | --promote-next]
      Show or update the Hub signing keys trusted by this spoke (rollover overlap)
  subgrid-ctl sync [OPTIONS]
      Fetch and strictly verify Ed25519-signed config.json, then atomically replace local file
      Options:
        --state PATH           Path to subgrid-ctl sync state JSON
        --server URL           Override control-plane base URL
        --token SYNC_TOKEN     Override per-node Bearer sync token
        --hub-pubkey HEX       Override pinned Hub Ed25519 public key (64 hex chars)
        --next-hub-pubkey HEX  Override the trusted next Hub key (rollover overlap)
        --config PATH          Override target Subnetra config.json path
        --ca-cert PATH         Optional PEM CA certificate for TLS 1.3 verification
  subgrid-ctl hub-agent        [M5] mTLS remote hub agent
  subgrid-ctl --version | --help
";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CtlState {
    pub server: String,
    pub node_id: String,
    pub node_name: String,
    pub sync_token: String,
    pub hub_public_key: String,
    pub hub_key_id: String,
    /// Optional next Hub Ed25519 public key trusted during a signing-key rollover
    /// overlap window (set explicitly via --next-hub-pubkey or trust-keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hub_public_key: Option<String>,
    pub config_path: String,
    #[serde(default)]
    pub ca_cert: Option<String>,
}

#[derive(Clone, Debug)]
struct HttpResponse {
    status: u16,
    body: String,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(1))
        .unwrap_or(1)
}

fn default_state_path(config_path: &Path) -> PathBuf {
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join("subgrid-ctl.state.json")
}

/// Atomically write a file with strict 0600 permissions on Unix, keeping a .prev
/// backup of any existing file and restoring it if the replacement fails.
pub fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }

    let tmp_path = path.with_extension("json.tmp");
    let prev_path = path.with_extension("json.prev");

    // Preserve previous known-good config for rollback if present.
    let had_existing = path.exists();
    if had_existing {
        let existing = fs::read(path)
            .map_err(|e| format!("failed to read existing {}: {e}", path.display()))?;
        write_0600_and_fsync(&prev_path, &existing)?;
    }

    if let Err(err) = write_0600_and_fsync(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        if had_existing && prev_path.exists() {
            let _ = fs::rename(&prev_path, path);
        }
        return Err(format!(
            "failed to atomically replace {}: {e}",
            path.display()
        ));
    }

    Ok(())
}

fn write_0600_and_fsync(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to fsync {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to fsync {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Strictly verify a SignedSyncEnvelope against a pinned HubVerifyingKey, and only
/// if verification succeeds, atomically write the verified Subnetra config.json.
pub fn verify_and_apply_sync_envelope(
    envelope: &SignedSyncEnvelope,
    pinned_key: &HubVerifyingKey,
    config_path: &Path,
    now: i64,
) -> Result<(), String> {
    verify_and_apply_sync_envelope_multi(
        envelope,
        std::slice::from_ref(pinned_key),
        config_path,
        now,
    )
    .map(|_| ())
}

/// Verifies an envelope against the pinned key first, then any explicitly trusted
/// next key (rollover overlap). Returns the index of the key that verified it.
pub fn verify_and_apply_sync_envelope_multi(
    envelope: &SignedSyncEnvelope,
    trusted_keys: &[HubVerifyingKey],
    config_path: &Path,
    now: i64,
) -> Result<usize, String> {
    let mut errors = Vec::new();
    let mut matched = None;
    for (idx, key) in trusted_keys.iter().enumerate() {
        match key.verify_sync_envelope(envelope, Some(now)) {
            Ok(()) => {
                matched = Some(idx);
                break;
            }
            Err(e) => errors.push(format!("key_id={}: {e}", key.key_id())),
        }
    }
    let Some(idx) = matched else {
        return Err(format!(
            "signature verification rejected: {}",
            errors.join("; ")
        ));
    };

    let mut pretty = serde_json::to_vec_pretty(&envelope.config)
        .map_err(|e| format!("failed to serialize verified config: {e}"))?;
    pretty.push(b'\n');
    write_file_atomic_0600(config_path, &pretty)?;
    Ok(idx)
}

fn build_tls_connector(ca_cert_path: Option<&Path>) -> Result<TlsConnector, String> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(path) = ca_cert_path {
        let raw = fs::read(path)
            .map_err(|e| format!("failed to read CA cert {}: {e}", path.display()))?;
        let mut cursor = std::io::Cursor::new(raw);
        let certs: Vec<_> = rustls_pemfile::certs(&mut cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid PEM CA cert {}: {e}", path.display()))?;
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| format!("failed to add CA cert: {e}"))?;
        }
    }
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("failed to configure TLS 1.3: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn http_json_request(
    method: Method,
    base_url: &str,
    path: &str,
    bearer_token: Option<&str>,
    body_json: Option<&serde_json::Value>,
    ca_cert: Option<&Path>,
) -> Result<HttpResponse, String> {
    let full_url = format!("{}{}", base_url.trim_end_matches('/'), path);
    let uri: Uri = full_url
        .parse()
        .map_err(|e| format!("invalid URL '{full_url}': {e}"))?;
    let scheme = uri.scheme_str().unwrap_or("http");
    let host = uri
        .host()
        .ok_or_else(|| format!("URL missing host: {full_url}"))?
        .to_owned();
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());

    let host_header = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let body_bytes = match body_json {
        Some(v) => serde_json::to_vec(v).map_err(|e| format!("JSON encode error: {e}"))?,
        None => Vec::new(),
    };

    let mut builder = Request::builder()
        .method(method)
        .uri(&path_and_query)
        .header("host", &host_header)
        .header("accept", "application/json");
    if body_json.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    if let Some(tok) = bearer_token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = builder
        .body(Full::new(Bytes::from(body_bytes)))
        .map_err(|e| format!("failed to build HTTP request: {e}"))?;

    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("failed to connect to {host}:{port}: {e}"))?;

    let resp = if scheme == "https" {
        let connector = build_tls_connector(ca_cert)?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("invalid TLS server name: {host}"))?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS 1.3 handshake failed: {e}"))?;
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("HTTP/1.1 handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?
    } else {
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("HTTP/1.1 handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?
    };

    let status = resp.status().as_u16();
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("failed to read response body: {e}"))?;
    let body = String::from_utf8_lossy(&collected.to_bytes()).into_owned();
    Ok(HttpResponse { status, body })
}

async fn fetch_hub_verifying_key(
    server: &str,
    pinned_hex: Option<&str>,
    ca_cert: Option<&Path>,
) -> Result<HubVerifyingKey, String> {
    if let Some(hex) = pinned_hex {
        return HubVerifyingKey::from_hex(hex).map_err(|e| format!("invalid --hub-pubkey: {e}"));
    }
    let resp = http_json_request(
        Method::GET,
        server,
        "/api/v1/sync/public-key",
        None,
        None,
        ca_cert,
    )
    .await?;
    if resp.status != 200 {
        return Err(format!(
            "failed to fetch hub public key (HTTP {}): {}",
            resp.status, resp.body
        ));
    }
    let v: serde_json::Value =
        serde_json::from_str(&resp.body).map_err(|e| format!("invalid public-key JSON: {e}"))?;
    let hex = v
        .get("public_key")
        .and_then(|s| s.as_str())
        .ok_or_else(|| "server public-key response missing 'public_key'".to_owned())?;
    HubVerifyingKey::from_hex(hex).map_err(|e| format!("invalid server Ed25519 public key: {e}"))
}

#[derive(Default)]
struct EnrollArgs {
    server: Option<String>,
    name: Option<String>,
    display_name: Option<String>,
    node_type: String,
    lan_group: Option<String>,
    exports: Vec<String>,
    underlays: Vec<String>,
    token: Option<String>,
    hub_pubkey: Option<String>,
    next_hub_pubkey: Option<String>,
    ca_cert: Option<PathBuf>,
    config_path: PathBuf,
    state_path: Option<PathBuf>,
    poll_interval_secs: Option<u64>,
}

fn parse_enroll_args(args: &[String]) -> Result<EnrollArgs, String> {
    let mut out = EnrollArgs {
        node_type: "general_host".to_owned(),
        config_path: PathBuf::from("/etc/subnetra/config.json"),
        ..Default::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--server" => {
                i += 1;
                out.server = Some(args.get(i).ok_or("--server requires a URL")?.clone());
            }
            "--name" => {
                i += 1;
                out.name = Some(args.get(i).ok_or("--name requires a value")?.clone());
            }
            "--display-name" => {
                i += 1;
                out.display_name = Some(
                    args.get(i)
                        .ok_or("--display-name requires a value")?
                        .clone(),
                );
            }
            "--node-type" => {
                i += 1;
                out.node_type = args.get(i).ok_or("--node-type requires a value")?.clone();
            }
            "--lan-group" => {
                i += 1;
                out.lan_group = Some(args.get(i).ok_or("--lan-group requires a value")?.clone());
            }
            "--export" => {
                i += 1;
                out.exports
                    .push(args.get(i).ok_or("--export requires a CIDR")?.clone());
            }
            "--underlay" => {
                i += 1;
                out.underlays
                    .push(args.get(i).ok_or("--underlay requires a CIDR")?.clone());
            }
            "--token" => {
                i += 1;
                out.token = Some(args.get(i).ok_or("--token requires a value")?.clone());
            }
            "--hub-pubkey" => {
                i += 1;
                out.hub_pubkey = Some(args.get(i).ok_or("--hub-pubkey requires hex")?.clone());
            }
            "--next-hub-pubkey" => {
                i += 1;
                out.next_hub_pubkey =
                    Some(args.get(i).ok_or("--next-hub-pubkey requires hex")?.clone());
            }
            "--ca-cert" => {
                i += 1;
                out.ca_cert = Some(PathBuf::from(
                    args.get(i).ok_or("--ca-cert requires a path")?,
                ));
            }
            "--config" => {
                i += 1;
                out.config_path = PathBuf::from(args.get(i).ok_or("--config requires a path")?);
            }
            "--state" => {
                i += 1;
                out.state_path = Some(PathBuf::from(args.get(i).ok_or("--state requires a path")?));
            }
            "--poll-interval" => {
                i += 1;
                let raw = args.get(i).ok_or("--poll-interval requires seconds")?;
                out.poll_interval_secs = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --poll-interval: {raw}"))?,
                );
            }
            other => return Err(format!("unknown enroll option: {other}")),
        }
        i += 1;
    }
    if out.server.is_none() {
        return Err("--server URL is required".to_owned());
    }
    if out.name.is_none() {
        return Err("--name NAME is required".to_owned());
    }
    Ok(out)
}

async fn run_enroll(args: &[String]) -> Result<(), String> {
    let opts = parse_enroll_args(args)?;
    let server = opts
        .server
        .as_deref()
        .ok_or_else(|| "--server URL is required".to_owned())?;
    let name = opts
        .name
        .as_deref()
        .ok_or_else(|| "--name NAME is required".to_owned())?;
    let ca_cert = opts.ca_cert.as_deref();
    let state_path = opts
        .state_path
        .clone()
        .unwrap_or_else(|| default_state_path(&opts.config_path));

    let pinned_key = fetch_hub_verifying_key(server, opts.hub_pubkey.as_deref(), ca_cert).await?;

    let (node_id, node_name, sync_token, signed_config): (
        String,
        String,
        String,
        SignedSyncEnvelope,
    ) = if let Some(token) = opts.token.as_deref() {
        // Non-interactive Scoped Pre-Auth Token enrollment
        let payload = serde_json::json!({
            "name": name,
            "display_name": opts.display_name,
            "node_type": opts.node_type,
            "lan_group_id": opts.lan_group,
            "exported_subnets": opts.exports,
            "underlay_subnets": opts.underlays,
        });
        let resp = http_json_request(
            Method::POST,
            server,
            "/api/v1/enroll",
            Some(token),
            Some(&payload),
            ca_cert,
        )
        .await?;
        if resp.status != 201 {
            return Err(format!(
                "pre-auth enrollment failed (HTTP {}): {}",
                resp.status, resp.body
            ));
        }
        let body: serde_json::Value = serde_json::from_str(&resp.body)
            .map_err(|e| format!("invalid enroll response JSON: {e}"))?;
        let node_id = body["node"]["id"]
            .as_str()
            .ok_or("enroll response missing node.id")?
            .to_owned();
        let node_name = body["node"]["name"]
            .as_str()
            .ok_or("enroll response missing node.name")?
            .to_owned();
        let sync_token = body["sync_token"]
            .as_str()
            .ok_or("enroll response missing sync_token")?
            .to_owned();
        let signed_config: SignedSyncEnvelope =
            serde_json::from_value(body["signed_config"].clone())
                .map_err(|e| format!("invalid signed_config envelope: {e}"))?;
        (node_id, node_name, sync_token, signed_config)
    } else {
        // Interactive RFC 8628 Device Flow onboarding
        let start_payload = serde_json::json!({
            "requested_name": name,
            "display_name": opts.display_name,
            "node_type": opts.node_type,
            "lan_group_id": opts.lan_group,
            "exported_subnets": opts.exports,
            "underlay_subnets": opts.underlays,
        });
        let start_resp = http_json_request(
            Method::POST,
            server,
            "/api/v1/device-flow/start",
            None,
            Some(&start_payload),
            ca_cert,
        )
        .await?;
        if start_resp.status != 201 {
            return Err(format!(
                "device-flow start failed (HTTP {}): {}",
                start_resp.status, start_resp.body
            ));
        }
        let start_json: serde_json::Value = serde_json::from_str(&start_resp.body)
            .map_err(|e| format!("invalid device-flow start JSON: {e}"))?;
        let device_code = start_json["device_code"]
            .as_str()
            .ok_or("device-flow start missing device_code")?
            .to_owned();
        let user_code = start_json["user_code"]
            .as_str()
            .ok_or("device-flow start missing user_code")?;
        let verification_uri = start_json["verification_uri"]
            .as_str()
            .unwrap_or("(open console /console/onboarding)");
        let server_interval = start_json["interval"].as_u64().unwrap_or(5).max(1);
        let interval = opts.poll_interval_secs.unwrap_or(server_interval).max(1);

        println!("Device Flow started:");
        println!("  User Code        : {user_code}");
        println!("  Verification URI : {verification_uri}");
        println!(
            "  Pinned Hub Key   : {} (id={})",
            pinned_key.to_hex(),
            pinned_key.key_id()
        );
        println!("Waiting for operator approval...");

        loop {
            let poll_resp = http_json_request(
                Method::POST,
                server,
                "/api/v1/device-flow/poll",
                None,
                Some(&serde_json::json!({ "device_code": device_code })),
                ca_cert,
            )
            .await?;
            let poll_json: serde_json::Value =
                serde_json::from_str(&poll_resp.body).unwrap_or_else(|_| serde_json::json!({}));

            if poll_resp.status == 200 {
                let node_id = poll_json["node"]["id"]
                    .as_str()
                    .ok_or("poll response missing node.id")?
                    .to_owned();
                let node_name = poll_json["node"]["name"]
                    .as_str()
                    .ok_or("poll response missing node.name")?
                    .to_owned();
                let sync_token = poll_json["sync_token"]
                    .as_str()
                    .ok_or("poll response missing sync_token")?
                    .to_owned();
                let signed_config: SignedSyncEnvelope =
                    serde_json::from_value(poll_json["signed_config"].clone())
                        .map_err(|e| format!("invalid signed_config envelope: {e}"))?;
                break (node_id, node_name, sync_token, signed_config);
            }

            let code = poll_json["code"]
                .as_str()
                .or_else(|| poll_json["error"].as_str())
                .unwrap_or("unknown_error");
            match code {
                "authorization_pending" => {
                    tokio::time::sleep(Duration::from_secs(interval)).await;
                }
                "expired_token" => {
                    return Err("device authorization request expired".to_owned());
                }
                "access_denied" => {
                    return Err("device authorization request was denied by operator".to_owned());
                }
                _ => {
                    return Err(format!(
                        "device-flow poll failed (HTTP {}): {}",
                        poll_resp.status, poll_resp.body
                    ));
                }
            }
        }
    };

    let next_key = match opts.next_hub_pubkey.as_deref() {
        Some(hex) => Some(
            HubVerifyingKey::from_hex(hex)
                .map_err(|e| format!("invalid --next-hub-pubkey: {e}"))?,
        ),
        None => None,
    };
    let mut trusted = vec![pinned_key.clone()];
    trusted.extend(next_key.iter().cloned());
    verify_and_apply_sync_envelope_multi(&signed_config, &trusted, &opts.config_path, now_unix())?;

    let ctl_state = CtlState {
        server: server.to_owned(),
        node_id: node_id.clone(),
        node_name: node_name.clone(),
        sync_token,
        hub_public_key: pinned_key.to_hex(),
        hub_key_id: pinned_key.key_id(),
        next_hub_public_key: next_key.as_ref().map(HubVerifyingKey::to_hex),
        config_path: opts.config_path.display().to_string(),
        ca_cert: opts.ca_cert.as_ref().map(|p| p.display().to_string()),
    };
    let mut state_bytes = serde_json::to_vec_pretty(&ctl_state)
        .map_err(|e| format!("failed to encode ctl state: {e}"))?;
    state_bytes.push(b'\n');
    write_file_atomic_0600(&state_path, &state_bytes)?;

    println!(
        "Enrolled node '{}' (id={}) with verified Ed25519 signature (key_id={})",
        node_name,
        node_id,
        pinned_key.key_id()
    );
    println!("  config : {}", opts.config_path.display());
    println!("  state  : {}", state_path.display());
    Ok(())
}

async fn run_sync(args: &[String]) -> Result<(), String> {
    let mut state_path: Option<PathBuf> = None;
    let mut server_override: Option<String> = None;
    let mut token_override: Option<String> = None;
    let mut pubkey_override: Option<String> = None;
    let mut next_pubkey_override: Option<String> = None;
    let mut config_override: Option<PathBuf> = None;
    let mut ca_cert_override: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => {
                i += 1;
                state_path = Some(PathBuf::from(args.get(i).ok_or("--state requires a path")?));
            }
            "--server" => {
                i += 1;
                server_override = Some(args.get(i).ok_or("--server requires a URL")?.clone());
            }
            "--token" => {
                i += 1;
                token_override = Some(args.get(i).ok_or("--token requires a token")?.clone());
            }
            "--hub-pubkey" => {
                i += 1;
                pubkey_override = Some(args.get(i).ok_or("--hub-pubkey requires hex")?.clone());
            }
            "--next-hub-pubkey" => {
                i += 1;
                next_pubkey_override =
                    Some(args.get(i).ok_or("--next-hub-pubkey requires hex")?.clone());
            }
            "--config" => {
                i += 1;
                config_override = Some(PathBuf::from(
                    args.get(i).ok_or("--config requires a path")?,
                ));
            }
            "--ca-cert" => {
                i += 1;
                ca_cert_override = Some(PathBuf::from(
                    args.get(i).ok_or("--ca-cert requires a path")?,
                ));
            }
            other => return Err(format!("unknown sync option: {other}")),
        }
        i += 1;
    }

    let loaded_state: Option<CtlState> = if let Some(path) = state_path.as_deref() {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read state file {}: {e}", path.display()))?;
        let st: CtlState = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid state JSON {}: {e}", path.display()))?;
        Some(st)
    } else {
        None
    };

    let server = server_override
        .or_else(|| loaded_state.as_ref().map(|s| s.server.clone()))
        .ok_or("missing --server (or --state)")?;
    let sync_token = token_override
        .or_else(|| loaded_state.as_ref().map(|s| s.sync_token.clone()))
        .ok_or("missing --token (or --state)")?;
    let explicit_pubkey = pubkey_override.is_some();
    let pubkey_hex = pubkey_override
        .or_else(|| loaded_state.as_ref().map(|s| s.hub_public_key.clone()))
        .ok_or("missing --hub-pubkey (or --state) — pinned Hub Ed25519 key is required for sync")?;
    let config_path = config_override
        .or_else(|| loaded_state.as_ref().map(|s| PathBuf::from(&s.config_path)))
        .unwrap_or_else(|| PathBuf::from("/etc/subnetra/config.json"));
    let ca_cert = ca_cert_override.or_else(|| {
        loaded_state
            .as_ref()
            .and_then(|s| s.ca_cert.as_ref().map(PathBuf::from))
    });

    let pinned_key = HubVerifyingKey::from_hex(&pubkey_hex)
        .map_err(|e| format!("invalid pinned hub public key: {e}"))?;

    let resp = http_json_request(
        Method::GET,
        &server,
        "/api/v1/sync/config",
        Some(&sync_token),
        None,
        ca_cert.as_deref(),
    )
    .await?;
    if resp.status != 200 {
        return Err(format!(
            "config sync denied (HTTP {}): {}",
            resp.status, resp.body
        ));
    }

    let envelope: SignedSyncEnvelope = serde_json::from_str(&resp.body)
        .map_err(|e| format!("invalid signed sync envelope JSON: {e}"))?;
    let next_hex = next_pubkey_override.or_else(|| {
        loaded_state
            .as_ref()
            .and_then(|s| s.next_hub_public_key.clone())
    });
    let next_key = match next_hex.as_deref() {
        Some(hex) => Some(
            HubVerifyingKey::from_hex(hex)
                .map_err(|e| format!("invalid next hub public key: {e}"))?,
        ),
        None => None,
    };
    let mut trusted = vec![pinned_key.clone()];
    trusted.extend(next_key.iter().cloned());
    let matched =
        verify_and_apply_sync_envelope_multi(&envelope, &trusted, &config_path, now_unix())?;

    // Rollover completion: when the envelope verified under the trusted next key,
    // promote it to the pinned key and remember the old key as the overlap fallback.
    if matched == 1
        && let (Some(path), Some(mut st), Some(next)) = (
            state_path.as_deref(),
            loaded_state.clone(),
            next_key.as_ref(),
        )
        && !explicit_pubkey
    {
        st.next_hub_public_key = Some(st.hub_public_key.clone());
        st.hub_public_key = next.to_hex();
        st.hub_key_id = next.key_id();
        let mut bytes = serde_json::to_vec_pretty(&st)
            .map_err(|e| format!("failed to encode ctl state: {e}"))?;
        bytes.push(b'\n');
        write_file_atomic_0600(path, &bytes)?;
        println!(
            "Hub signing key rollover detected: promoted next key {} to pinned (previous key kept for overlap)",
            next.key_id()
        );
    }

    println!(
        "Synced verified config for '{}' (v{}, hub rev {}, key_id={}) -> {}",
        envelope.node_name,
        envelope.config_version,
        envelope.hub_revision,
        envelope.key_id,
        config_path.display()
    );
    Ok(())
}

fn run_doctor(args: &[String]) -> i32 {
    let mut cfg_path = PathBuf::from("/etc/subnetra/config.json");
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--config"
            && let Some(p) = args.get(i + 1)
        {
            cfg_path = PathBuf::from(p);
            i += 2;
            continue;
        }
        i += 1;
    }

    println!("subgrid-ctl v{VERSION} host preflight (read-only)");
    let tun_present = Path::new("/dev/net/tun").exists();
    println!(
        "  /dev/net/tun : {}",
        if tun_present {
            "present"
        } else {
            "absent (normal on macOS or unprivileged container)"
        }
    );
    let cfg_present = cfg_path.exists();
    println!(
        "  config path  : {} ({})",
        cfg_path.display(),
        if cfg_present {
            "found"
        } else {
            "not yet provisioned"
        }
    );
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    println!("  platform     : {os}/{arch}");
    println!(
        "  default mtu  : general_host={} network_device={} edge_node={}",
        subgrid_core::NodeType::GeneralHost.default_mtu(),
        subgrid_core::NodeType::NetworkDevice.default_mtu(),
        subgrid_core::NodeType::EdgeNode.default_mtu(),
    );
    0
}

fn run_backup_verify(args: &[String]) -> Result<(), String> {
    let mut db_path: Option<PathBuf> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut public_key: Option<String> = None;
    let mut allow_stale = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => {
                i += 1;
                db_path = Some(PathBuf::from(args.get(i).ok_or("--db requires a path")?));
            }
            "--manifest" => {
                i += 1;
                manifest_path = Some(PathBuf::from(
                    args.get(i).ok_or("--manifest requires a path")?,
                ));
            }
            "--public-key" => {
                i += 1;
                public_key = Some(
                    args.get(i)
                        .ok_or("--public-key requires 64 hex chars")?
                        .clone(),
                );
            }
            "--allow-stale" => allow_stale = true,
            other => return Err(format!("unknown argument for backup-verify: {other}")),
        }
        i += 1;
    }

    let db = db_path.ok_or("--db is required")?;
    let manifest = manifest_path.ok_or("--manifest is required")?;
    let pk_hex = public_key.ok_or("--public-key is required")?;
    let vk = HubVerifyingKey::from_hex(&pk_hex).map_err(|e| e.to_string())?;

    let report = subgrid_store::backup::verify_backup_files(
        &db,
        &manifest,
        &vk,
        subgrid_store::LATEST_SCHEMA_VERSION,
        None,
        None,
        allow_stale,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    Ok(())
}

fn run_restore(args: &[String]) -> Result<(), String> {
    let mut backup_db: Option<PathBuf> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut target_db: Option<PathBuf> = None;
    let mut public_key: Option<String> = None;
    let mut allow_stale = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--backup-db" => {
                i += 1;
                backup_db = Some(PathBuf::from(
                    args.get(i).ok_or("--backup-db requires a path")?,
                ));
            }
            "--manifest" => {
                i += 1;
                manifest_path = Some(PathBuf::from(
                    args.get(i).ok_or("--manifest requires a path")?,
                ));
            }
            "--target-db" => {
                i += 1;
                target_db = Some(PathBuf::from(
                    args.get(i).ok_or("--target-db requires a path")?,
                ));
            }
            "--public-key" => {
                i += 1;
                public_key = Some(
                    args.get(i)
                        .ok_or("--public-key requires 64 hex chars")?
                        .clone(),
                );
            }
            "--allow-stale" => allow_stale = true,
            other => return Err(format!("unknown argument for restore: {other}")),
        }
        i += 1;
    }

    let bkp = backup_db.ok_or("--backup-db is required")?;
    let manifest = manifest_path.ok_or("--manifest is required")?;
    let target = target_db.ok_or("--target-db is required")?;
    let pk_hex = public_key.ok_or("--public-key is required")?;
    let vk = HubVerifyingKey::from_hex(&pk_hex).map_err(|e| e.to_string())?;

    let report =
        subgrid_store::backup::restore_verified_backup(&bkp, &manifest, &target, &vk, allow_stale)
            .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("--version" | "-V") => {
            println!("subgrid-ctl v{VERSION}");
            0
        }
        Some("--help" | "-h") | None => {
            print!("{USAGE}");
            0
        }
        Some("doctor") => run_doctor(&args[1..]),
        Some("enroll" | "login" | "join") => match run_enroll(&args[1..]).await {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("subgrid-ctl enroll error: {err}");
                1
            }
        },
        Some("sync") => match run_sync(&args[1..]).await {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("subgrid-ctl sync error: {err}");
                1
            }
        },
        Some("backup-verify") => match run_backup_verify(&args[1..]) {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("subgrid-ctl backup-verify error: {err}");
                1
            }
        },
        Some("restore") => match run_restore(&args[1..]) {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("subgrid-ctl restore error: {err}");
                1
            }
        },
        Some("trust-keys") => match run_trust_keys(&args[1..]) {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("subgrid-ctl trust-keys error: {err}");
                1
            }
        },
        Some("hub-agent") => {
            eprintln!(
                "subgrid-ctl: use the dedicated `subgrid-hub-agent` binary for remote Hub mTLS sync."
            );
            2
        }
        Some(other) => {
            eprintln!("subgrid-ctl: unknown command `{other}`\n\n{USAGE}");
            2
        }
    };
    ExitCode::from(code as u8)
}

fn run_trust_keys(args: &[String]) -> Result<(), String> {
    let mut state_path: Option<PathBuf> = None;
    let mut next: Option<String> = None;
    let mut clear_next = false;
    let mut promote_next = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => {
                i += 1;
                state_path = Some(PathBuf::from(args.get(i).ok_or("--state requires a path")?));
            }
            "--next-hub-pubkey" => {
                i += 1;
                next = Some(args.get(i).ok_or("--next-hub-pubkey requires hex")?.clone());
            }
            "--clear-next" => clear_next = true,
            "--promote-next" => promote_next = true,
            other => return Err(format!("unknown trust-keys option: {other}")),
        }
        i += 1;
    }
    let path = state_path.ok_or("--state PATH is required")?;
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read state file {}: {e}", path.display()))?;
    let mut st: CtlState = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid state JSON {}: {e}", path.display()))?;
    let pinned = HubVerifyingKey::from_hex(&st.hub_public_key)
        .map_err(|e| format!("invalid pinned hub public key in state: {e}"))?;

    let mutations =
        usize::from(next.is_some()) + usize::from(clear_next) + usize::from(promote_next);
    if mutations > 1 {
        return Err("pass only one of --next-hub-pubkey, --clear-next, --promote-next".to_owned());
    }
    let mut changed = false;
    if let Some(hex) = next {
        let key = HubVerifyingKey::from_hex(&hex)
            .map_err(|e| format!("invalid --next-hub-pubkey: {e}"))?;
        if key == pinned {
            return Err("next hub public key is identical to the pinned key".to_owned());
        }
        st.next_hub_public_key = Some(key.to_hex());
        changed = true;
    } else if clear_next {
        st.next_hub_public_key = None;
        changed = true;
    } else if promote_next {
        let Some(n) = st.next_hub_public_key.clone() else {
            return Err("no next hub public key is configured".to_owned());
        };
        let key = HubVerifyingKey::from_hex(&n)
            .map_err(|e| format!("invalid next hub public key in state: {e}"))?;
        st.next_hub_public_key = Some(st.hub_public_key.clone());
        st.hub_public_key = key.to_hex();
        st.hub_key_id = key.key_id();
        changed = true;
    }
    if changed {
        let mut bytes = serde_json::to_vec_pretty(&st)
            .map_err(|e| format!("failed to encode ctl state: {e}"))?;
        bytes.push(b'\n');
        write_file_atomic_0600(&path, &bytes)?;
    }
    let pinned = HubVerifyingKey::from_hex(&st.hub_public_key)
        .map_err(|e| format!("invalid pinned hub public key in state: {e}"))?;
    println!(
        "pinned hub key : {} (key_id={})",
        pinned.to_hex(),
        pinned.key_id()
    );
    match st.next_hub_public_key.as_deref() {
        Some(n) => {
            let key = HubVerifyingKey::from_hex(n)
                .map_err(|e| format!("invalid next hub public key in state: {e}"))?;
            println!(
                "next hub key   : {} (key_id={})",
                key.to_hex(),
                key.key_id()
            );
        }
        None => println!("next hub key   : (none)"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use subgrid_core::crypto::generate_psk_hex;
    use subgrid_core::signing::{HubSigningKey, SyncEnvelopeInput};
    use subgrid_core::{Ipv4Cidr, NodeType, SpokeBundleInput, build_spoke_config};

    fn make_signed_envelope(sk: &HubSigningKey, mtu: u16) -> SignedSyncEnvelope {
        let cfg = build_spoke_config(&SpokeBundleInput {
            hub_id: "hub-default".to_owned(),
            hub_local_id: 1,
            hub_endpoint: "203.0.113.10:18020".to_owned(),
            virtual_subnet: Ipv4Cidr::parse_rfc1918("10.70.0.0/24").unwrap(),
            obfuscate: true,
            node_name: "edge-sync-test".to_owned(),
            node_type: NodeType::EdgeNode,
            peer_id: 5,
            overlay_ip: Ipv4Cidr::parse_rfc1918("10.70.0.5/32").unwrap(),
            mtu,
            psk: generate_psk_hex(),
            local_routes: vec!["192.168.40.0/24".to_owned()],
            remote_routes: vec![],
        })
        .unwrap();
        sk.sign_sync_envelope(SyncEnvelopeInput {
            hub_id: "hub-default".to_owned(),
            peer_id: 5,
            node_id: "node-test".to_owned(),
            node_name: "edge-sync-test".to_owned(),
            config_version: 1,
            hub_revision: 1,
            issued_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            config: cfg,
        })
        .unwrap()
    }

    #[test]
    fn verify_and_apply_rejects_tampered_payload_without_touching_existing_file() {
        let dir = std::env::temp_dir().join(format!("subgrid-ctl-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let cfg_path = dir.join("config.json");

        let sk = HubSigningKey::generate();
        let vk = sk.verifying_key();
        let other_vk = HubSigningKey::generate().verifying_key();

        // First valid sync writes 0600 config.json.
        let env1 = make_signed_envelope(&sk, 1400);
        verify_and_apply_sync_envelope(&env1, &vk, &cfg_path, 1_700_000_050).unwrap();
        let original_bytes = fs::read(&cfg_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Tampered payload must be rejected and leave original config.json untouched.
        let mut tampered = make_signed_envelope(&sk, 1280);
        tampered.config.local_tun_mtu = 1200;
        assert!(verify_and_apply_sync_envelope(&tampered, &vk, &cfg_path, 1_700_000_060).is_err());
        assert_eq!(fs::read(&cfg_path).unwrap(), original_bytes);

        // Wrong pinned public key must be rejected and leave original config.json untouched.
        let env2 = make_signed_envelope(&sk, 1360);
        assert!(
            verify_and_apply_sync_envelope(&env2, &other_vk, &cfg_path, 1_700_000_060).is_err()
        );
        assert_eq!(fs::read(&cfg_path).unwrap(), original_bytes);

        // Valid updated envelope atomically replaces config.json and keeps .prev backup.
        verify_and_apply_sync_envelope(&env2, &vk, &cfg_path, 1_700_000_070).unwrap();
        assert_ne!(fs::read(&cfg_path).unwrap(), original_bytes);
        assert_eq!(
            fs::read(cfg_path.with_extension("json.prev")).unwrap(),
            original_bytes
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_key_verification_accepts_pinned_or_trusted_next_key_only() {
        let dir = std::env::temp_dir().join(format!("subgrid-ctl-rollover-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let cfg_path = dir.join("rollover-config.json");
        let old = HubSigningKey::generate();
        let new = HubSigningKey::generate();
        let rogue = HubSigningKey::generate();
        let trusted = vec![old.verifying_key(), new.verifying_key()];

        let by_old = make_signed_envelope(&old, 1400);
        assert_eq!(
            verify_and_apply_sync_envelope_multi(&by_old, &trusted, &cfg_path, 1_700_000_050)
                .unwrap(),
            0
        );
        let by_new = make_signed_envelope(&new, 1410);
        assert_eq!(
            verify_and_apply_sync_envelope_multi(&by_new, &trusted, &cfg_path, 1_700_000_050)
                .unwrap(),
            1
        );
        let before = fs::read(&cfg_path).unwrap();
        let by_rogue = make_signed_envelope(&rogue, 1420);
        assert!(
            verify_and_apply_sync_envelope_multi(&by_rogue, &trusted, &cfg_path, 1_700_000_050)
                .is_err()
        );
        assert_eq!(fs::read(&cfg_path).unwrap(), before);
        // Without the next key, the new signature is rejected (old clients stay pinned).
        assert!(
            verify_and_apply_sync_envelope(&by_new, &old.verifying_key(), &cfg_path, 1_700_000_050)
                .is_err()
        );

        // trust-keys persists and promotes the next key in state.
        let state_path = dir.join("rollover-state.json");
        let st = CtlState {
            server: "http://127.0.0.1:8443".to_owned(),
            node_id: "node-test".to_owned(),
            node_name: "edge-sync-test".to_owned(),
            sync_token: "synthetic".to_owned(),
            hub_public_key: old.public_key_hex(),
            hub_key_id: old.key_id(),
            next_hub_public_key: None,
            config_path: cfg_path.display().to_string(),
            ca_cert: None,
        };
        fs::write(&state_path, serde_json::to_vec(&st).unwrap()).unwrap();
        let sp = state_path.display().to_string();
        run_trust_keys(&[
            "--state".into(),
            sp.clone(),
            "--next-hub-pubkey".into(),
            new.public_key_hex(),
        ])
        .unwrap();
        let loaded: CtlState =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(
            loaded.next_hub_public_key.as_deref(),
            Some(new.public_key_hex().as_str())
        );
        assert!(
            run_trust_keys(&[
                "--state".into(),
                sp.clone(),
                "--next-hub-pubkey".into(),
                old.public_key_hex()
            ])
            .is_err()
        );
        run_trust_keys(&["--state".into(), sp.clone(), "--promote-next".into()]).unwrap();
        let loaded: CtlState =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(loaded.hub_public_key, new.public_key_hex());
        assert_eq!(
            loaded.next_hub_public_key.as_deref(),
            Some(old.public_key_hex().as_str())
        );
        run_trust_keys(&["--state".into(), sp.clone(), "--clear-next".into()]).unwrap();
        let loaded: CtlState =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert!(loaded.next_hub_public_key.is_none());
        // Legacy state files without next_hub_public_key still parse.
        let legacy = r#"{"server":"s","node_id":"n","node_name":"x","sync_token":"t","hub_public_key":"k","hub_key_id":"i","config_path":"c"}"#;
        let parsed: CtlState = serde_json::from_str(legacy).unwrap();
        assert!(parsed.next_hub_public_key.is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}

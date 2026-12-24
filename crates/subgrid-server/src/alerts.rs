//! v0.2 Wave 4: HMAC-signed webhook alerting.
//!
//! Optional outbound alerts (`server.alert_webhook_url`) for peer liveness state
//! transitions observed by passive diagnostics polling and for Hub reload rollbacks.
//! When `server.alert_webhook_secret_path` is configured, every delivery carries
//! `X-Subgrid-Timestamp` and `X-Subgrid-Signature-256: sha256=<hex HMAC-SHA256>`
//! computed over `"<timestamp>.<raw_json_body>"`. An in-memory, bounded cooldown map
//! keyed by `(event_type, subject_id)` suppresses alert storms from flapping peers.
//! Deliveries never follow redirects, are bounded by a timeout, and are audit-logged.

use crate::http::AppState;
use ring::hmac;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subgrid_core::crypto::encode_hex;
use subgrid_core::diagnostics::{LivenessState, RootCause};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Per-delivery network timeout (connect + TLS + write + response headers).
pub const ALERT_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum number of cooldown keys retained in memory.
pub const MAX_COOLDOWN_ENTRIES: usize = 1024;
/// Minimum length (after trimming) of a webhook signing secret.
pub const MIN_ALERT_SECRET_LEN: usize = 16;
const MAX_ALERT_SECRET_FILE_BYTES: u64 = 4096;
/// Upper bound on response bytes read from the webhook receiver.
const MAX_RESPONSE_BYTES: usize = 16 * 1024;

pub const EVENT_PEER_LIVENESS_CHANGED: &str = "peer.liveness.changed";
pub const EVENT_HUB_RELOAD_ROLLED_BACK: &str = "hub.reload.rolled_back";
pub const EVENT_ALERT_TEST: &str = "alert.test";

pub const HEADER_TIMESTAMP: &str = "X-Subgrid-Timestamp";
pub const HEADER_SIGNATURE: &str = "X-Subgrid-Signature-256";

/// Validate that a webhook URL uses the `http://` or `https://` scheme and has a host.
pub fn validate_webhook_url(url: &str) -> Result<(), String> {
    let url = url.trim();
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        r
    } else {
        return Err(format!(
            "alert webhook URL '{url}' must start with http:// or https://"
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "alert webhook URL '{url}' must contain a host and must not embed credentials"
        ));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "alert webhook URL must not contain whitespace or control characters".to_owned(),
        );
    }
    Ok(())
}

/// Load and validate the optional webhook signing secret file (regular file, mode
/// `0400`/`0600` on Unix, at least 16 trimmed characters).
pub fn load_alert_secret(path: &str) -> Result<Vec<u8>, String> {
    let p = Path::new(path);
    let meta = fs::metadata(p)
        .map_err(|e| format!("failed to stat server.alert_webhook_secret_path {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!(
            "server.alert_webhook_secret_path {path} is not a regular file"
        ));
    }
    if meta.len() > MAX_ALERT_SECRET_FILE_BYTES {
        return Err(format!(
            "server.alert_webhook_secret_path {path} is too large to be a webhook secret"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "alert webhook secret {path} has overly permissive mode {mode:04o}; expected 0400 or 0600"
            ));
        }
    }
    let raw = fs::read_to_string(p)
        .map_err(|e| format!("failed to read alert webhook secret {path}: {e}"))?;
    let secret = raw.trim();
    if secret.chars().count() < MIN_ALERT_SECRET_LEN {
        return Err(format!(
            "alert webhook secret {path} must contain at least {MIN_ALERT_SECRET_LEN} characters"
        ));
    }
    Ok(secret.as_bytes().to_vec())
}

/// Compute the `sha256=<hex>` signature value for a timestamp and raw body.
pub fn sign_payload(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(timestamp.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(body);
    format!("sha256={}", encode_hex(ctx.sign().as_ref()))
}

/// JSON body delivered to the webhook receiver.
#[derive(Clone, Debug, Serialize)]
pub struct AlertEvent {
    pub event_id: String,
    pub event_type: String,
    pub hub_id: String,
    pub occurred_at: i64,
    pub severity: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_cause_hint: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback_ok: Option<bool>,
    pub message: String,
    #[serde(skip)]
    pub subject_id: String,
}

impl AlertEvent {
    fn base(event_type: &str, hub_id: &str, occurred_at: i64, severity: &'static str) -> Self {
        Self {
            event_id: format!("{:032x}", rand::random::<u128>()),
            event_type: event_type.to_owned(),
            hub_id: hub_id.to_owned(),
            occurred_at,
            severity,
            node_id: None,
            node_name: None,
            peer_id: None,
            previous_state: None,
            new_state: None,
            root_cause_hint: None,
            rollback_ok: None,
            message: String::new(),
            subject_id: hub_id.to_owned(),
        }
    }
}

/// Peer liveness transition detected during passive diagnostics ingestion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTransition {
    pub node_id: String,
    pub node_name: String,
    pub peer_id: u32,
    pub previous_state: LivenessState,
    pub new_state: LivenessState,
    pub root_cause: RootCause,
}

/// Whether a liveness change is alert-worthy: degradations from online, drops to
/// offline, and recoveries back to online.
pub fn is_alertable_transition(prev: LivenessState, next: LivenessState) -> bool {
    use LivenessState::{Degraded, Offline, Online};
    matches!(
        (prev, next),
        (Online, Offline)
            | (Online, Degraded)
            | (Degraded, Offline)
            | (Offline, Online)
            | (Degraded, Online)
    )
}

fn severity_for(next: LivenessState) -> &'static str {
    match next {
        LivenessState::Online => "info",
        LivenessState::Degraded => "warning",
        LivenessState::Offline => "critical",
        LivenessState::Unknown => "warning",
    }
}

/// Outcome of a dispatch attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum DispatchOutcome {
    NotConfigured,
    SuppressedCooldown { retry_after_secs: i64 },
    Sent { http_status: u16 },
    Failed { error: String },
}

/// Thread-safe alert dispatcher stored in [`AppState`].
#[derive(Debug, Default)]
pub struct AlertDispatcher {
    url: Option<String>,
    secret: Option<Vec<u8>>,
    cooldown_secs: u64,
    last_sent: Mutex<HashMap<(String, String), i64>>,
}

impl AlertDispatcher {
    pub fn new(url: Option<String>, secret: Option<Vec<u8>>, cooldown_secs: u64) -> Self {
        Self {
            url: url.filter(|u| !u.trim().is_empty()),
            secret,
            cooldown_secs,
            last_sent: Mutex::new(HashMap::new()),
        }
    }

    /// Build a dispatcher from server configuration (secret already loaded and validated).
    pub fn from_config(cfg: &crate::config::ServerConfig, secret: Option<Vec<u8>>) -> Self {
        Self::new(
            cfg.alert_webhook_url.clone(),
            secret,
            cfg.alert_cooldown_secs,
        )
    }

    pub fn is_configured(&self) -> bool {
        self.url.is_some()
    }

    pub fn is_signed(&self) -> bool {
        self.secret.is_some()
    }

    pub fn cooldown_secs(&self) -> u64 {
        self.cooldown_secs
    }

    /// Redacted webhook target (scheme + authority only) for display.
    pub fn target_display(&self) -> Option<String> {
        self.url.as_ref().map(|u| {
            let u = u.trim();
            let (scheme, rest) = u.split_once("://").unwrap_or(("", u));
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            format!("{scheme}://{authority}")
        })
    }

    /// Check and record the cooldown for a key. Returns the remaining seconds if suppressed.
    fn check_cooldown(&self, event_type: &str, subject_id: &str, now: i64) -> Option<i64> {
        if self.cooldown_secs == 0 {
            return None;
        }
        let cooldown = i64::try_from(self.cooldown_secs).unwrap_or(i64::MAX);
        let mut map = match self.last_sent.lock() {
            Ok(m) => m,
            Err(poisoned) => poisoned.into_inner(),
        };
        let key = (event_type.to_owned(), subject_id.to_owned());
        if let Some(last) = map.get(&key).copied() {
            let elapsed = now.saturating_sub(last);
            if elapsed < cooldown && elapsed >= 0 {
                return Some(cooldown - elapsed);
            }
        }
        if !map.contains_key(&key) && map.len() >= MAX_COOLDOWN_ENTRIES {
            map.retain(|_, last| now.saturating_sub(*last) < cooldown);
            if map.len() >= MAX_COOLDOWN_ENTRIES
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, last)| **last)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(key, now);
        None
    }

    #[cfg(test)]
    pub fn cooldown_len(&self) -> usize {
        self.last_sent.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// Deliver an event (respecting cooldown unless `bypass_cooldown`) and audit the result.
    pub async fn dispatch(
        &self,
        state: &AppState,
        event: &AlertEvent,
        actor_id: &str,
        audit_action: &str,
        bypass_cooldown: bool,
    ) -> DispatchOutcome {
        let Some(url) = self.url.as_deref() else {
            return DispatchOutcome::NotConfigured;
        };
        if !bypass_cooldown
            && let Some(retry_after_secs) =
                self.check_cooldown(&event.event_type, &event.subject_id, event.occurred_at)
        {
            return DispatchOutcome::SuppressedCooldown { retry_after_secs };
        }
        let body = match serde_json::to_vec(event) {
            Ok(b) => b,
            Err(e) => {
                return DispatchOutcome::Failed {
                    error: format!("failed to serialize alert: {e}"),
                };
            }
        };
        let timestamp = state.now();
        let signature = self
            .secret
            .as_ref()
            .map(|s| sign_payload(s, timestamp, &body));
        let result = match tokio::time::timeout(
            ALERT_HTTP_TIMEOUT,
            post_webhook(url, &body, timestamp, signature.as_deref()),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => Err(format!(
                "webhook delivery timed out after {}s",
                ALERT_HTTP_TIMEOUT.as_secs()
            )),
        };
        let (outcome, action, audit_outcome, detail) = match result {
            Ok(status) => (
                DispatchOutcome::Sent {
                    http_status: status,
                },
                audit_action,
                "ok",
                format!(
                    "event={} subject={} delivered http_status={status} signed={}",
                    event.event_type,
                    event.subject_id,
                    signature.is_some()
                ),
            ),
            Err(error) => (
                DispatchOutcome::Failed {
                    error: error.clone(),
                },
                if audit_action == "alert.webhook.test" {
                    "alert.webhook.test"
                } else {
                    "alert.webhook.failed"
                },
                "failed",
                format!(
                    "event={} subject={} error={error}",
                    event.event_type, event.subject_id
                ),
            ),
        };
        if let Ok(store) = state.store.lock() {
            let _ = store.record_audit(
                actor_id,
                action,
                "alert",
                &event.subject_id,
                audit_outcome,
                &detail,
                state.now(),
            );
        }
        if let DispatchOutcome::Failed { error } = &outcome {
            eprintln!("alert webhook delivery failed: {detail} ({error})");
        }
        outcome
    }
}

/// Fire alerts for peer liveness transitions (spawned so polling is never delayed).
pub fn notify_peer_transitions(state: &AppState, hub_id: &str, transitions: Vec<PeerTransition>) {
    if transitions.is_empty() || !state.alerts.is_configured() {
        return;
    }
    let state = state.clone();
    let hub_id = hub_id.to_owned();
    tokio::spawn(async move {
        for t in transitions {
            let mut ev = AlertEvent::base(
                EVENT_PEER_LIVENESS_CHANGED,
                &hub_id,
                state.now(),
                severity_for(t.new_state),
            );
            ev.subject_id = t.node_id.clone();
            ev.node_id = Some(t.node_id);
            ev.node_name = Some(t.node_name.clone());
            ev.peer_id = Some(t.peer_id);
            ev.previous_state = Some(t.previous_state.as_str());
            ev.new_state = Some(t.new_state.as_str());
            ev.root_cause_hint = Some(t.root_cause.as_str());
            ev.message = format!(
                "peer {} (peer_id {}) changed from {} to {} ({})",
                t.node_name,
                t.peer_id,
                t.previous_state.as_str(),
                t.new_state.as_str(),
                t.root_cause.as_str()
            );
            let _ = state
                .alerts
                .dispatch(&state, &ev, "system", "alert.webhook.sent", false)
                .await;
        }
    });
}

/// Fire an alert when an atomic Hub reload failed and rolled back.
pub fn notify_reload_rolled_back(
    state: &AppState,
    hub_id: &str,
    actor_id: &str,
    reason: &str,
    rollback_ok: bool,
) {
    if !state.alerts.is_configured() {
        return;
    }
    let state = state.clone();
    let hub_id = hub_id.to_owned();
    let actor_id = actor_id.to_owned();
    let reason = reason.chars().take(500).collect::<String>();
    tokio::spawn(async move {
        let mut ev = AlertEvent::base(
            EVENT_HUB_RELOAD_ROLLED_BACK,
            &hub_id,
            state.now(),
            "critical",
        );
        ev.rollback_ok = Some(rollback_ok);
        ev.message = format!("hub {hub_id} reload failed and rolled back: {reason}");
        let _ = state
            .alerts
            .dispatch(&state, &ev, &actor_id, "alert.webhook.sent", false)
            .await;
    });
}

/// Build and synchronously deliver a test alert (cooldown bypassed).
pub async fn send_test_alert(state: &AppState, actor_id: &str) -> DispatchOutcome {
    let mut ev = AlertEvent::base(
        EVENT_ALERT_TEST,
        &state.cfg.default_hub.id,
        state.now(),
        "info",
    );
    ev.message = "Subgrid webhook test alert".to_owned();
    state
        .alerts
        .dispatch(state, &ev, actor_id, "alert.webhook.test", true)
        .await
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 webhook client (plain HTTP and TLS via rustls)
// ---------------------------------------------------------------------------

struct Target {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_target(url: &str) -> Result<Target, String> {
    validate_webhook_url(url)?;
    let url = url.trim();
    let (https, rest) = match url.strip_prefix("https://") {
        Some(r) => (true, r),
        None => (false, url.strip_prefix("http://").unwrap_or(url)),
    };
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => {
            let (a, p) = rest.split_at(i);
            let p = p.split('#').next().unwrap_or("");
            (
                a,
                if p.is_empty() || p.starts_with('?') {
                    format!("/{p}")
                } else {
                    p.to_owned()
                },
            )
        }
        None => (rest, "/".to_owned()),
    };
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 host in webhook URL".to_owned())?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| "invalid port in webhook URL".to_owned())?,
            None => default_port,
        };
        (h.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_owned(),
                p.parse::<u16>()
                    .map_err(|_| "invalid port in webhook URL".to_owned())?,
            ),
            None => (authority.to_owned(), default_port),
        }
    };
    if host.is_empty() {
        return Err("webhook URL host is empty".to_owned());
    }
    Ok(Target {
        https,
        host,
        port,
        path,
    })
}

async fn post_webhook(
    url: &str,
    body: &[u8],
    timestamp: i64,
    signature: Option<&str>,
) -> Result<u16, String> {
    let target = parse_target(url)?;
    let host_header = if target.host.contains(':') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: subgrid-server/{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{HEADER_TIMESTAMP}: {timestamp}\r\n",
        target.path,
        env!("CARGO_PKG_VERSION"),
        body.len(),
    );
    if let Some(sig) = signature {
        req.push_str(&format!("{HEADER_SIGNATURE}: {sig}\r\n"));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body);

    let stream = TcpStream::connect((target.host.as_str(), target.port))
        .await
        .map_err(|e| format!("connect to webhook host failed: {e}"))?;
    if target.https {
        let connector = tls_connector()?;
        let server_name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| format!("invalid TLS server name: {e}"))?;
        let mut tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| format!("webhook TLS handshake failed: {e}"))?;
        exchange(&mut tls, &bytes).await
    } else {
        let mut plain = stream;
        exchange(&mut plain, &bytes).await
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: &[u8],
) -> Result<u16, String> {
    stream
        .write_all(request)
        .await
        .map_err(|e| format!("write to webhook failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush to webhook failed: {e}"))?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read webhook response failed: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_RESPONSE_BYTES {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let status_line = head.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "webhook returned an invalid HTTP response".to_owned())?;
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("webhook responded with HTTP {status}"))
    }
}

fn tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    let mut roots = rustls::RootCertStore::empty();
    let mut loaded = 0usize;
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/usr/local/share/certs/ca-root-nss.crt",
    ] {
        if let Ok(file) = fs::File::open(path) {
            let mut reader = std::io::BufReader::new(file);
            for cert in rustls_pemfile::certs(&mut reader).flatten() {
                if roots.add(cert).is_ok() {
                    loaded += 1;
                }
            }
            if loaded > 0 {
                break;
            }
        }
    }
    if loaded == 0 {
        return Err("no system CA certificates found for https webhook delivery".to_owned());
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure webhook TLS client: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_accepts_http_https_only() {
        assert!(validate_webhook_url("https://hooks.example.com/subgrid").is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:9000/hook").is_ok());
        assert!(validate_webhook_url("ftp://example.com/x").is_err());
        assert!(validate_webhook_url("file:///etc/passwd").is_err());
        assert!(validate_webhook_url("https://").is_err());
        assert!(validate_webhook_url("https://user:pw@example.com/x").is_err());
    }

    #[test]
    fn target_parsing_defaults_ports_and_paths() {
        let t = parse_target("https://example.com").unwrap();
        assert!(t.https);
        assert_eq!(t.port, 443);
        assert_eq!(t.path, "/");
        let t = parse_target("http://127.0.0.1:18099/alerts?x=1").unwrap();
        assert_eq!(t.port, 18099);
        assert_eq!(t.path, "/alerts?x=1");
        let t = parse_target("http://[::1]:8080/h").unwrap();
        assert_eq!(t.host, "::1");
        assert_eq!(t.port, 8080);
    }

    #[test]
    fn signature_matches_reference_hmac_sha256() {
        // Reference computed independently with Python hmac/hashlib.
        let sig = sign_payload(b"0123456789abcdef", 1_700_000_000, br#"{"a":1}"#);
        assert_eq!(
            sig,
            "sha256=9eb18f493f8ec135d9eb2dad817c369bb4e9cbfa818657897a7437c1cd8c3a23"
        );
    }

    #[test]
    fn transitions_filter() {
        use LivenessState::{Degraded, Offline, Online, Unknown};
        assert!(is_alertable_transition(Online, Offline));
        assert!(is_alertable_transition(Online, Degraded));
        assert!(is_alertable_transition(Degraded, Offline));
        assert!(is_alertable_transition(Offline, Online));
        assert!(is_alertable_transition(Degraded, Online));
        assert!(!is_alertable_transition(Unknown, Online));
        assert!(!is_alertable_transition(Online, Unknown));
        assert!(!is_alertable_transition(Offline, Degraded));
    }

    #[test]
    fn cooldown_suppresses_same_key_allows_other_and_is_bounded() {
        let d = AlertDispatcher::new(Some("http://127.0.0.1:1/h".to_owned()), None, 300);
        assert_eq!(d.check_cooldown("e", "a", 1000), None);
        assert_eq!(d.check_cooldown("e", "a", 1100), Some(200));
        assert_eq!(d.check_cooldown("e", "b", 1100), None);
        assert_eq!(d.check_cooldown("f", "a", 1100), None);
        assert_eq!(d.check_cooldown("e", "a", 1300), None);
        for i in 0..(MAX_COOLDOWN_ENTRIES + 50) {
            d.check_cooldown("bulk", &format!("s{i}"), 5000 + i as i64);
        }
        assert!(d.cooldown_len() <= MAX_COOLDOWN_ENTRIES);
        let off = AlertDispatcher::new(Some("http://127.0.0.1:1/h".to_owned()), None, 0);
        assert_eq!(off.check_cooldown("e", "a", 1), None);
        assert_eq!(off.check_cooldown("e", "a", 1), None);
    }
}

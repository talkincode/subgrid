//! Server configuration parser aligned with `subgrid.example.toml`.

use serde::Deserialize;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use subgrid_core::Ipv4Cidr;
use subgrid_store::auth::DEFAULT_SESSION_TTL_SECS;

#[derive(Clone, Debug, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    /// Optional `[alerts]` table; its values override the equivalent `server.alert_*` keys.
    #[serde(default)]
    pub alerts: Option<AlertsConfig>,
    pub ipam: IpamConfig,
    pub default_hub: HubConfig,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ServerConfig {
    pub console_bind: SocketAddr,
    pub database: String,
    #[serde(default)]
    pub applications: std::collections::BTreeMap<String, String>,
    pub enrollment_socket: Option<String>,
    /// Optional local helper for bandwidth limits on dedicated application gateways.
    pub bandwidth_socket: Option<String>,
    #[serde(default = "default_locale")]
    pub default_locale: String,
    #[serde(default = "default_theme")]
    pub default_theme: String,
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
    #[serde(default)]
    pub master_key_file: Option<String>,
    #[serde(default)]
    pub signing_key_file: Option<String>,
    /// Previous Ed25519 signing key kept published during a signing-key rollover
    /// overlap window (verification only; envelopes are always signed with the active key).
    #[serde(default)]
    pub signing_key_previous_path: Option<String>,
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub rp_origin: Option<String>,
    #[serde(default = "default_session_ttl")]
    pub session_ttl_secs: i64,
    #[serde(default)]
    pub cluster_mtls_bind: Option<SocketAddr>,
    #[serde(default)]
    pub cluster_ca_file: Option<String>,
    #[serde(default)]
    pub cluster_tls_cert_file: Option<String>,
    #[serde(default)]
    pub cluster_tls_key_file: Option<String>,
    #[serde(default)]
    pub backup_dir: Option<String>,
    /// Export the local managed Hub systemd health receipt on /metrics.
    #[serde(default)]
    pub managed_host_checks: bool,
    /// Track local Hub and collected spoke policy evidence.
    #[serde(default)]
    pub managed_policy_checks: bool,
    /// Background passive UDS diagnostics poll interval in seconds (0 disables).
    #[serde(default = "default_diagnostics_poll_interval")]
    pub diagnostics_poll_interval_secs: u64,
    /// Background hygiene/expiry sweep interval in seconds (0 disables).
    #[serde(default = "default_hygiene_sweep_interval")]
    pub hygiene_sweep_interval_secs: u64,
    /// Retention window in days for diagnostics history and terminal Device Flow rows.
    #[serde(default = "default_diagnostics_retention_days")]
    pub diagnostics_retention_days: u32,
    /// Optional static bearer token file for Prometheus `GET /metrics` scrapes from
    /// non-loopback clients. Must be mode `0400`/`0600` and hold >= 16 characters.
    #[serde(default)]
    pub metrics_bearer_token_path: Option<String>,
    /// Optional webhook URL (`http://` or `https://`) for outbound alerts.
    #[serde(default)]
    pub alert_webhook_url: Option<String>,
    /// Optional HMAC-SHA256 signing secret file (`0400`/`0600`, >= 16 chars) for webhook alerts.
    #[serde(default)]
    pub alert_webhook_secret_path: Option<String>,
    /// Cooldown in seconds per `(event_type, subject)` alert key (0 disables cooldown).
    #[serde(default = "default_alert_cooldown")]
    pub alert_cooldown_secs: u64,
}

/// Optional `[alerts]` configuration table (alternative to the `server.alert_*` keys).
#[derive(Clone, Debug, Default, Deserialize)]
pub struct AlertsConfig {
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub webhook_secret_path: Option<String>,
    #[serde(default)]
    pub cooldown_secs: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct IpamConfig {
    pub supernet: String,
    pub default_hub_subnet: String,
    #[serde(default = "default_true")]
    pub reserve_probe_slot: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct HubConfig {
    pub id: String,
    pub display_name: String,
    #[serde(default = "default_local_id")]
    pub local_id: u16,
    pub endpoint: String,
    pub listen_port: u16,
    pub uds_socket: String,
    pub config_path: String,
    #[serde(default = "default_subnetrad_bin")]
    pub subnetrad_bin: String,
    #[serde(default)]
    pub supervisor: String,
    #[serde(default = "default_probe_bin")]
    pub probe_bin: String,
    #[serde(default = "default_true")]
    pub obfuscate: bool,
}

fn default_locale() -> String {
    "en".to_owned()
}
fn default_theme() -> String {
    "system".to_owned()
}
fn default_true() -> bool {
    true
}
pub const DEFAULT_ALERT_COOLDOWN_SECS: u64 = 300;
/// Upper bound for the alert cooldown (7 days).
pub const MAX_ALERT_COOLDOWN_SECS: u64 = 7 * 24 * 3600;

fn default_alert_cooldown() -> u64 {
    DEFAULT_ALERT_COOLDOWN_SECS
}

pub const DEFAULT_DIAGNOSTICS_POLL_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_HYGIENE_SWEEP_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_DIAGNOSTICS_RETENTION_DAYS: u32 = 30;
/// Upper bound for background task intervals (7 days).
pub const MAX_BACKGROUND_INTERVAL_SECS: u64 = 7 * 24 * 3600;

fn default_diagnostics_poll_interval() -> u64 {
    DEFAULT_DIAGNOSTICS_POLL_INTERVAL_SECS
}
fn default_hygiene_sweep_interval() -> u64 {
    DEFAULT_HYGIENE_SWEEP_INTERVAL_SECS
}
fn default_diagnostics_retention_days() -> u32 {
    DEFAULT_DIAGNOSTICS_RETENTION_DAYS
}
fn default_local_id() -> u16 {
    1
}
fn default_subnetrad_bin() -> String {
    "subnetrad".to_owned()
}
fn default_probe_bin() -> String {
    "subgrid-probe".to_owned()
}
fn default_session_ttl() -> i64 {
    DEFAULT_SESSION_TTL_SECS
}

impl ServerConfig {
    pub fn tls_enabled(&self) -> bool {
        self.tls_cert.is_some() && self.tls_key.is_some()
    }

    pub fn cluster_mtls_enabled(&self) -> bool {
        self.cluster_mtls_bind.is_some()
            && self.cluster_ca_file.is_some()
            && self.cluster_tls_cert_file.is_some()
            && self.cluster_tls_key_file.is_some()
    }

    pub fn effective_backup_dir(&self) -> std::path::PathBuf {
        if let Some(dir) = self.backup_dir.as_ref().filter(|s| !s.trim().is_empty()) {
            return std::path::PathBuf::from(dir);
        }
        let db_path = Path::new(&self.database);
        db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("backups"))
            .unwrap_or_else(|| std::path::PathBuf::from("data/backups"))
    }

    pub fn effective_rp_id(&self) -> String {
        self.rp_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "localhost".to_owned())
    }

    pub fn effective_rp_origin(&self) -> String {
        if let Some(origin) = self.rp_origin.as_ref().filter(|s| !s.trim().is_empty()) {
            return origin.trim_end_matches('/').to_owned();
        }
        let scheme = if self.tls_enabled() { "https" } else { "http" };
        let host = self.effective_rp_id();
        let port = self.console_bind.port();
        if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{port}")
        }
    }
}

impl AppConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed to read config {}: {e}", path.as_ref().display()))?;
        let mut cfg: Self =
            toml::from_str(&raw).map_err(|e| format!("invalid TOML config: {e}"))?;
        cfg.merge_alerts_table();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn builtin_default() -> Self {
        Self {
            server: ServerConfig {
                console_bind: SocketAddr::from(([127, 0, 0, 1], 8443)),
                database: "data/subgrid.db".to_owned(),
                applications: Default::default(),
                enrollment_socket: None,
                bandwidth_socket: None,
                default_locale: "en".to_owned(),
                default_theme: "system".to_owned(),
                tls_cert: None,
                tls_key: None,
                master_key_file: None,
                signing_key_file: None,
                signing_key_previous_path: None,
                rp_id: None,
                rp_origin: None,
                session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
                cluster_mtls_bind: None,
                cluster_ca_file: None,
                cluster_tls_cert_file: None,
                cluster_tls_key_file: None,
                backup_dir: None,
                managed_host_checks: false,
                managed_policy_checks: false,
                diagnostics_poll_interval_secs: default_diagnostics_poll_interval(),
                hygiene_sweep_interval_secs: default_hygiene_sweep_interval(),
                diagnostics_retention_days: default_diagnostics_retention_days(),
                metrics_bearer_token_path: None,
                alert_webhook_url: None,
                alert_webhook_secret_path: None,
                alert_cooldown_secs: DEFAULT_ALERT_COOLDOWN_SECS,
            },
            alerts: None,
            ipam: IpamConfig {
                supernet: "10.70.0.0/16".to_owned(),
                default_hub_subnet: "10.70.0.0/24".to_owned(),
                reserve_probe_slot: true,
            },
            default_hub: HubConfig {
                id: "hub-default".to_owned(),
                display_name: "Default Hub #1".to_owned(),
                local_id: 1,
                endpoint: "127.0.0.1:18020".to_owned(),
                listen_port: 18020,
                uds_socket: "/run/subnetra/subnetra.sock".to_owned(),
                config_path: "/etc/subnetra/config.json".to_owned(),
                subnetrad_bin: "subnetrad".to_owned(),
                supervisor: String::new(),
                probe_bin: "subgrid-probe".to_owned(),
                obfuscate: true,
            },
        }
    }

    /// Apply the optional `[alerts]` table over the `server.alert_*` keys.
    fn merge_alerts_table(&mut self) {
        let Some(alerts) = self.alerts.clone() else {
            return;
        };
        if alerts.webhook_url.is_some() {
            self.server.alert_webhook_url = alerts.webhook_url;
        }
        if alerts.webhook_secret_path.is_some() {
            self.server.alert_webhook_secret_path = alerts.webhook_secret_path;
        }
        if let Some(c) = alerts.cooldown_secs {
            self.server.alert_cooldown_secs = c;
        }
    }

    /// Effective webhook URL, if configured and non-empty.
    pub fn alert_webhook_url(&self) -> Option<&str> {
        self.server
            .alert_webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut paths = std::collections::HashSet::new();
        for (id, path) in &self.server.applications {
            if self.server.enrollment_socket.is_some()
                || !(1..=48).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                || !Path::new(path).is_absolute()
                || !paths.insert(Path::new(path))
            {
                return Err("Use distinct absolute application sockets and valid IDs, without enrollment_socket".into());
            }
        }
        if let Some(path) = &self.server.bandwidth_socket
            && (paths.is_empty()
                || !Path::new(path).is_absolute()
                || paths.contains(Path::new(path)))
        {
            return Err(
                "server.bandwidth_socket requires applications and a distinct absolute socket path"
                    .into(),
            );
        }
        if let Some(url) = self.alert_webhook_url() {
            crate::alerts::validate_webhook_url(url).map_err(|e| format!("server.{e}"))?;
        }
        if self.server.alert_cooldown_secs > MAX_ALERT_COOLDOWN_SECS {
            return Err(format!(
                "alert cooldown must be between 0 and {MAX_ALERT_COOLDOWN_SECS} seconds"
            ));
        }
        let supernet = Ipv4Cidr::parse_rfc1918(&self.ipam.supernet).map_err(|e| e.to_string())?;
        let hub_subnet =
            Ipv4Cidr::parse_rfc1918(&self.ipam.default_hub_subnet).map_err(|e| e.to_string())?;
        if !supernet.overlaps(hub_subnet) || hub_subnet.prefix() < supernet.prefix() {
            return Err(format!(
                "default_hub_subnet ({hub_subnet}) must be inside supernet ({supernet})"
            ));
        }
        if self.server.database.trim().is_empty() {
            return Err("server.database must not be empty".to_owned());
        }
        if self.server.tls_cert.is_some() != self.server.tls_key.is_some() {
            return Err("server.tls_cert and server.tls_key must both be set together".to_owned());
        }
        if self.server.cluster_mtls_bind.is_some() && !self.server.cluster_mtls_enabled() {
            return Err(
                "cluster_mtls_bind requires cluster_ca_file, cluster_tls_cert_file, and cluster_tls_key_file"
                    .to_owned(),
            );
        }
        if !self.server.console_bind.ip().is_loopback() && !self.server.tls_enabled() {
            return Err(
                "non-loopback console_bind requires TLS 1.3 (set server.tls_cert and server.tls_key)"
                    .to_owned(),
            );
        }
        if self.server.session_ttl_secs < 300 || self.server.session_ttl_secs > 7 * 24 * 3600 {
            return Err("server.session_ttl_secs must be between 300 and 604800".to_owned());
        }
        for (name, value) in [
            (
                "diagnostics_poll_interval_secs",
                self.server.diagnostics_poll_interval_secs,
            ),
            (
                "hygiene_sweep_interval_secs",
                self.server.hygiene_sweep_interval_secs,
            ),
        ] {
            if value > MAX_BACKGROUND_INTERVAL_SECS {
                return Err(format!(
                    "server.{name} must be 0 (disabled) or at most {MAX_BACKGROUND_INTERVAL_SECS}"
                ));
            }
        }
        if self.server.diagnostics_retention_days > 3650 {
            return Err("server.diagnostics_retention_days must be between 0 and 3650".to_owned());
        }
        if self.default_hub.local_id == 0 {
            return Err("default_hub.local_id must be in 1..=65535".to_owned());
        }
        if self.default_hub.endpoint.trim().is_empty() {
            return Err("default_hub.endpoint must not be empty".to_owned());
        }
        if !matches!(
            self.server.default_theme.as_str(),
            "system" | "light" | "dark"
        ) {
            return Err("server.default_theme must be system, light, or dark".to_owned());
        }
        if self.default_hub.uds_socket.trim().is_empty() {
            return Err("default_hub.uds_socket must not be empty".to_owned());
        }
        if self.default_hub.config_path.trim().is_empty() {
            return Err("default_hub.config_path must not be empty".to_owned());
        }
        if self.default_hub.subnetrad_bin.trim().is_empty() {
            return Err("default_hub.subnetrad_bin must not be empty".to_owned());
        }
        if !self.default_hub.supervisor.is_empty()
            && !Path::new(&self.default_hub.supervisor).is_absolute()
        {
            return Err("default_hub.supervisor must be an absolute executable path".to_owned());
        }
        if self.default_hub.probe_bin.trim().is_empty() {
            return Err("default_hub.probe_bin must not be empty".to_owned());
        }
        Ok(())
    }
}

/// Minimum length (after trimming) of a metrics bearer token.
pub const MIN_METRICS_BEARER_TOKEN_LEN: usize = 16;
/// Upper bound on the token file size; anything larger is certainly not a token.
const MAX_METRICS_BEARER_TOKEN_FILE_BYTES: u64 = 4096;

/// Loads and validates the optional metrics bearer token file: regular file, mode
/// `0400`/`0600` on Unix, and a non-empty trimmed token of at least 16 characters
/// without interior whitespace or control characters.
pub fn load_metrics_bearer_token(path: &str) -> Result<String, String> {
    let p = Path::new(path);
    let meta = fs::metadata(p)
        .map_err(|e| format!("failed to stat server.metrics_bearer_token_path {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!(
            "server.metrics_bearer_token_path {path} is not a regular file"
        ));
    }
    if meta.len() > MAX_METRICS_BEARER_TOKEN_FILE_BYTES {
        return Err(format!(
            "server.metrics_bearer_token_path {path} is too large to be a bearer token"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "metrics bearer token {path} has overly permissive mode {mode:04o}; expected 0400 or 0600"
            ));
        }
    }
    let raw = fs::read_to_string(p)
        .map_err(|e| format!("failed to read metrics bearer token {path}: {e}"))?;
    let token = raw.trim();
    if token.chars().count() < MIN_METRICS_BEARER_TOKEN_LEN {
        return Err(format!(
            "metrics bearer token {path} must contain at least {MIN_METRICS_BEARER_TOKEN_LEN} characters"
        ));
    }
    if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "metrics bearer token {path} must not contain whitespace or control characters"
        ));
    }
    Ok(token.to_owned())
}

//! Minimal server configuration parser aligned with `subgrid.example.toml`.

use serde::Deserialize;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use subgrid_core::Ipv4Cidr;

#[derive(Clone, Debug, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub ipam: IpamConfig,
    pub default_hub: HubConfig,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ServerConfig {
    pub console_bind: SocketAddr,
    pub database: String,
    #[serde(default = "default_locale")]
    pub default_locale: String,
    #[serde(default = "default_theme")]
    pub default_theme: String,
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
fn default_local_id() -> u16 {
    1
}
fn default_subnetrad_bin() -> String {
    "subnetrad".to_owned()
}

impl AppConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed to read config {}: {e}", path.as_ref().display()))?;
        let cfg: Self = toml::from_str(&raw).map_err(|e| format!("invalid TOML config: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn builtin_default() -> Self {
        Self {
            server: ServerConfig {
                console_bind: "127.0.0.1:8443".parse().unwrap(),
                database: "data/subgrid.db".to_owned(),
                default_locale: "en".to_owned(),
                default_theme: "system".to_owned(),
            },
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
                obfuscate: true,
            },
        }
    }

    pub fn validate(&self) -> Result<(), String> {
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
        if self.default_hub.local_id == 0 {
            return Err("default_hub.local_id must be in 1..=65535".to_owned());
        }
        if self.default_hub.endpoint.trim().is_empty() {
            return Err("default_hub.endpoint must not be empty".to_owned());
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
        if self.default_hub.listen_port == 0 {
            return Err("default_hub.listen_port must be in 1..=65535".to_owned());
        }
        if !matches!(self.server.default_locale.as_str(), "en" | "zh-CN") {
            return Err("server.default_locale must be 'en' or 'zh-CN'".to_owned());
        }
        if !matches!(
            self.server.default_theme.as_str(),
            "system" | "light" | "dark"
        ) {
            return Err("server.default_theme must be 'system', 'light', or 'dark'".to_owned());
        }
        Ok(())
    }
}

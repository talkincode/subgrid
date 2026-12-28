//! Core domain logic for Subgrid: canonical RFC 1918 CIDR validation,
//! authoritative IPAM allocation, node taxonomy, and Subnetra config generation.

pub mod cluster;
pub mod crypto;
pub mod diagnostics;
pub mod signing;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

pub const MAX_HUB_PEERS: usize = 128;
pub const MAX_NODE_EXPORTS: usize = 8;
pub const MAX_HUB_EXPORTS: usize = 128;
pub const MAX_NODE_NAME_LEN: usize = 32;

/// Canonical IPv4 CIDR prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Cidr {
    network: u32,
    prefix: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreError {
    InvalidCidr(String),
    NonCanonicalPrefix(String),
    NotRfc1918(String),
    SubnetTooSmall(String),
    SubnetOverlap { a: String, b: String },
    InvalidNodeName(String),
    ReservedNodeName(String),
    PoolExhausted,
    TooManyExports { limit: usize, got: usize },
    InvalidPsk(String),
    DuplicatePsk,
    UnknownGroupMember(String),
    Crypto(String),
    Validation(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCidr(v) => write!(f, "invalid IPv4 CIDR: {v}"),
            Self::NonCanonicalPrefix(v) => write!(f, "prefix has non-zero host bits: {v}"),
            Self::NotRfc1918(v) => write!(f, "prefix must be inside RFC 1918 space: {v}"),
            Self::SubnetTooSmall(v) => write!(f, "management subnet too small: {v}"),
            Self::SubnetOverlap { a, b } => write!(f, "overlapping prefixes: {a} and {b}"),
            Self::InvalidNodeName(v) => write!(f, "invalid node name: {v}"),
            Self::ReservedNodeName(v) => write!(f, "reserved node name: {v}"),
            Self::PoolExhausted => write!(f, "no free peer slots left in hub subnet"),
            Self::TooManyExports { limit, got } => {
                write!(f, "too many exported prefixes ({got} > {limit})")
            }
            Self::InvalidPsk(v) => write!(f, "invalid PSK: {v}"),
            Self::DuplicatePsk => write!(f, "duplicate PSK detected across peer links"),
            Self::UnknownGroupMember(v) => write!(f, "unknown member in lan_groups: {v}"),
            Self::Crypto(v) => write!(f, "crypto error: {v}"),
            Self::Validation(v) => write!(f, "validation error: {v}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl Ipv4Cidr {
    pub fn parse_canonical(input: &str) -> Result<Self, CoreError> {
        let (addr_str, prefix_str) = input
            .split_once('/')
            .ok_or_else(|| CoreError::InvalidCidr(input.to_owned()))?;
        let addr =
            Ipv4Addr::from_str(addr_str).map_err(|_| CoreError::InvalidCidr(input.to_owned()))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| CoreError::InvalidCidr(input.to_owned()))?;
        if prefix > 32 {
            return Err(CoreError::InvalidCidr(input.to_owned()));
        }
        let raw = u32::from(addr);
        let mask = prefix_mask(prefix);
        if (raw & !mask) != 0 {
            return Err(CoreError::NonCanonicalPrefix(input.to_owned()));
        }
        Ok(Self {
            network: raw,
            prefix,
        })
    }

    pub fn parse_rfc1918(input: &str) -> Result<Self, CoreError> {
        let cidr = Self::parse_canonical(input)?;
        if !cidr.is_rfc1918() {
            return Err(CoreError::NotRfc1918(input.to_owned()));
        }
        Ok(cidr)
    }

    pub fn host(addr: Ipv4Addr) -> Self {
        Self {
            network: u32::from(addr),
            prefix: 32,
        }
    }

    pub const fn network(self) -> u32 {
        self.network
    }

    pub const fn prefix(self) -> u8 {
        self.prefix
    }

    /// Matches Subnetra's `config.privatePrefix()` check.
    /// Rejects CGNAT `100.64.0.0/10` by design.
    pub const fn is_rfc1918(self) -> bool {
        (self.prefix >= 8 && (self.network >> 24) == 10)
            || (self.prefix >= 12 && (self.network >> 20) == 0xac1)
            || (self.prefix >= 16 && (self.network >> 16) == 0xc0a8)
    }

    pub const fn contains(self, ip: u32) -> bool {
        let mask = prefix_mask(self.prefix);
        (ip & mask) == self.network
    }

    pub const fn overlaps(self, other: Self) -> bool {
        let min_prefix = if self.prefix < other.prefix {
            self.prefix
        } else {
            other.prefix
        };
        let mask = prefix_mask(min_prefix);
        (self.network & mask) == (other.network & mask)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.network), self.prefix)
    }
}

const fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

/// Validates a Subnetra-compatible peer identifier (`[a-z][a-z0-9-_]{0,31}`, not `hub`).
pub fn validate_node_name(name: &str) -> Result<(), CoreError> {
    if name.eq_ignore_ascii_case("hub") {
        return Err(CoreError::ReservedNodeName(name.to_owned()));
    }
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NODE_NAME_LEN {
        return Err(CoreError::InvalidNodeName(name.to_owned()));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(CoreError::InvalidNodeName(name.to_owned()));
    }
    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
            return Err(CoreError::InvalidNodeName(name.to_owned()));
        }
    }
    Ok(())
}

/// Validates a 64-character lowercase/uppercase hex PSK.
pub fn validate_psk(psk: &str) -> Result<(), CoreError> {
    if psk.len() != 64 || !psk.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::InvalidPsk(
            "expected 64 hex characters".to_owned(),
        ));
    }
    Ok(())
}

/// Spoke taxonomy managed by Subgrid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    GeneralHost,
    NetworkDevice,
    EdgeNode,
    Application,
}

impl NodeType {
    pub const ALL: [Self; 4] = [
        Self::GeneralHost,
        Self::NetworkDevice,
        Self::EdgeNode,
        Self::Application,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GeneralHost => "general_host",
            Self::NetworkDevice => "network_device",
            Self::EdgeNode => "edge_node",
            Self::Application => "application",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == value)
    }

    /// Recommended default TUN MTU per device class.
    pub const fn default_mtu(self) -> u16 {
        match self {
            Self::GeneralHost | Self::NetworkDevice | Self::Application => 1436,
            Self::EdgeNode => 1380,
        }
    }

    /// Whether this node type should trigger high-priority offline alerts.
    pub const fn critical_on_offline(self) -> bool {
        matches!(self, Self::NetworkDevice)
    }

    /// Whether this node type may export downstream LAN subnets by default.
    pub const fn allows_exports(self) -> bool {
        matches!(self, Self::NetworkDevice | Self::EdgeNode)
    }
}

/// Authoritative per-hub IPv4 allocator aligned with Subnetra's `provision.zig`.
/// Slot 1 is reserved for the hub identity; slot 2 may be reserved for `subgrid-probe`.
#[derive(Clone, Debug)]
pub struct HubAllocator {
    subnet: Ipv4Cidr,
    reserve_probe: bool,
    used_ids: BTreeSet<u16>,
}

impl HubAllocator {
    pub fn new(subnet: Ipv4Cidr, reserve_probe: bool) -> Result<Self, CoreError> {
        if !subnet.is_rfc1918() {
            return Err(CoreError::NotRfc1918(subnet.to_string()));
        }
        let host_bits = 32 - subnet.prefix();
        if host_bits < 3 {
            return Err(CoreError::SubnetTooSmall(subnet.to_string()));
        }
        Ok(Self {
            subnet,
            reserve_probe,
            used_ids: BTreeSet::new(),
        })
    }

    pub fn mark_used(&mut self, peer_id: u16) {
        self.used_ids.insert(peer_id);
    }

    pub fn first_spoke_id(&self) -> u16 {
        if self.reserve_probe { 3 } else { 2 }
    }

    pub fn max_peer_id(&self) -> u16 {
        let host_mask = !prefix_mask(self.subnet.prefix());
        let subnet_cap = host_mask.saturating_sub(1);
        let max_supported = MAX_HUB_PEERS as u32 + 1; // hub is id=1
        subnet_cap.min(max_supported) as u16
    }

    pub fn allocate(&mut self) -> Result<(u16, Ipv4Cidr), CoreError> {
        let start = self.first_spoke_id();
        let end = self.max_peer_id();
        for id in start..=end {
            if !self.used_ids.contains(&id) {
                self.used_ids.insert(id);
                let ip = Ipv4Addr::from(self.subnet.network() | u32::from(id));
                return Ok((id, Ipv4Cidr::host(ip)));
            }
        }
        Err(CoreError::PoolExhausted)
    }

    pub fn capacity(&self) -> usize {
        let start = self.first_spoke_id();
        let end = self.max_peer_id();
        if end >= start {
            usize::from(end - start + 1)
        } else {
            0
        }
    }
}

/// Validates host underlay subnets against the hub management subnet and existing
/// hub exports. Any malformed CIDR or overlap with the overlay management subnet
/// or exported LAN routes is rejected to prevent routing blackholes.
pub fn validate_underlays(
    management_subnet: Ipv4Cidr,
    existing_exports: &[Ipv4Cidr],
    raw_underlays: &[String],
) -> Result<Vec<Ipv4Cidr>, CoreError> {
    let mut parsed = Vec::with_capacity(raw_underlays.len());
    for raw in raw_underlays {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cidr = Ipv4Cidr::parse_canonical(trimmed)?;
        if cidr.overlaps(management_subnet) {
            return Err(CoreError::SubnetOverlap {
                a: cidr.to_string(),
                b: management_subnet.to_string(),
            });
        }
        for existing in existing_exports {
            if cidr.overlaps(*existing) {
                return Err(CoreError::SubnetOverlap {
                    a: cidr.to_string(),
                    b: existing.to_string(),
                });
            }
        }
        if !parsed.contains(&cidr) {
            parsed.push(cidr);
        }
    }
    Ok(parsed)
}

/// Validates exported LAN prefixes against management subnet, underlay prefixes,
/// per-node limit (8), and hub-wide limit (128).
pub fn validate_exports(
    management_subnet: Ipv4Cidr,
    underlays: &[Ipv4Cidr],
    exports_by_node: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeMap<String, Vec<Ipv4Cidr>>, CoreError> {
    let mut result = BTreeMap::new();
    let mut seen: Vec<Ipv4Cidr> = Vec::new();
    let mut total = 0usize;

    for (node, raw_list) in exports_by_node {
        if raw_list.len() > MAX_NODE_EXPORTS {
            return Err(CoreError::TooManyExports {
                limit: MAX_NODE_EXPORTS,
                got: raw_list.len(),
            });
        }
        total += raw_list.len();
        if total > MAX_HUB_EXPORTS {
            return Err(CoreError::TooManyExports {
                limit: MAX_HUB_EXPORTS,
                got: total,
            });
        }
        let mut parsed = Vec::with_capacity(raw_list.len());
        for raw in raw_list {
            let cidr = Ipv4Cidr::parse_rfc1918(raw)?;
            if cidr.overlaps(management_subnet) {
                return Err(CoreError::SubnetOverlap {
                    a: cidr.to_string(),
                    b: management_subnet.to_string(),
                });
            }
            for u in underlays {
                if cidr.overlaps(*u) {
                    return Err(CoreError::SubnetOverlap {
                        a: cidr.to_string(),
                        b: u.to_string(),
                    });
                }
            }
            for prev in &seen {
                if cidr.overlaps(*prev) {
                    return Err(CoreError::SubnetOverlap {
                        a: cidr.to_string(),
                        b: prev.to_string(),
                    });
                }
            }
            seen.push(cidr);
            parsed.push(cidr);
        }
        result.insert(node.clone(), parsed);
    }

    Ok(result)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetraPeerConfig {
    pub id: u16,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub allowed_src: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan_sources: Option<Vec<String>>,
    pub psk: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetraNodeConfig {
    pub role: String,
    pub local_id: u16,
    pub virtual_subnet: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_tun_ip: Option<String>,
    pub local_tun_mtu: u16,
    pub listen_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_ports: Option<Vec<u16>>,
    pub obfuscate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_routes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_routes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan_groups: Option<Vec<Vec<u32>>>,
    pub peers: Vec<SubnetraPeerConfig>,
}

/// Ensures every peer link in a rendered hub config uses a valid, unique PSK.
pub fn verify_unique_psks(cfg: &SubnetraNodeConfig) -> Result<(), CoreError> {
    let mut seen = BTreeSet::new();
    for peer in &cfg.peers {
        validate_psk(&peer.psk)?;
        let normalized = peer.psk.to_ascii_lowercase();
        if !seen.insert(normalized) {
            return Err(CoreError::DuplicatePsk);
        }
    }
    Ok(())
}

/// Evaluates whether two peers may exchange routed LAN traffic under symmetric `lan_groups`.
pub fn validate_lan_groups(
    groups: &[Vec<String>],
    known_nodes: &BTreeSet<String>,
) -> Result<(), CoreError> {
    for group in groups {
        for member in group {
            if !known_nodes.contains(member) {
                return Err(CoreError::UnknownGroupMember(member.clone()));
            }
        }
    }
    Ok(())
}

/// Returns Subnetra's 3 non-adjacent listen ports anchored at `primary`
/// (matching `DEFAULT_LISTEN_PORTS` offsets `+0, +3, +6`).
pub fn default_hub_listen_ports(primary: u16) -> Vec<u16> {
    if primary == 0 {
        return vec![0];
    }
    let mut ports = vec![primary];
    for offset in [3u16, 6u16] {
        if let Some(p) = primary.checked_add(offset) {
            ports.push(p);
        }
    }
    ports
}

/// Builds a hub configuration (switches automatically to `routed_hub` when exports or groups exist).
pub fn build_hub_config(
    virtual_subnet: Ipv4Cidr,
    listen_port: u16,
    local_tun_mtu: u16,
    obfuscate: bool,
    peers: Vec<SubnetraPeerConfig>,
    lan_groups: Option<Vec<Vec<u32>>>,
) -> Result<SubnetraNodeConfig, CoreError> {
    if !virtual_subnet.is_rfc1918() {
        return Err(CoreError::NotRfc1918(virtual_subnet.to_string()));
    }
    let has_routing = lan_groups.as_ref().is_some_and(|g| !g.is_empty())
        || peers
            .iter()
            .any(|p| p.lan_sources.as_ref().is_some_and(|l| !l.is_empty()));
    let cfg = SubnetraNodeConfig {
        role: if has_routing {
            "routed_hub".to_owned()
        } else {
            "hub".to_owned()
        },
        local_id: 1,
        virtual_subnet: virtual_subnet.to_string(),
        local_tun_ip: None,
        local_tun_mtu,
        listen_port,
        listen_ports: Some(default_hub_listen_ports(listen_port)),
        obfuscate,
        local_routes: None,
        remote_routes: None,
        lan_groups: has_routing.then(|| lan_groups.unwrap_or_default()),
        peers,
    };
    verify_unique_psks(&cfg)?;
    Ok(cfg)
}

/// Input for generating a spoke's offline onboarding configuration (JSON or RouterOS `.rsc`).
#[derive(Clone, Debug)]
pub struct SpokeBundleInput {
    pub hub_id: String,
    pub hub_local_id: u16,
    pub hub_endpoint: String,
    pub virtual_subnet: Ipv4Cidr,
    pub obfuscate: bool,
    pub node_name: String,
    pub node_type: NodeType,
    pub peer_id: u16,
    pub overlay_ip: Ipv4Cidr,
    pub mtu: u16,
    pub psk: String,
    pub local_routes: Vec<String>,
    pub remote_routes: Vec<String>,
}

/// Validates a `lan_groups` name (1..=64 trimmed printable characters).
pub fn validate_lan_group_name(name: &str) -> Result<String, CoreError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(CoreError::InvalidNodeName(format!(
            "lan_group name must be 1..=64 characters: {name}"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(CoreError::InvalidNodeName(
            "lan_group name must not contain control characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Builds a Subnetra spoke configuration (`spoke` or `routed_spoke`) for offline onboarding.
pub fn build_spoke_config(input: &SpokeBundleInput) -> Result<SubnetraNodeConfig, CoreError> {
    validate_node_name(&input.node_name)?;
    validate_psk(&input.psk)?;
    if !input.virtual_subnet.is_rfc1918() {
        return Err(CoreError::NotRfc1918(input.virtual_subnet.to_string()));
    }
    if input.overlay_ip.prefix() != 32 || !input.virtual_subnet.contains(input.overlay_ip.network())
    {
        return Err(CoreError::InvalidCidr(format!(
            "overlay_ip {} must be a /32 inside {}",
            input.overlay_ip, input.virtual_subnet
        )));
    }
    if input.hub_endpoint.trim().is_empty() {
        return Err(CoreError::InvalidNodeName(
            "hub_endpoint must not be empty".to_owned(),
        ));
    }
    let mut local_routes = Vec::with_capacity(input.local_routes.len());
    for raw in &input.local_routes {
        let cidr = Ipv4Cidr::parse_rfc1918(raw)?;
        local_routes.push(cidr.to_string());
    }
    let mut remote_routes = Vec::with_capacity(input.remote_routes.len());
    for raw in &input.remote_routes {
        let cidr = Ipv4Cidr::parse_rfc1918(raw)?;
        remote_routes.push(cidr.to_string());
    }

    let is_routed = !local_routes.is_empty()
        || !remote_routes.is_empty()
        || input.node_type == NodeType::NetworkDevice;
    let hub_peer = SubnetraPeerConfig {
        id: input.hub_local_id,
        name: "hub".to_owned(),
        endpoint: Some(input.hub_endpoint.trim().to_owned()),
        allowed_src: input.virtual_subnet.to_string(),
        lan_sources: if remote_routes.is_empty() {
            None
        } else {
            Some(remote_routes.clone())
        },
        psk: input.psk.to_ascii_lowercase(),
    };

    if is_routed {
        // Wire v1 requires the management routes first. Only imports belong
        // in the uplink peer's lan_sources, never the management subnet.
        local_routes.insert(0, input.overlay_ip.to_string());
        remote_routes.insert(0, input.virtual_subnet.to_string());
    }
    let cfg = SubnetraNodeConfig {
        role: if is_routed {
            "routed_spoke".to_owned()
        } else {
            "spoke".to_owned()
        },
        local_id: input.peer_id,
        virtual_subnet: input.virtual_subnet.to_string(),
        local_tun_ip: Some(input.overlay_ip.to_string()),
        local_tun_mtu: input.mtu,
        listen_port: 18020,
        listen_ports: None,
        obfuscate: input.obfuscate,
        local_routes: if local_routes.is_empty() {
            None
        } else {
            Some(local_routes)
        },
        remote_routes: if remote_routes.is_empty() {
            None
        } else {
            Some(remote_routes)
        },
        lan_groups: None,
        peers: vec![hub_peer],
    };
    verify_unique_psks(&cfg)?;
    Ok(cfg)
}

fn escape_rsc_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            '\r' | '\n' => {}
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a MikroTik RouterOS v7 `.rsc` offline onboarding script for a Subnetra spoke.
/// All CIDRs, node names, and PSKs are validated before rendering.
pub fn render_routeros_rsc(input: &SpokeBundleInput) -> Result<String, CoreError> {
    let cfg = build_spoke_config(input)?;
    let hub_ip = Ipv4Addr::from(input.virtual_subnet.network() | u32::from(input.hub_local_id));
    let overlay_host = Ipv4Addr::from(input.overlay_ip.network());
    let overlay_with_mask = format!("{}/{}", overlay_host, input.virtual_subnet.prefix());
    let safe_hub_id = escape_rsc_str(&input.hub_id);
    let safe_endpoint = escape_rsc_str(input.hub_endpoint.trim());
    let safe_name = escape_rsc_str(&input.node_name);
    let psk_lower = input.psk.to_ascii_lowercase();

    let mut out = String::new();
    out.push_str("# Subgrid One-Time Offline Onboarding Script (MikroTik RouterOS v7)\n");
    out.push_str(
        "# WARNING: Contains a unique 256-bit link PSK. Import once and delete this file.\n",
    );
    out.push_str(&format!("# Hub: {safe_hub_id} ({safe_endpoint})\n"));
    out.push_str(&format!(
        "# Node: {safe_name} | peer_id={} | type={} | role={}\n",
        cfg.local_id,
        input.node_type.as_str(),
        cfg.role
    ));
    out.push_str(&format!(
        "# Overlay: {} (subnet {}, gateway {}, mtu {}, obfuscate={})\n\n",
        input.overlay_ip, input.virtual_subnet, hub_ip, cfg.local_tun_mtu, cfg.obfuscate
    ));

    out.push_str(&format!(":local sgNodeName \"{safe_name}\"\n"));
    out.push_str(&format!(":local sgHubId \"{safe_hub_id}\"\n"));
    out.push_str(&format!(":local sgHubEndpoint \"{safe_endpoint}\"\n"));
    out.push_str(&format!(":local sgPeerId {}\n", cfg.local_id));
    out.push_str(&format!(":local sgOverlayIp \"{overlay_with_mask}\"\n"));
    out.push_str(&format!(":local sgOverlayGw \"{hub_ip}\"\n"));
    out.push_str(&format!(":local sgTunMtu {}\n", cfg.local_tun_mtu));
    out.push_str(&format!(":local sgLinkPsk \"{psk_lower}\"\n\n"));

    out.push_str("# 1. Register Subnetra container environment (RouterOS /container)\n");
    out.push_str("/container/envs\n");
    out.push_str(&format!(
        ":do {{ remove [find list=\"subgrid-{safe_name}\"] }} on-error={{}}\n"
    ));
    out.push_str(&format!(
        "add list=\"subgrid-{safe_name}\" key=\"SUBNETRA_ROLE\" value=\"{}\"\n",
        cfg.role
    ));
    out.push_str(&format!(
        "add list=\"subgrid-{safe_name}\" key=\"SUBNETRA_LOCAL_ID\" value=\"{}\"\n",
        cfg.local_id
    ));
    out.push_str(&format!(
        "add list=\"subgrid-{safe_name}\" key=\"SUBNETRA_VIRTUAL_SUBNET\" value=\"{}\"\n",
        input.virtual_subnet
    ));
    out.push_str(&format!(
        "add list=\"subgrid-{safe_name}\" key=\"SUBNETRA_LOCAL_TUN_IP\" value=\"{}\"\n",
        input.overlay_ip
    ));
    out.push_str(&format!(
        "add list=\"subgrid-{safe_name}\" key=\"SUBNETRA_MTU\" value=\"{}\"\n",
        cfg.local_tun_mtu
    ));
    out.push_str(&format!(
        "add list=\"subgrid-{safe_name}\" key=\"SUBNETRA_HUB_ENDPOINT\" value=\"{safe_endpoint}\"\n"
    ));
    out.push_str(&format!(
        "add list=\"subgrid-{safe_name}\" key=\"SUBNETRA_OBFUSCATE\" value=\"{}\"\n",
        cfg.obfuscate
    ));
    out.push_str(&format!(
        "add list=\"subgrid-{safe_name}\" key=\"SUBNETRA_PSK\" value=\"{psk_lower}\"\n\n"
    ));

    out.push_str("# 2. Firewall address lists for overlay & routed LANs\n");
    out.push_str("/ip/firewall/address-list\n");
    out.push_str(&format!(
        ":do {{ add list=\"subgrid-overlay\" address=\"{}\" comment=\"subgrid:{safe_name}:subnet\" }} on-error={{}}\n",
        input.virtual_subnet
    ));
    if let Some(exports) = &cfg.local_routes {
        for cidr in exports.iter().skip(1) {
            out.push_str(&format!(
                ":do {{ add list=\"subgrid-lan-exports\" address=\"{cidr}\" comment=\"subgrid:{safe_name}:export\" }} on-error={{}}\n"
            ));
        }
    }
    if let Some(remotes) = &cfg.remote_routes {
        for cidr in remotes.iter().skip(1) {
            out.push_str(&format!(
                ":do {{ add list=\"subgrid-lan-remotes\" address=\"{cidr}\" comment=\"subgrid:{safe_name}:remote\" }} on-error={{}}\n"
            ));
        }
    }

    if let Some(remotes) = &cfg.remote_routes {
        out.push_str("\n# 3. Static routes toward peer LANs via Subnetra hub gateway\n");
        out.push_str("/ip/route\n");
        for cidr in remotes.iter().skip(1) {
            out.push_str(&format!(
                ":do {{ add dst-address=\"{cidr}\" gateway=\"{hub_ip}\" comment=\"subgrid:{safe_name}:remote\" }} on-error={{}}\n"
            ));
        }
    }

    out.push_str(
        "\n:log info \"Subgrid offline bundle applied for node $sgNodeName ($sgOverlayIp)\"\n",
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_cgnat_and_non_canonical_prefixes() {
        assert!(matches!(
            Ipv4Cidr::parse_rfc1918("100.64.0.0/10"),
            Err(CoreError::NotRfc1918(_))
        ));
        assert!(matches!(
            Ipv4Cidr::parse_rfc1918("10.70.0.1/24"),
            Err(CoreError::NonCanonicalPrefix(_))
        ));
        let ok = Ipv4Cidr::parse_rfc1918("10.70.0.0/24").unwrap();
        assert_eq!(ok.to_string(), "10.70.0.0/24");
        assert!(ok.contains(u32::from(Ipv4Addr::new(10, 70, 0, 12))));
    }

    #[test]
    fn allocates_slots_respecting_probe_reservation() {
        let subnet = Ipv4Cidr::parse_rfc1918("10.70.0.0/24").unwrap();
        let mut alloc = HubAllocator::new(subnet, true).unwrap();
        assert_eq!(alloc.allocate().unwrap().0, 3);
        assert_eq!(alloc.allocate().unwrap().1.to_string(), "10.70.0.4/32");
        assert_eq!(alloc.capacity(), 127);
    }

    #[test]
    fn validates_node_names_and_types() {
        assert!(validate_node_name("bj-office-gw").is_ok());
        assert!(validate_node_name("hub").is_err());
        assert!(validate_node_name("BadName").is_err());
        assert_eq!(NodeType::EdgeNode.default_mtu(), 1380);
        assert!(NodeType::NetworkDevice.critical_on_offline());
        assert!(!NodeType::GeneralHost.allows_exports());
        assert!(!NodeType::Application.allows_exports());
        assert!(!NodeType::Application.critical_on_offline());
        for kind in NodeType::ALL {
            assert_eq!(NodeType::parse(kind.as_str()), Some(kind));
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
        }
    }

    #[test]
    fn rejects_overlapping_exports_and_duplicate_psks() {
        let mgmt = Ipv4Cidr::parse_rfc1918("10.70.0.0/24").unwrap();
        let mut exports = BTreeMap::new();
        exports.insert("east".to_owned(), vec!["192.168.10.0/24".to_owned()]);
        exports.insert("west".to_owned(), vec!["192.168.10.128/25".to_owned()]);
        assert!(matches!(
            validate_exports(mgmt, &[], &exports),
            Err(CoreError::SubnetOverlap { .. })
        ));

        let psk = "a".repeat(64);
        let dup = build_hub_config(
            mgmt,
            18020,
            1436,
            true,
            vec![
                SubnetraPeerConfig {
                    id: 3,
                    name: "n1".to_owned(),
                    endpoint: None,
                    allowed_src: "10.70.0.3/32".to_owned(),
                    lan_sources: None,
                    psk: psk.clone(),
                },
                SubnetraPeerConfig {
                    id: 4,
                    name: "n2".to_owned(),
                    endpoint: None,
                    allowed_src: "10.70.0.4/32".to_owned(),
                    lan_sources: None,
                    psk,
                },
            ],
            None,
        );
        assert!(matches!(dup, Err(CoreError::DuplicatePsk)));
    }

    #[test]
    fn builds_routed_hub_and_spoke_configs_and_routeros_rsc() {
        let mgmt = Ipv4Cidr::parse_rfc1918("10.70.0.0/24").unwrap();
        let psk = crypto::generate_psk_hex();
        let hub = build_hub_config(
            mgmt,
            18020,
            1436,
            true,
            vec![SubnetraPeerConfig {
                id: 3,
                name: "sh-branch-gw".to_owned(),
                endpoint: None,
                allowed_src: "10.70.0.3/32".to_owned(),
                lan_sources: Some(vec!["192.168.10.0/24".to_owned()]),
                psk: psk.clone(),
            }],
            Some(vec![vec![3]]),
        )
        .unwrap();
        assert_eq!(hub.role, "routed_hub");
        assert_eq!(hub.listen_ports, Some(vec![18020, 18023, 18026]));
        assert_eq!(hub.lan_groups, Some(vec![vec![3]]));

        let input = SpokeBundleInput {
            hub_id: "hub-default".to_owned(),
            hub_local_id: 1,
            hub_endpoint: "203.0.113.10:18020".to_owned(),
            virtual_subnet: mgmt,
            obfuscate: true,
            node_name: "sh-branch-gw".to_owned(),
            node_type: NodeType::NetworkDevice,
            peer_id: 3,
            overlay_ip: Ipv4Cidr::parse_rfc1918("10.70.0.3/32").unwrap(),
            mtu: 1428,
            psk: psk.clone(),
            local_routes: vec!["192.168.10.0/24".to_owned()],
            remote_routes: vec!["192.168.20.0/24".to_owned()],
        };
        let spoke = build_spoke_config(&input).unwrap();
        assert_eq!(spoke.role, "routed_spoke");
        assert_eq!(spoke.local_id, 3);
        assert_eq!(spoke.peers.len(), 1);
        assert_eq!(
            spoke.peers[0].endpoint.as_deref(),
            Some("203.0.113.10:18020")
        );

        let rsc = render_routeros_rsc(&input).unwrap();
        assert!(rsc.contains("MikroTik RouterOS v7"));
        assert!(rsc.contains("sh-branch-gw"));
        assert!(rsc.contains(&psk));
        assert!(rsc.contains("192.168.20.0/24"));
        assert!(rsc.contains("/ip/route"));
    }
}

/// Target platform for a generated single-use offline spoke provisioning script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpokeScriptPlatform {
    Openwrt,
    LinuxSystemd,
}

fn validate_shell_endpoint(endpoint: &str) -> Result<String, CoreError> {
    let ep = endpoint.trim();
    let ok = !ep.is_empty()
        && ep.len() <= 128
        && ep
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_' | '[' | ']'));
    if ok {
        Ok(ep.to_owned())
    } else {
        Err(CoreError::InvalidNodeName(
            "hub endpoint contains characters unsafe for shell provisioning scripts".to_owned(),
        ))
    }
}

/// Renders a self-contained, single-use offline provisioning script for an
/// OpenWrt or Linux systemd Subnetra spoke. The script writes
/// /etc/subnetra/spoke.json with mode 0600, configures the platform service
/// manager, and starts subnetrad. All inputs are validated by
/// build_spoke_config and shell-safety checks before rendering.
pub fn render_spoke_provision_script(
    input: &SpokeBundleInput,
    platform: SpokeScriptPlatform,
) -> Result<String, CoreError> {
    let cfg = build_spoke_config(input)?;
    let endpoint = validate_shell_endpoint(&input.hub_endpoint)?;
    let hub_ip = Ipv4Addr::from(input.virtual_subnet.network() | u32::from(input.hub_local_id));
    let mut spoke_json = serde_json::to_string_pretty(&cfg).map_err(|e| {
        CoreError::InvalidNodeName(format!("failed to serialize spoke config: {e}"))
    })?;
    spoke_json.push('\n');
    if spoke_json.lines().any(|l| l.trim() == "SUBGRID_SPOKE_EOF") {
        return Err(CoreError::InvalidNodeName(
            "spoke config collides with heredoc delimiter".to_owned(),
        ));
    }
    let name = &input.node_name;
    let remotes = &input.remote_routes;
    let exports = &input.local_routes;

    let mut out = String::new();
    out.push_str("#!/bin/sh\n");
    match platform {
        SpokeScriptPlatform::Openwrt => out.push_str(
            "# Subgrid One-Time Offline Provisioning Script (OpenWrt 21.02+ / procd / UCI)\n",
        ),
        SpokeScriptPlatform::LinuxSystemd => {
            out.push_str("# Subgrid One-Time Offline Provisioning Script (Linux systemd)\n");
        }
    }
    out.push_str(
        "# WARNING: Contains a unique 256-bit link PSK. Run once as root, then delete this file.\n",
    );
    out.push_str(&format!("# Hub: {} ({endpoint})\n", input.hub_id));
    out.push_str(&format!(
        "# Node: {name} | peer_id={} | type={} | role={}\n",
        cfg.local_id,
        input.node_type.as_str(),
        cfg.role
    ));
    out.push_str(&format!(
        "# Overlay: {} (subnet {}, hub gateway {}, mtu {}, obfuscate={})\n",
        input.overlay_ip, input.virtual_subnet, hub_ip, cfg.local_tun_mtu, cfg.obfuscate
    ));
    if !exports.is_empty() {
        out.push_str(&format!("# Exported LANs: {}\n", exports.join(", ")));
    }
    if !remotes.is_empty() {
        out.push_str(&format!("# Remote LANs via hub: {}\n", remotes.join(", ")));
    }
    out.push_str("#\n# Run as root, then securely delete this file.\n\n");
    out.push_str("set -eu\numask 077\n\n");
    out.push_str(
        "# Operator overrides (optional): set before running to fit custom layouts, e.g.\n\
         #   SUBNETRAD_BIN=/opt/subnetra/bin/subnetrad TUN_DEV=sn0 sh ./this-script.sh\n\
         # SUBNETRAD_BIN: subnetrad binary used by the service unit.\n\
         # TUN_DEV: name of the Subnetra tun device used for routes and (OpenWrt) UCI.\n",
    );
    // Explicit override wins; otherwise prefer subnetrad found on PATH, then the platform default.
    let default_bin = match platform {
        SpokeScriptPlatform::Openwrt => "/usr/bin/subnetrad",
        SpokeScriptPlatform::LinuxSystemd => "/usr/local/bin/subnetrad",
    };
    out.push_str(&format!(
        "if [ -z \"${{SUBNETRAD_BIN:-}}\" ]; then\n  SUBNETRAD_BIN=\"$(command -v subnetrad 2>/dev/null || true)\"\nfi\nSUBNETRAD_BIN=\"${{SUBNETRAD_BIN:-{default_bin}}}\"\n"
    ));
    out.push_str("TUN_DEV=\"${TUN_DEV:-subnetra0}\"\n\n");
    out.push_str(
        "if [ \"$(id -u)\" -ne 0 ]; then\n  echo \"error: must run as root\" >&2\n  exit 1\nfi\n\n",
    );

    out.push_str("# 1. Write the Subnetra spoke configuration (mode 0600, directory 0700).\n");
    out.push_str("SG_CONF_DIR=/etc/subnetra\nSG_CONF=\"$SG_CONF_DIR/spoke.json\"\n");
    out.push_str("mkdir -p \"$SG_CONF_DIR\"\nchmod 0700 \"$SG_CONF_DIR\"\n");
    out.push_str("SG_TMP=\"$SG_CONF.tmp.$$\"\n");
    out.push_str("cat > \"$SG_TMP\" <<'SUBGRID_SPOKE_EOF'\n");
    out.push_str(&spoke_json);
    out.push_str("SUBGRID_SPOKE_EOF\n");
    out.push_str(
        "chmod 0600 \"$SG_TMP\"\nmv -f \"$SG_TMP\" \"$SG_CONF\"\nchmod 0600 \"$SG_CONF\"\n",
    );
    out.push_str("echo \"wrote $SG_CONF (0600)\"\n\n");

    let route_lines = |out: &mut String| {
        for cidr in remotes {
            out.push_str(&format!(
                "ip route replace {cidr} via {hub_ip} dev \"$TUN_DEV\" 2>/dev/null || echo \"note: add route {cidr} via {hub_ip} after $TUN_DEV is up\" >&2\n"
            ));
        }
    };

    match platform {
        SpokeScriptPlatform::Openwrt => {
            out.push_str(
                "# 2. UCI/netifd: unmanaged interface bound to the Subnetra tun device, plus a\n",
            );
            out.push_str(
                "#    dedicated firewall zone. Existing LAN/WAN zones are never modified.\n",
            );
            out.push_str("if command -v uci >/dev/null 2>&1; then\n");
            out.push_str("  uci -q get network.subnetra >/dev/null 2>&1 || uci set network.subnetra=interface\n");
            out.push_str("  uci set network.subnetra.proto='none'\n");
            out.push_str("  uci set network.subnetra.device=\"$TUN_DEV\"\n");
            out.push_str("  uci -q delete firewall.subnetra_zone || true\n");
            out.push_str("  uci set firewall.subnetra_zone=zone\n");
            out.push_str("  uci set firewall.subnetra_zone.name='subnetra'\n");
            out.push_str("  uci add_list firewall.subnetra_zone.network='subnetra'\n");
            out.push_str("  uci set firewall.subnetra_zone.input='ACCEPT'\n");
            out.push_str("  uci set firewall.subnetra_zone.output='ACCEPT'\n");
            out.push_str("  uci set firewall.subnetra_zone.forward='REJECT'\n");
            out.push_str("  uci set firewall.subnetra_fwd_lan=forwarding\n");
            out.push_str("  uci set firewall.subnetra_fwd_lan.src='subnetra'\n");
            out.push_str("  uci set firewall.subnetra_fwd_lan.dest='lan'\n");
            out.push_str("  uci set firewall.subnetra_fwd_from_lan=forwarding\n");
            out.push_str("  uci set firewall.subnetra_fwd_from_lan.src='lan'\n");
            out.push_str("  uci set firewall.subnetra_fwd_from_lan.dest='subnetra'\n");
            out.push_str("  uci commit network\n  uci commit firewall\n");
            out.push_str("  /etc/init.d/network reload >/dev/null 2>&1 || true\n");
            out.push_str("  /etc/init.d/firewall reload >/dev/null 2>&1 || true\n");
            out.push_str("else\n  echo \"warning: uci not found; skipping network/firewall configuration\" >&2\nfi\n\n");

            if !remotes.is_empty() {
                out.push_str(
                    "# 3. Static routes toward remote LANs via the hub overlay gateway.\n",
                );
                route_lines(&mut out);
                out.push('\n');
            }

            out.push_str("# 4. Install the procd init script and enable/start the service.\n");
            out.push_str("SG_BIN=\"$SUBNETRAD_BIN\"\n");
            out.push_str("cat > /etc/init.d/subnetrad <<SUBGRID_INIT_EOF\n");
            out.push_str(
                "#!/bin/sh /etc/rc.common\n# Subnetra spoke service (installed by Subgrid offline bundle)\n",
            );
            out.push_str("START=95\nSTOP=10\nUSE_PROCD=1\n\n");
            out.push_str("start_service() {\n\tprocd_open_instance\n");
            out.push_str("\tprocd_set_param command $SG_BIN --config /etc/subnetra/spoke.json\n");
            out.push_str("\tprocd_set_param respawn 3600 5 0\n");
            out.push_str("\tprocd_set_param file /etc/subnetra/spoke.json\n");
            out.push_str("\tprocd_set_param stdout 1\n\tprocd_set_param stderr 1\n");
            out.push_str("\tprocd_close_instance\n}\n");
            out.push_str("SUBGRID_INIT_EOF\n");
            out.push_str("chmod 0755 /etc/init.d/subnetrad\n");
            out.push_str("/etc/init.d/subnetrad enable\n");
            out.push_str("/etc/init.d/subnetrad restart || /etc/init.d/subnetrad start\n");
            out.push_str(&format!(
                "echo \"Subgrid OpenWrt spoke {name} provisioned.\"\n"
            ));
        }
        SpokeScriptPlatform::LinuxSystemd => {
            if !remotes.is_empty() {
                out.push_str(
                    "# 2. Static routes toward remote LANs via the hub overlay gateway.\n",
                );
                route_lines(&mut out);
                out.push('\n');
            }
            out.push_str("# 3. Install a hardened systemd unit and enable/start it.\n");
            out.push_str("if ! command -v systemctl >/dev/null 2>&1; then\n  echo \"error: systemctl not found\" >&2\n  exit 1\nfi\n");
            out.push_str("SG_BIN=\"$SUBNETRAD_BIN\"\n");
            out.push_str("SG_UNIT=/etc/systemd/system/subnetrad-spoke.service\n");
            out.push_str("cat > \"$SG_UNIT\" <<SUBGRID_UNIT_EOF\n");
            out.push_str(
                "[Unit]\nDescription=Subnetra spoke data plane (provisioned by Subgrid)\n",
            );
            out.push_str("After=network-online.target\nWants=network-online.target\n\n");
            out.push_str("[Service]\nType=simple\n");
            out.push_str("ExecStart=${SG_BIN} --config /etc/subnetra/spoke.json\n");
            out.push_str("Restart=on-failure\nRestartSec=5\nUMask=0077\n");
            out.push_str(
                "NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n",
            );
            out.push_str(
                "ProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictRealtime=yes\n",
            );
            out.push_str("RestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryDenyWriteExecute=yes\n");
            out.push_str("# The data plane needs CAP_NET_ADMIN to manage its tun device.\n");
            out.push_str(
                "CapabilityBoundingSet=CAP_NET_ADMIN\nAmbientCapabilities=CAP_NET_ADMIN\n",
            );
            out.push_str("DeviceAllow=/dev/net/tun rw\nReadWritePaths=/etc/subnetra\n\n");
            out.push_str("[Install]\nWantedBy=multi-user.target\n");
            out.push_str("SUBGRID_UNIT_EOF\n");
            out.push_str("chmod 0644 \"$SG_UNIT\"\n");
            out.push_str("systemctl daemon-reload\nsystemctl enable --now subnetrad-spoke\n");
            out.push_str(&format!(
                "echo \"Subgrid Linux systemd spoke {name} provisioned.\"\n"
            ));
        }
    }
    Ok(out)
}

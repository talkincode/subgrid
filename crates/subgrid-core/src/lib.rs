//! Core domain logic for Subgrid: canonical RFC 1918 CIDR validation,
//! authoritative IPAM allocation, node taxonomy, and Subnetra config generation.

pub mod crypto;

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

/// Three-tier spoke taxonomy managed by Subgrid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    GeneralHost,
    NetworkDevice,
    EdgeNode,
}

impl NodeType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GeneralHost => "general_host",
            Self::NetworkDevice => "network_device",
            Self::EdgeNode => "edge_node",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "general_host" => Some(Self::GeneralHost),
            "network_device" => Some(Self::NetworkDevice),
            "edge_node" => Some(Self::EdgeNode),
            _ => None,
        }
    }

    /// Recommended default TUN MTU per device class.
    pub const fn default_mtu(self) -> u16 {
        match self {
            Self::GeneralHost => 1436,
            Self::NetworkDevice => 1436,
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
        obfuscate,
        local_routes: None,
        remote_routes: None,
        lan_groups: if has_routing { lan_groups } else { None },
        peers,
    };
    verify_unique_psks(&cfg)?;
    Ok(cfg)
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
}

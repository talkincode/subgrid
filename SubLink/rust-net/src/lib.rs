//! Userspace Subnetra v1 coexistence engine:
//! - Pure userspace IPv4/TCP stack (`smoltcp`) — zero Android VpnService slot!
//! - Local SOCKS5 server on `127.0.0.1:<port>` strictly scoped to RFC 1918 overlay prefixes.
//! - Exposed to Kotlin via 3 safe JNI entry points: `nativeStart`, `nativeStop`, `nativeStats`.

mod protocol;

use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use protocol::{decode_psk_hex, OpenOutcome, Receiver, Sender, MAX_PLAINTEXT};
use rand::Rng;
use serde::{Deserialize, Serialize};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_SOCKS_CONNS: usize = 32;
const TCP_BUF_SIZE: usize = 32 * 1024;

#[derive(Deserialize)]
pub struct StartConfig {
    pub local_id: u16,
    pub hub_id: u16,
    pub hub_endpoint: String,
    pub local_tun_ip: String,
    pub virtual_subnet: String,
    #[serde(default)]
    pub remote_routes: Vec<String>,
    pub psk: String,
    #[serde(default = "default_true")]
    pub obfuscate: bool,
    #[serde(default = "default_mtu")]
    pub mtu: usize,
    #[serde(default = "default_keepalive")]
    pub keepalive_secs: u64,
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,
}

fn default_true() -> bool {
    true
}
fn default_mtu() -> usize {
    1400
}
fn default_keepalive() -> u64 {
    20
}
fn default_socks_port() -> u16 {
    1080
}

#[derive(Serialize)]
struct StatsSnapshot {
    running: bool,
    socks_port: u16,
    active_conns: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    tx_packets: u64,
    rx_packets: u64,
    keepalives_sent: u64,
    drops_auth: u64,
    drops_replay: u64,
    drops_other: u64,
    last_rx_ms: u64,
    error: Option<String>,
}

#[derive(Default)]
struct SharedStats {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    keepalives_sent: AtomicU64,
    drops_auth: AtomicU64,
    drops_replay: AtomicU64,
    drops_other: AtomicU64,
    last_rx_ms: AtomicU64,
    active_conns: AtomicU64,
    socks_port: AtomicU64,
    running: AtomicBool,
    error: Mutex<Option<String>>,
}

impl SharedStats {
    fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            running: self.running.load(Ordering::Relaxed),
            socks_port: self.socks_port.load(Ordering::Relaxed) as u16,
            active_conns: self.active_conns.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            keepalives_sent: self.keepalives_sent.load(Ordering::Relaxed),
            drops_auth: self.drops_auth.load(Ordering::Relaxed),
            drops_replay: self.drops_replay.load(Ordering::Relaxed),
            drops_other: self.drops_other.load(Ordering::Relaxed),
            last_rx_ms: self.last_rx_ms.load(Ordering::Relaxed),
            error: self.error.lock().ok().and_then(|g| g.clone()),
        }
    }
}

#[derive(Clone, Copy)]
struct Ipv4Prefix {
    network: u32,
    mask: u32,
}

impl Ipv4Prefix {
    fn parse_rfc1918(cidr: &str) -> Result<Self, String> {
        let (ip_s, p_s) = cidr
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR: {cidr}"))?;
        let ip: Ipv4Addr = ip_s
            .parse()
            .map_err(|_| format!("invalid IPv4: {ip_s}"))?;
        let prefix: u8 = p_s
            .parse()
            .map_err(|_| format!("invalid prefix: {p_s}"))?;
        if !(8..=32).contains(&prefix) {
            return Err(format!("prefix out of range: {prefix}"));
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let network = u32::from(ip) & mask;
        let octets = Ipv4Addr::from(network).octets();
        let is_rfc1918 = (octets[0] == 10)
            || (octets[0] == 172 && (16..=31).contains(&octets[1]))
            || (octets[0] == 192 && octets[1] == 168);
        if !is_rfc1918 {
            return Err(format!("prefix must be RFC 1918 (CGNAT rejected): {cidr}"));
        }
        Ok(Self { network, mask })
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

struct TunnelDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl TunnelDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }
}

struct VecRxToken(Vec<u8>);
impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for TunnelDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct RelayConn {
    tcp: TcpStream,
    handle: SocketHandle,
    target_ip: Ipv4Addr,
    target_port: u16,
    replied: bool,
    from_client: Vec<u8>,
    to_client: Vec<u8>,
}

struct EngineHandle {
    stop: Arc<AtomicBool>,
    stats: Arc<SharedStats>,
    worker: Option<JoinHandle<()>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn resolve_hub(endpoint: &str) -> Result<SocketAddr, String> {
    use std::net::ToSocketAddrs;
    endpoint
        .trim()
        .to_socket_addrs()
        .map_err(|e| format!("resolve hub endpoint failed: {e}"))?
        .next()
        .ok_or_else(|| "hub endpoint resolved to empty address".to_owned())
}

fn is_allowed_target(ip: Ipv4Addr, allowed: &[Ipv4Prefix]) -> bool {
    allowed.iter().any(|p| p.contains(ip))
}

fn next_keepalive_delay(base_secs: u64, obfuscate: bool) -> Duration {
    let base_ms = base_secs.max(5) * 1000;
    if obfuscate {
        let half = base_ms / 2;
        let jitter: u64 = rand::thread_rng().gen_range(0..=half);
        Duration::from_millis(half + jitter)
    } else {
        Duration::from_millis(base_ms)
    }
}

/// Non-blocking incremental SOCKS5 handshake helper (runs on accepted loopback TcpStream).
/// Supports only NO_AUTH (0x00) and CONNECT (0x01) to IPv4 or IPv4 literal strings.
fn try_accept_socks5(
    mut stream: TcpStream,
    allowed_prefixes: &[Ipv4Prefix],
) -> Option<(TcpStream, Ipv4Addr, u16)> {
    // On Linux/Android, accept() may inherit O_NONBLOCK from the listener.
    // Switch to blocking for the brief local SOCKS5 greeting/CONNECT exchange.
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_millis(1200))).ok()?;
    stream.set_write_timeout(Some(Duration::from_millis(1200))).ok()?;

    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).ok()?;
    if greeting[0] != 0x05 {
        return None;
    }
    let nmethods = greeting[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).ok()?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]);
        return None;
    }
    stream.write_all(&[0x05, 0x00]).ok()?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).ok()?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = stream.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return None;
    }

    let target_ip = match req[3] {
        0x01 => {
            let mut oct = [0u8; 4];
            stream.read_exact(&mut oct).ok()?;
            Ipv4Addr::from(oct)
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b).ok()?;
            let mut host_b = vec![0u8; len_b[0] as usize];
            stream.read_exact(&mut host_b).ok()?;
            let host_s = std::str::from_utf8(&host_b).ok()?;
            match host_s.parse::<Ipv4Addr>() {
                Ok(ip) => ip,
                Err(_) => {
                    let _ = stream.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    return None;
                }
            }
        }
        _ => {
            let _ = stream.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return None;
        }
    };

    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b).ok()?;
    let target_port = u16::from_be_bytes(port_b);

    if !is_allowed_target(target_ip, allowed_prefixes) {
        // Reject non-overlay / public internet targets (strict RFC 1918 split-tunnel boundary)
        let _ = stream.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return None;
    }

    stream.set_nonblocking(true).ok()?;
    stream.set_nodelay(true).ok()?;
    Some((stream, target_ip, target_port))
}

fn run_engine(cfg: StartConfig, stop: Arc<AtomicBool>, stats: Arc<SharedStats>) {
    let init = (|| -> Result<_, String> {
        let psk = decode_psk_hex(&cfg.psk)?;
        let local_prefix = Ipv4Prefix::parse_rfc1918(&cfg.local_tun_ip)?;
        let vsubnet = Ipv4Prefix::parse_rfc1918(&cfg.virtual_subnet)?;
        let local_ip_str = cfg.local_tun_ip.split('/').next().unwrap_or("");
        let local_ip: Ipv4Addr = local_ip_str
            .parse()
            .map_err(|_| format!("invalid local_tun_ip: {}", cfg.local_tun_ip))?;
        let local_prefix_len: u8 = cfg
            .local_tun_ip
            .split('/')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(24);
        let _ = local_prefix;

        let mut allowed = vec![vsubnet];
        for r in &cfg.remote_routes {
            allowed.push(Ipv4Prefix::parse_rfc1918(r)?);
        }

        let hub_addr = resolve_hub(&cfg.hub_endpoint)?;
        let udp = UdpSocket::bind("0.0.0.0:0")
            .map_err(|e| format!("failed to bind UDP socket: {e}"))?;
        udp.set_nonblocking(true)
            .map_err(|e| format!("failed to set UDP nonblocking: {e}"))?;

        let listener = TcpListener::bind(("127.0.0.1", cfg.socks_port))
            .or_else(|_| TcpListener::bind(("127.0.0.1", 0)))
            .map_err(|e| format!("failed to bind local SOCKS5 listener: {e}"))?;
        let actual_port = listener
            .local_addr()
            .map_err(|e| e.to_string())?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set SOCKS5 listener nonblocking: {e}"))?;

        let sender = Sender::new(&psk, cfg.local_id, cfg.hub_id, cfg.obfuscate)?;
        let receiver = Receiver::new(&psk, cfg.hub_id, cfg.local_id, cfg.obfuscate);

        Ok((
            local_ip,
            local_prefix_len,
            allowed,
            hub_addr,
            udp,
            listener,
            actual_port,
            sender,
            receiver,
        ))
    })();

    let (
        local_ip,
        local_prefix_len,
        allowed_prefixes,
        hub_addr,
        udp,
        listener,
        actual_socks_port,
        mut sender,
        mut receiver,
    ) = match init {
        Ok(v) => v,
        Err(msg) => {
            if let Ok(mut g) = stats.error.lock() {
                *g = Some(msg);
            }
            stats.running.store(false, Ordering::Relaxed);
            return;
        }
    };

    stats
        .socks_port
        .store(u64::from(actual_socks_port), Ordering::Relaxed);
    stats.running.store(true, Ordering::Relaxed);

    // Coexistence mode often runs over another VPN (e.g. APa) or cellular NAT.
    // 1200 keeps outer UDP datagrams <= 1264 bytes so full TCP segments never black-hole.
    let mtu = cfg.mtu.clamp(1120, 1200);
    let mut device = TunnelDevice::new(mtu);
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut device, SmolInstant::now());
    let oct = local_ip.octets();
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(oct[0], oct[1], oct[2], oct[3])),
                local_prefix_len,
            ))
            .ok();
    });
    // Route all allowed overlay prefixes through the virtual gateway (no gateway MAC needed for IP medium)
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(oct[0], oct[1], oct[2], oct[3]))
        .ok();

    let mut sockets = SocketSet::new(vec![]);
    let mut conns: Vec<RelayConn> = Vec::new();
    let mut ephemeral_port: u16 = 40000;

    // Immediate keepalive so Hub learns our NAT endpoint right away
    let ka = sender.seal_keepalive();
    if udp.send_to(&ka, hub_addr).is_ok() {
        stats.keepalives_sent.fetch_add(1, Ordering::Relaxed);
    }
    let mut next_ka_at = Instant::now() + next_keepalive_delay(cfg.keepalive_secs, cfg.obfuscate);
    let mut rx_buf = [0u8; 2048];
    let mut tcp_tmp = [0u8; 16384];

    while !stop.load(Ordering::Relaxed) {
        let mut did_work = false;

        // 1. Drain incoming UDP datagrams from Hub
        loop {
            match udp.recv_from(&mut rx_buf) {
                Ok((n, _src)) => {
                    did_work = true;
                    match receiver.open(&rx_buf[..n]) {
                        OpenOutcome::Data(pkt) => {
                            if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
                                stats.rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.last_rx_ms.store(now_ms(), Ordering::Relaxed);
                                device.rx_queue.push_back(pkt);
                            }
                        }
                        OpenOutcome::Keepalive => {
                            stats.last_rx_ms.store(now_ms(), Ordering::Relaxed);
                        }
                        OpenOutcome::DropAuth => {
                            stats.drops_auth.fetch_add(1, Ordering::Relaxed);
                        }
                        OpenOutcome::DropReplay => {
                            stats.drops_replay.fetch_add(1, Ordering::Relaxed);
                        }
                        OpenOutcome::DropOther => {
                            stats.drops_other.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        // 2. Accept incoming local SOCKS5 connections (127.0.0.1 only)
        if conns.len() < MAX_SOCKS_CONNS {
            while let Ok((stream, _addr)) = listener.accept() {
                did_work = true;
                if let Some((tcp, target_ip, target_port)) =
                    try_accept_socks5(stream, &allowed_prefixes)
                {
                    let rx_b = TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                    let tx_b = TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                    let sock = TcpSocket::new(rx_b, tx_b);
                    let handle = sockets.add(sock);
                    ephemeral_port = if ephemeral_port >= 60000 {
                        40000
                    } else {
                        ephemeral_port + 1
                    };
                    let remote_oct = target_ip.octets();
                    let remote_ep = IpEndpoint::new(
                        IpAddress::Ipv4(Ipv4Address::new(
                            remote_oct[0],
                            remote_oct[1],
                            remote_oct[2],
                            remote_oct[3],
                        )),
                        target_port,
                    );
                    let smol_sock = sockets.get_mut::<TcpSocket>(handle);
                    if smol_sock.connect(iface.context(), remote_ep, ephemeral_port).is_ok() {
                        conns.push(RelayConn {
                            tcp,
                            handle,
                            target_ip,
                            target_port,
                            replied: false,
                            from_client: Vec::new(),
                            to_client: Vec::new(),
                        });
                    } else {
                        sockets.remove(handle);
                    }
                }
                if conns.len() >= MAX_SOCKS_CONNS {
                    break;
                }
            }
        }

        // 3. Poll smoltcp stack
        let smol_now = SmolInstant::now();
        if matches!(
            iface.poll(smol_now, &mut device, &mut sockets),
            smoltcp::iface::PollResult::SocketStateChanged
        ) {
            did_work = true;
        }

        // 4. Pump data between local TCP sockets and smoltcp TCP sockets
        let mut idx = 0;
        while idx < conns.len() {
            let mut drop_conn = false;
            {
                let c = &mut conns[idx];
                let s = sockets.get_mut::<TcpSocket>(c.handle);

                if !c.replied {
                    match s.state() {
                        TcpState::Established => {
                            let ok_reply = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                            if c.tcp.write_all(&ok_reply).is_ok() {
                                c.replied = true;
                                did_work = true;
                            } else {
                                drop_conn = true;
                            }
                        }
                        TcpState::Closed | TcpState::TimeWait => {
                            let _ = c.tcp.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                            drop_conn = true;
                        }
                        _ => {}
                    }
                }

                if !drop_conn && c.replied {
                    // Client -> smoltcp
                    if c.from_client.len() < TCP_BUF_SIZE {
                        match c.tcp.read(&mut tcp_tmp) {
                            Ok(0) => {
                                s.close();
                                did_work = true;
                            }
                            Ok(n) => {
                                c.from_client.extend_from_slice(&tcp_tmp[..n]);
                                did_work = true;
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(_) => drop_conn = true,
                        }
                    }
                    if !c.from_client.is_empty() && s.can_send() {
                        if let Ok(sent) = s.send_slice(&c.from_client) {
                            if sent > 0 {
                                c.from_client.drain(..sent);
                                did_work = true;
                            }
                        }
                    }

                    // smoltcp -> Client
                    if c.to_client.len() < TCP_BUF_SIZE && s.can_recv() {
                        if let Ok(n) = s.recv_slice(&mut tcp_tmp) {
                            if n > 0 {
                                c.to_client.extend_from_slice(&tcp_tmp[..n]);
                                did_work = true;
                            }
                        }
                    }
                    if !c.to_client.is_empty() {
                        match c.tcp.write(&c.to_client) {
                            Ok(n) if n > 0 => {
                                c.to_client.drain(..n);
                                did_work = true;
                            }
                            Ok(_) => {}
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(_) => drop_conn = true,
                        }
                    }

                    if matches!(s.state(), TcpState::Closed | TcpState::TimeWait)
                        && c.to_client.is_empty()
                    {
                        drop_conn = true;
                    }
                }
            }

            if drop_conn {
                let removed = conns.swap_remove(idx);
                let _ = (removed.target_ip, removed.target_port);
                sockets.remove(removed.handle);
                did_work = true;
            } else {
                idx += 1;
            }
        }
        stats.active_conns.store(conns.len() as u64, Ordering::Relaxed);

        // 5. Poll smoltcp again to emit newly queued segments, then encrypt & send via UDP
        let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);
        while let Some(pkt) = device.tx_queue.pop_front() {
            if pkt.len() <= MAX_PLAINTEXT {
                let dgram = sender.seal_data(&pkt);
                if udp.send_to(&dgram, hub_addr).is_ok() {
                    stats.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                }
                did_work = true;
            }
        }

        // 6. Keepalive timer
        if Instant::now() >= next_ka_at {
            let ka = sender.seal_keepalive();
            if udp.send_to(&ka, hub_addr).is_ok() {
                stats.keepalives_sent.fetch_add(1, Ordering::Relaxed);
            }
            next_ka_at = Instant::now() + next_keepalive_delay(cfg.keepalive_secs, cfg.obfuscate);
        }

        if !did_work {
            thread::sleep(Duration::from_millis(5));
        }
    }

    stats.running.store(false, Ordering::Relaxed);
}

#[no_mangle]
pub extern "system" fn Java_com_subgrid_sublink_vpn_SubLinkNetNative_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
) -> jlong {
    let raw: String = match env.get_string(&config_json) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    let cfg: StartConfig = match serde_json::from_str(&raw) {
        Ok(c) => c,
        Err(_) => return 0,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(SharedStats::default());
    let stop_bg = stop.clone();
    let stats_bg = stats.clone();
    let worker = thread::spawn(move || run_engine(cfg, stop_bg, stats_bg));
    // Wait briefly so socks_port & early errors are populated
    thread::sleep(Duration::from_millis(60));
    let boxed = Box::new(EngineHandle {
        stop,
        stats,
        worker: Some(worker),
    });
    Box::into_raw(boxed) as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_subgrid_sublink_vpn_SubLinkNetNative_nativeStats(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    if handle == 0 {
        return std::ptr::null_mut();
    }
    let eng = unsafe { &*(handle as *const EngineHandle) };
    let json = serde_json::to_string(&eng.stats.snapshot()).unwrap_or_else(|_| "{}".to_owned());
    match env.new_string(json) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_subgrid_sublink_vpn_SubLinkNetNative_nativeStop(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jint {
    if handle == 0 {
        return 0;
    }
    let mut boxed = unsafe { Box::from_raw(handle as *mut EngineHandle) };
    boxed.stop.store(true, Ordering::Relaxed);
    if let Some(w) = boxed.worker.take() {
        let _ = w.join();
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks5_accepts_nonblocking_listener_rfc1918_and_rejects_public() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let allowed = vec![Ipv4Prefix::parse_rfc1918("10.79.0.0/24").unwrap()];

        // 1. Valid RFC 1918 target (10.79.0.1:8443)
        let client_ok = thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(&[0x05, 0x01, 0x00]).unwrap();
            let mut rep = [0u8; 2];
            c.read_exact(&mut rep).unwrap();
            assert_eq!(rep, [0x05, 0x00]);
            c.write_all(&[0x05, 0x01, 0x00, 0x01, 10, 79, 0, 1, 0x20, 0xfb])
                .unwrap();
        });
        let accepted = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("{e}"),
            }
        };
        let res = try_accept_socks5(accepted, &allowed);
        assert!(res.is_some());
        let (_s, ip, port) = res.unwrap();
        assert_eq!(ip, Ipv4Addr::new(10, 79, 0, 1));
        assert_eq!(port, 8443);
        client_ok.join().unwrap();

        // 2. Public IP target (8.8.8.8:443) must be rejected
        let client_pub = thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(&[0x05, 0x01, 0x00]).unwrap();
            let mut rep = [0u8; 2];
            c.read_exact(&mut rep).unwrap();
            c.write_all(&[0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8, 0x01, 0xbb])
                .unwrap();
            let mut err_rep = [0u8; 10];
            c.read_exact(&mut err_rep).unwrap();
            assert_eq!(err_rep[1], 0x02); // ruleset rejection
        });
        let accepted2 = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("{e}"),
            }
        };
        assert!(try_accept_socks5(accepted2, &allowed).is_none());
        client_pub.join().unwrap();
    }
}

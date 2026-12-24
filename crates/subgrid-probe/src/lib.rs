//! Isolated, read-only active probe library for Subgrid M4 diagnostics.
//!
//! Designed to run in a dedicated process (reusing the reserved `peer_id = 2` probe slot
//! when `reserve_probe = true`), strictly bounded in target scope, timeout, and concurrency.
//! Zero `unsafe` code; zero configuration or state mutations.

use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subgrid_core::Ipv4Cidr;
use subgrid_core::diagnostics::{ProbeKind, ProbeStatus, RootCause};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::sync::Semaphore;

/// Reserved peer slot for isolated active probe traffic when `reserve_probe_slot = true`.
pub const RESERVED_PROBE_PEER_ID: u32 = 2;
pub const DEFAULT_TIMEOUT_MS: u64 = 2_000;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 10_000;
pub const MAX_CONCURRENT_PROBES: usize = 4;
pub const MIN_PMTU_BYTES: u16 = 576;
pub const MAX_PMTU_BYTES: u16 = 1500;
pub const DEFAULT_PMTU_UDP_PORT: u16 = 33434;
const IPV4_UDP_HEADER_BYTES: u16 = 28;
const HEALTHY_PMTU_THRESHOLD: u16 = 1280;

#[derive(Clone, Debug)]
pub struct ProbeRequest {
    pub target: Ipv4Addr,
    pub mode: ProbeKind,
    pub port: Option<u16>,
    pub timeout_ms: u64,
    pub allowed_subnet: Option<Ipv4Cidr>,
    pub allow_loopback: bool,
    pub probe_peer_id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub probe_peer_id: u32,
    pub target_ip: String,
    pub mode: ProbeKind,
    pub port: Option<u16>,
    pub status: ProbeStatus,
    pub rtt_ms: Option<u32>,
    pub pmtu_bytes: Option<u16>,
    pub root_cause_hint: RootCause,
    pub detail: String,
}

/// Strict target guardrail: only managed overlay subnet IPs (or RFC 1918 when no subnet is
/// specified, plus explicit loopback opt-in for tests) are permitted.
pub fn validate_target_ip(
    target: Ipv4Addr,
    allowed_subnet: Option<Ipv4Cidr>,
    allow_loopback: bool,
) -> Result<(), String> {
    if target.is_unspecified()
        || target.is_broadcast()
        || target.is_multicast()
        || target.is_link_local()
    {
        return Err(format!("refused non-unicast target IP: {target}"));
    }
    if target.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(format!(
            "refused loopback target IP {target} without explicit allow_loopback"
        ));
    }
    if let Some(subnet) = allowed_subnet {
        if !subnet.contains(u32::from(target)) {
            return Err(format!(
                "target IP {target} is outside managed overlay subnet {subnet}"
            ));
        }
        return Ok(());
    }
    if !Ipv4Cidr::host(target).is_rfc1918() {
        return Err(format!(
            "refused non-RFC1918 target IP {target}; active probes are restricted to private overlay space"
        ));
    }
    Ok(())
}

pub fn clamp_timeout(timeout_ms: u64) -> Duration {
    Duration::from_millis(timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS))
}

/// Execute a single bounded active probe.
pub async fn run_probe(req: &ProbeRequest) -> Result<ProbeResult, String> {
    validate_target_ip(req.target, req.allowed_subnet, req.allow_loopback)?;
    let timeout = clamp_timeout(req.timeout_ms);

    match req.mode {
        ProbeKind::Tcp => {
            let port = req
                .port
                .filter(|&p| p > 0)
                .ok_or_else(|| "TCP probe requires a valid port (1..=65535)".to_owned())?;
            Ok(probe_tcp(req.target, port, timeout, req.probe_peer_id).await)
        }
        ProbeKind::Icmp => Ok(probe_icmp(req.target, timeout, req.probe_peer_id).await),
        ProbeKind::Pmtu => {
            let port = req.port.filter(|&p| p > 0).unwrap_or(DEFAULT_PMTU_UDP_PORT);
            Ok(probe_pmtu(req.target, port, timeout, req.probe_peer_id).await)
        }
    }
}

/// Execute multiple bounded probes with a strict concurrency cap (`MAX_CONCURRENT_PROBES`).
pub async fn run_probe_batch(requests: Vec<ProbeRequest>) -> Vec<Result<ProbeResult, String>> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
    let mut handles = Vec::with_capacity(requests.len());
    for req in requests {
        let sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "probe concurrency semaphore closed".to_owned())?;
            run_probe(&req).await
        }));
    }
    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        match h.await {
            Ok(r) => results.push(r),
            Err(e) => results.push(Err(format!("probe task failed: {e}"))),
        }
    }
    results
}

/// Real async TCP connect reachability & RTT probe.
pub async fn probe_tcp(
    target: Ipv4Addr,
    port: u16,
    timeout: Duration,
    probe_peer_id: u32,
) -> ProbeResult {
    let addr = SocketAddr::V4(SocketAddrV4::new(target, port));
    let started = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
            drop(stream);
            ProbeResult {
                probe_peer_id,
                target_ip: target.to_string(),
                mode: ProbeKind::Tcp,
                port: Some(port),
                status: ProbeStatus::Ok,
                rtt_ms: Some(rtt_ms),
                pmtu_bytes: None,
                root_cause_hint: RootCause::Healthy,
                detail: format!("TCP connect to {addr} succeeded in {rtt_ms}ms"),
            }
        }
        Ok(Err(err)) => {
            let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
            let (detail, hint) = match err.kind() {
                ErrorKind::ConnectionRefused => (
                    format!(
                        "TCP connect to {addr} refused (host reachable, port closed) in {rtt_ms}ms"
                    ),
                    RootCause::Unreachable,
                ),
                ErrorKind::TimedOut => (
                    format!("TCP connect to {addr} timed out after {rtt_ms}ms"),
                    RootCause::Unreachable,
                ),
                _ => (
                    format!("TCP connect to {addr} failed: {err}"),
                    RootCause::Unreachable,
                ),
            };
            ProbeResult {
                probe_peer_id,
                target_ip: target.to_string(),
                mode: ProbeKind::Tcp,
                port: Some(port),
                status: ProbeStatus::Failed,
                rtt_ms: Some(rtt_ms),
                pmtu_bytes: None,
                root_cause_hint: hint,
                detail,
            }
        }
        Err(_) => ProbeResult {
            probe_peer_id,
            target_ip: target.to_string(),
            mode: ProbeKind::Tcp,
            port: Some(port),
            status: ProbeStatus::Failed,
            rtt_ms: None,
            pmtu_bytes: None,
            root_cause_hint: RootCause::Unreachable,
            detail: format!(
                "TCP connect to {addr} timed out after {}ms",
                timeout.as_millis()
            ),
        },
    }
}

/// Build portable ping arguments for a single ICMP echo.
///
/// Linux (iputils) interprets -W as seconds, while macOS/BSD ping interprets -W
/// as milliseconds and uses -t as the overall timeout in seconds. Passing the Linux
/// form on macOS would turn a 3 s wait into 3 ms and make every probe look unreachable.
pub fn icmp_ping_args(timeout: Duration, target: Ipv4Addr) -> Vec<String> {
    let wait_secs = timeout.as_secs().clamp(1, 10);
    let mut args = vec!["-n".to_owned(), "-c".to_owned(), "1".to_owned()];
    if cfg!(target_os = "macos") || cfg!(target_os = "ios") {
        args.push("-W".to_owned());
        args.push((wait_secs * 1000).to_string());
        args.push("-t".to_owned());
        args.push(wait_secs.to_string());
    } else {
        args.push("-W".to_owned());
        args.push(wait_secs.to_string());
        args.push("-w".to_owned());
        args.push(wait_secs.to_string());
    }
    args.push(target.to_string());
    args
}

/// Bounded ICMP echo probe using system `ping` when available, degrading cleanly without
/// crashing when `ping` or `CAP_NET_RAW` is absent.
pub async fn probe_icmp(target: Ipv4Addr, timeout: Duration, probe_peer_id: u32) -> ProbeResult {
    let started = Instant::now();
    let mut cmd = Command::new("ping");
    cmd.args(icmp_ping_args(timeout, target));

    let fut = cmd.output();
    match tokio::time::timeout(timeout + Duration::from_millis(500), fut).await {
        Ok(Ok(output)) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if output.status.success() {
                let rtt_ms = parse_ping_rtt_ms(&stdout)
                    .unwrap_or_else(|| started.elapsed().as_millis().min(u32::MAX as u128) as u32);
                ProbeResult {
                    probe_peer_id,
                    target_ip: target.to_string(),
                    mode: ProbeKind::Icmp,
                    port: None,
                    status: ProbeStatus::Ok,
                    rtt_ms: Some(rtt_ms),
                    pmtu_bytes: None,
                    root_cause_hint: RootCause::Healthy,
                    detail: format!("ICMP echo reply from {target} in {rtt_ms}ms"),
                }
            } else {
                let combined = format!("{stdout} {stderr}").to_ascii_lowercase();
                if combined.contains("operation not permitted")
                    || combined.contains("permission denied")
                    || combined.contains("cap_net_raw")
                {
                    ProbeResult {
                        probe_peer_id,
                        target_ip: target.to_string(),
                        mode: ProbeKind::Icmp,
                        port: None,
                        status: ProbeStatus::Degraded,
                        rtt_ms: None,
                        pmtu_bytes: None,
                        root_cause_hint: RootCause::Healthy,
                        detail: "ICMP probe unavailable: process lacks CAP_NET_RAW or unprivileged ping_group_range permission".to_owned(),
                    }
                } else {
                    ProbeResult {
                        probe_peer_id,
                        target_ip: target.to_string(),
                        mode: ProbeKind::Icmp,
                        port: None,
                        status: ProbeStatus::Failed,
                        rtt_ms: None,
                        pmtu_bytes: None,
                        root_cause_hint: RootCause::Unreachable,
                        detail: format!("ICMP echo to {target} received no reply"),
                    }
                }
            }
        }
        Ok(Err(err)) if err.kind() == ErrorKind::NotFound => ProbeResult {
            probe_peer_id,
            target_ip: target.to_string(),
            mode: ProbeKind::Icmp,
            port: None,
            status: ProbeStatus::Degraded,
            rtt_ms: None,
            pmtu_bytes: None,
            root_cause_hint: RootCause::Healthy,
            detail: "ICMP probe unavailable: system ping binary not installed in isolated probe environment; use TCP or PMTU mode".to_owned(),
        },
        Ok(Err(err)) => ProbeResult {
            probe_peer_id,
            target_ip: target.to_string(),
            mode: ProbeKind::Icmp,
            port: None,
            status: ProbeStatus::Degraded,
            rtt_ms: None,
            pmtu_bytes: None,
            root_cause_hint: RootCause::Healthy,
            detail: format!("ICMP probe could not execute: {err}"),
        },
        Err(_) => ProbeResult {
            probe_peer_id,
            target_ip: target.to_string(),
            mode: ProbeKind::Icmp,
            port: None,
            status: ProbeStatus::Failed,
            rtt_ms: None,
            pmtu_bytes: None,
            root_cause_hint: RootCause::Unreachable,
            detail: format!("ICMP probe to {target} timed out after {}ms", timeout.as_millis()),
        },
    }
}

fn parse_ping_rtt_ms(stdout: &str) -> Option<u32> {
    let idx = stdout.find("time=")?;
    let rest = &stdout[idx + 5..];
    let num_str: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let val: f64 = num_str.parse().ok()?;
    Some(val.round().max(0.0) as u32)
}

/// Bounded binary-search PMTU discovery probe over UDP (`576..=1500` bytes IPv4 packet size).
///
/// On Linux, kernel default `IP_PMTUDISC_WANT` sets the IPv4 DF bit on outbound UDP
/// datagrams and returns `EMSGSIZE` (errno 90) when a datagram exceeds the path/interface MTU.
pub async fn probe_pmtu(
    target: Ipv4Addr,
    port: u16,
    timeout: Duration,
    probe_peer_id: u32,
) -> ProbeResult {
    let started = Instant::now();
    let bind_addr = if target.is_loopback() {
        "127.0.0.1:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(err) => {
            return ProbeResult {
                probe_peer_id,
                target_ip: target.to_string(),
                mode: ProbeKind::Pmtu,
                port: Some(port),
                status: ProbeStatus::Failed,
                rtt_ms: None,
                pmtu_bytes: None,
                root_cause_hint: RootCause::MtuOrFragmentationDrop,
                detail: format!("failed to bind UDP socket for PMTU probe: {err}"),
            };
        }
    };

    let dst = SocketAddr::V4(SocketAddrV4::new(target, port));
    let mut low: u16 = MIN_PMTU_BYTES;
    let mut high: u16 = MAX_PMTU_BYTES;
    let mut best_ok: Option<u16> = None;
    let mut msgsize_hits: u32 = 0;

    // Bounded binary search (at most 12 iterations for 576..=1500).
    while low <= high {
        if started.elapsed() >= timeout {
            break;
        }
        let mid = low + (high - low) / 2;
        let payload_len = usize::from(mid.saturating_sub(IPV4_UDP_HEADER_BYTES));
        let payload = vec![0x53u8; payload_len];
        match tokio::time::timeout(Duration::from_millis(250), socket.send_to(&payload, dst)).await
        {
            Ok(Ok(_)) => {
                best_ok = Some(mid);
                if mid == u16::MAX {
                    break;
                }
                low = mid + 1;
            }
            Ok(Err(err)) => {
                // EMSGSIZE on Linux is raw OS error 90 (macOS 40).
                let is_msgsize = matches!(err.raw_os_error(), Some(90) | Some(40));
                if is_msgsize {
                    msgsize_hits += 1;
                    if mid == 0 {
                        break;
                    }
                    high = mid - 1;
                } else {
                    return ProbeResult {
                        probe_peer_id,
                        target_ip: target.to_string(),
                        mode: ProbeKind::Pmtu,
                        port: Some(port),
                        status: ProbeStatus::Failed,
                        rtt_ms: Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32),
                        pmtu_bytes: best_ok,
                        root_cause_hint: RootCause::Unreachable,
                        detail: format!("UDP PMTU send to {dst} failed at {mid}B: {err}"),
                    };
                }
            }
            Err(_) => {
                if mid == 0 {
                    break;
                }
                high = mid - 1;
            }
        }
    }

    let elapsed = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    match best_ok {
        Some(pmtu) if pmtu >= HEALTHY_PMTU_THRESHOLD => ProbeResult {
            probe_peer_id,
            target_ip: target.to_string(),
            mode: ProbeKind::Pmtu,
            port: Some(port),
            status: ProbeStatus::Ok,
            rtt_ms: Some(elapsed),
            pmtu_bytes: Some(pmtu),
            root_cause_hint: RootCause::Healthy,
            detail: format!(
                "PMTU binary search to {dst} succeeded up to {pmtu} bytes ({msgsize_hits} EMSGSIZE ceiling hits)"
            ),
        },
        Some(pmtu) => ProbeResult {
            probe_peer_id,
            target_ip: target.to_string(),
            mode: ProbeKind::Pmtu,
            port: Some(port),
            status: ProbeStatus::Degraded,
            rtt_ms: Some(elapsed),
            pmtu_bytes: Some(pmtu),
            root_cause_hint: RootCause::MtuOrFragmentationDrop,
            detail: format!(
                "PMTU to {dst} constrained to {pmtu} bytes (< {HEALTHY_PMTU_THRESHOLD}B threshold; {msgsize_hits} EMSGSIZE hits)"
            ),
        },
        None => ProbeResult {
            probe_peer_id,
            target_ip: target.to_string(),
            mode: ProbeKind::Pmtu,
            port: Some(port),
            status: ProbeStatus::Failed,
            rtt_ms: Some(elapsed),
            pmtu_bytes: None,
            root_cause_hint: RootCause::MtuOrFragmentationDrop,
            detail: format!(
                "PMTU probe to {dst} could not transmit minimum {MIN_PMTU_BYTES}B packet"
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn validates_target_ip_guardrails() {
        let subnet = Ipv4Cidr::parse_rfc1918("10.70.0.0/24").unwrap();
        assert!(validate_target_ip(Ipv4Addr::new(10, 70, 0, 5), Some(subnet), false).is_ok());
        // Outside managed subnet rejected.
        assert!(validate_target_ip(Ipv4Addr::new(10, 71, 0, 5), Some(subnet), false).is_err());
        // Public IP rejected.
        assert!(validate_target_ip(Ipv4Addr::new(8, 8, 8, 8), None, false).is_err());
        // Loopback rejected unless explicitly allowed.
        assert!(validate_target_ip(Ipv4Addr::LOCALHOST, Some(subnet), false).is_err());
        assert!(validate_target_ip(Ipv4Addr::LOCALHOST, Some(subnet), true).is_ok());
    }

    #[tokio::test]
    async fn tcp_probe_succeeds_against_real_listener_and_detects_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let ok_res = run_probe(&ProbeRequest {
            target: Ipv4Addr::LOCALHOST,
            mode: ProbeKind::Tcp,
            port: Some(port),
            timeout_ms: 5000,
            allowed_subnet: None,
            allow_loopback: true,
            probe_peer_id: RESERVED_PROBE_PEER_ID,
        })
        .await
        .unwrap();
        assert_eq!(ok_res.status, ProbeStatus::Ok);
        assert!(ok_res.rtt_ms.is_some());
        assert_eq!(ok_res.root_cause_hint, RootCause::Healthy);
        let _ = accept_task.await;

        // Obtain a closed port for the connection-refused check. Between dropping the
        // listener and probing, another process could bind the same ephemeral port; if
        // that happens the probe would not see a refusal, so retry with a fresh port.
        let mut refused = None;
        for _ in 0..10 {
            let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let closed_port = closed_listener.local_addr().unwrap().port();
            drop(closed_listener);
            let fail_res = run_probe(&ProbeRequest {
                target: Ipv4Addr::LOCALHOST,
                mode: ProbeKind::Tcp,
                port: Some(closed_port),
                timeout_ms: 5000,
                allowed_subnet: None,
                allow_loopback: true,
                probe_peer_id: RESERVED_PROBE_PEER_ID,
            })
            .await
            .unwrap();
            if fail_res.status == ProbeStatus::Failed {
                refused = Some(fail_res);
                break;
            }
        }
        let fail_res = refused.expect("a closed local port should refuse connections");
        assert_eq!(fail_res.status, ProbeStatus::Failed);
        assert_eq!(fail_res.root_cause_hint, RootCause::Unreachable);
    }

    #[tokio::test]
    async fn pmtu_probe_measures_loopback_mtu_and_icmp_never_panics() {
        let pmtu_res = run_probe(&ProbeRequest {
            target: Ipv4Addr::LOCALHOST,
            mode: ProbeKind::Pmtu,
            port: Some(DEFAULT_PMTU_UDP_PORT),
            timeout_ms: 1500,
            allowed_subnet: None,
            allow_loopback: true,
            probe_peer_id: RESERVED_PROBE_PEER_ID,
        })
        .await
        .unwrap();
        assert_eq!(pmtu_res.status, ProbeStatus::Ok);
        assert_eq!(pmtu_res.pmtu_bytes, Some(MAX_PMTU_BYTES));

        let icmp_res = run_probe(&ProbeRequest {
            target: Ipv4Addr::LOCALHOST,
            mode: ProbeKind::Icmp,
            port: None,
            timeout_ms: 1000,
            allowed_subnet: None,
            allow_loopback: true,
            probe_peer_id: RESERVED_PROBE_PEER_ID,
        })
        .await
        .unwrap();
        // Either Ok (if ping works) or Degraded (if ping / CAP_NET_RAW absent), never panics.
        assert!(matches!(
            icmp_res.status,
            ProbeStatus::Ok | ProbeStatus::Degraded
        ));
    }
}

#[cfg(test)]
mod ping_args_tests {
    use super::*;

    #[test]
    fn icmp_ping_args_use_platform_correct_timeout_units() {
        let args = icmp_ping_args(Duration::from_secs(3), Ipv4Addr::new(10, 70, 0, 3));
        assert_eq!(
            &args[..3],
            &["-n".to_owned(), "-c".to_owned(), "1".to_owned()][..]
        );
        assert_eq!(args.last().map(String::as_str), Some("10.70.0.3"));
        let w = args.iter().position(|a| a == "-W").unwrap();
        if cfg!(target_os = "macos") {
            assert_eq!(args[w + 1], "3000", "macOS ping -W is milliseconds");
            assert!(args.windows(2).any(|p| p[0] == "-t" && p[1] == "3"));
        } else {
            assert_eq!(args[w + 1], "3", "Linux ping -W is seconds");
            assert!(args.windows(2).any(|p| p[0] == "-w" && p[1] == "3"));
        }
    }
}

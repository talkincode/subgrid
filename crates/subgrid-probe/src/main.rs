//! Isolated `subgrid-probe` CLI binary.
//!
//! Usage:
//!   subgrid-probe --target <ip> --mode <tcp|icmp|pmtu> [--port <p>] [--timeout-ms <ms>]
//!                 [--subnet <cidr>] [--allow-loopback] [--probe-peer-id <id>] [--json]

use std::env;
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::str::FromStr;
use subgrid_core::Ipv4Cidr;
use subgrid_core::diagnostics::ProbeKind;
use subgrid_probe::{DEFAULT_TIMEOUT_MS, ProbeRequest, RESERVED_PROBE_PEER_ID, run_probe};

fn usage() -> &'static str {
    "Usage: subgrid-probe --target <ipv4> --mode <tcp|icmp|pmtu> [--port <1-65535>] [--timeout-ms <ms>] [--subnet <cidr>] [--allow-loopback] [--probe-peer-id <id>] [--json]"
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", usage());
        return ExitCode::SUCCESS;
    }

    let mut target: Option<Ipv4Addr> = None;
    let mut mode: Option<ProbeKind> = None;
    let mut port: Option<u16> = None;
    let mut timeout_ms: u64 = DEFAULT_TIMEOUT_MS;
    let mut subnet: Option<Ipv4Cidr> = None;
    let mut allow_loopback = false;
    let mut probe_peer_id: u32 = RESERVED_PROBE_PEER_ID;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --target");
                    return ExitCode::from(2);
                };
                match Ipv4Addr::from_str(val) {
                    Ok(ip) => target = Some(ip),
                    Err(_) => {
                        eprintln!("invalid IPv4 address for --target: {val}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--mode" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --mode");
                    return ExitCode::from(2);
                };
                match ProbeKind::parse(val) {
                    Some(k) => mode = Some(k),
                    None => {
                        eprintln!("invalid --mode '{val}'; expected tcp, icmp, or pmtu");
                        return ExitCode::from(2);
                    }
                }
            }
            "--port" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --port");
                    return ExitCode::from(2);
                };
                match val.parse::<u16>() {
                    Ok(p) if p > 0 => port = Some(p),
                    _ => {
                        eprintln!("invalid --port '{val}'; expected 1..=65535");
                        return ExitCode::from(2);
                    }
                }
            }
            "--timeout-ms" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --timeout-ms");
                    return ExitCode::from(2);
                };
                match val.parse::<u64>() {
                    Ok(ms) => timeout_ms = ms,
                    Err(_) => {
                        eprintln!("invalid --timeout-ms '{val}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--subnet" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --subnet");
                    return ExitCode::from(2);
                };
                match Ipv4Cidr::parse_rfc1918(val) {
                    Ok(c) => subnet = Some(c),
                    Err(e) => {
                        eprintln!("invalid --subnet '{val}': {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--probe-peer-id" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("missing value for --probe-peer-id");
                    return ExitCode::from(2);
                };
                match val.parse::<u32>() {
                    Ok(id) if id >= 2 => probe_peer_id = id,
                    _ => {
                        eprintln!("invalid --probe-peer-id '{val}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--allow-loopback" => allow_loopback = true,
            "--json" => json_output = true,
            other => {
                eprintln!("unknown argument: {other}");
                eprintln!("{}", usage());
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(target) = target else {
        eprintln!("--target is required");
        return ExitCode::from(2);
    };
    let Some(mode) = mode else {
        eprintln!("--mode is required");
        return ExitCode::from(2);
    };

    let req = ProbeRequest {
        target,
        mode,
        port,
        timeout_ms,
        allowed_subnet: subnet,
        allow_loopback,
        probe_peer_id,
    };

    match run_probe(&req).await {
        Ok(res) => {
            if json_output {
                match serde_json::to_string(&res) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("failed to serialize probe result: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "target={} mode={} status={} rtt_ms={:?} pmtu_bytes={:?} hint={} detail={}",
                    res.target_ip,
                    res.mode.as_str(),
                    res.status.as_str(),
                    res.rtt_ms,
                    res.pmtu_bytes,
                    res.root_cause_hint.as_str(),
                    res.detail
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("probe rejected: {err}");
            ExitCode::from(2)
        }
    }
}

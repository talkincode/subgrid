//! Client CLI and remote hub agent entry point for Subgrid.

use std::path::Path;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
subgrid-ctl — client onboarding and remote hub agent for Subgrid

Usage:
  subgrid-ctl doctor [--config PATH]   Read-only host preflight (TUN, permissions, binary)
  subgrid-ctl login --server URL       [M3] Zero-paste RFC 8628 Device Flow onboarding
  subgrid-ctl join --token TOKEN       [M3] Scoped pre-authorized onboarding
  subgrid-ctl sync                     [M3] Ed25519-signed config sync
  subgrid-ctl hub-agent --server URL   [M5] mTLS remote hub agent
  subgrid-ctl --version | --help
";

fn run_doctor() -> i32 {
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
    let default_cfg = Path::new("/etc/subnetra/config.json").exists();
    println!(
        "  default cfg  : {}",
        if default_cfg {
            "/etc/subnetra/config.json (found)"
        } else {
            "/etc/subnetra/config.json (not yet provisioned)"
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

fn main() -> ExitCode {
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
        Some("doctor") => run_doctor(),
        Some(cmd @ ("login" | "join" | "sync" | "hub-agent")) => {
            eprintln!("subgrid-ctl: `{cmd}` is planned for a later milestone (M3/M5).");
            2
        }
        Some(other) => {
            eprintln!("subgrid-ctl: unknown command `{other}`\n\n{USAGE}");
            2
        }
    };
    ExitCode::from(code as u8)
}

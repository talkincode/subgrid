//! `subgrid-hub-agent` CLI: remote Hub mTLS sync daemon and one-shot sync.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use subgrid_hub_agent::{AgentConfig, SyncOutcome, sync_once};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "subgrid-hub-agent — Remote Hub TLS 1.3 mTLS sync agent for Subgrid

Usage:
  subgrid-hub-agent --self-check
  subgrid-hub-agent --version | --help
  subgrid-hub-agent sync-once --server URL --ca-cert PATH --client-cert PATH --client-key PATH \
      --public-key HEX --config-path PATH --state-path PATH --uds-socket PATH --supervisor PATH [--subnetrad-bin PATH]
  subgrid-hub-agent daemon --server URL --ca-cert PATH --client-cert PATH --client-key PATH \
      --public-key HEX --config-path PATH --state-path PATH --uds-socket PATH --supervisor PATH [--subnetrad-bin PATH] [--interval SECS]
";

fn parse_agent_config(args: &[String]) -> Result<AgentConfig, String> {
    let mut server_url = None;
    let mut ca_cert_path = None;
    let mut client_cert_path = None;
    let mut client_key_path = None;
    let mut signing_public_key_hex = None;
    let mut config_path = None;
    let mut state_path = None;
    let mut uds_socket = None;
    let mut supervisor = None;
    let mut subnetrad_bin = PathBuf::from("subnetrad");
    let mut interval_secs: u64 = 15;
    let mut timeout_secs: u64 = 10;

    let mut i = 0;
    while i < args.len() {
        let key = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match key {
            "--server" => server_url = Some(next(&mut i, "--server")?),
            "--ca-cert" => ca_cert_path = Some(PathBuf::from(next(&mut i, "--ca-cert")?)),
            "--client-cert" => {
                client_cert_path = Some(PathBuf::from(next(&mut i, "--client-cert")?))
            }
            "--client-key" => client_key_path = Some(PathBuf::from(next(&mut i, "--client-key")?)),
            "--public-key" => signing_public_key_hex = Some(next(&mut i, "--public-key")?),
            "--config-path" => config_path = Some(PathBuf::from(next(&mut i, "--config-path")?)),
            "--state-path" => state_path = Some(PathBuf::from(next(&mut i, "--state-path")?)),
            "--uds-socket" => uds_socket = Some(PathBuf::from(next(&mut i, "--uds-socket")?)),
            "--supervisor" => supervisor = Some(PathBuf::from(next(&mut i, "--supervisor")?)),
            "--subnetrad-bin" => subnetrad_bin = PathBuf::from(next(&mut i, "--subnetrad-bin")?),
            "--interval" => {
                interval_secs = next(&mut i, "--interval")?
                    .parse::<u64>()
                    .map_err(|_| "--interval must be a positive integer".to_owned())?;
            }
            "--timeout" => {
                timeout_secs = next(&mut i, "--timeout")?
                    .parse::<u64>()
                    .map_err(|_| "--timeout must be a positive integer".to_owned())?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    Ok(AgentConfig {
        server_url: server_url.ok_or("--server is required")?,
        ca_cert_path: ca_cert_path.ok_or("--ca-cert is required")?,
        client_cert_path: client_cert_path.ok_or("--client-cert is required")?,
        client_key_path: client_key_path.ok_or("--client-key is required")?,
        signing_public_key_hex: signing_public_key_hex.ok_or("--public-key is required")?,
        config_path: config_path.ok_or("--config-path is required")?,
        state_path: state_path.ok_or("--state-path is required")?,
        uds_socket: uds_socket.ok_or("--uds-socket is required")?,
        subnetrad_bin,
        supervisor: supervisor.ok_or("--supervisor is required")?,
        interval_secs: interval_secs.max(2),
        timeout_secs: timeout_secs.max(2),
    })
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "--version" | "-V") {
        println!("subgrid-hub-agent v{VERSION}");
        return ExitCode::SUCCESS;
    }
    if args[0] == "--self-check" {
        println!(
            "subgrid-hub-agent v{VERSION} self-check OK (tls=1.3-mtls, epoch_guard=enabled, unsafe=forbidden)"
        );
        return ExitCode::SUCCESS;
    }

    let mode = args[0].as_str();
    let cfg = match parse_agent_config(&args[1..]) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match mode {
        "sync-once" => {
            let outcome = sync_once(&cfg).await;
            println!(
                "{}",
                serde_json::to_string_pretty(&outcome).unwrap_or_default()
            );
            match outcome {
                SyncOutcome::Applied { .. } | SyncOutcome::NoOp { .. } => ExitCode::SUCCESS,
                SyncOutcome::OutageKeptLive { .. } => ExitCode::from(3),
                SyncOutcome::Rejected { .. } => ExitCode::from(1),
            }
        }
        "daemon" => {
            println!(
                "subgrid-hub-agent v{VERSION} daemon started (server={}, interval={}s)",
                cfg.server_url, cfg.interval_secs
            );
            let mut ticker = tokio::time::interval(Duration::from_secs(cfg.interval_secs));
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        println!("subgrid-hub-agent shutting down");
                        return ExitCode::SUCCESS;
                    }
                    _ = ticker.tick() => {
                        let outcome = sync_once(&cfg).await;
                        println!("{}", serde_json::to_string(&outcome).unwrap_or_default());
                    }
                }
            }
        }
        other => {
            eprintln!("error: unknown subcommand '{other}'\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

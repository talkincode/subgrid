//! Subgrid server entry point: `--version`, `--self-check`, and local M0
//! frameless console HTTP preview.

mod config;
mod console;
mod uds;

use config::AppConfig;
use std::process::ExitCode;
use subgrid_core::{HubAllocator, Ipv4Cidr};
use subgrid_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
subgrid-server — control plane and frameless NOC console for Subnetra

Usage:
  subgrid-server [--config PATH]   Start local M0 preview server on loopback
  subgrid-server --self-check      Validate config, IPAM, and SQLite schema
  subgrid-server --version | --help
";

fn run_self_check(cfg: &AppConfig) -> Result<(), String> {
    cfg.validate()?;
    let subnet =
        Ipv4Cidr::parse_rfc1918(&cfg.ipam.default_hub_subnet).map_err(|e| e.to_string())?;
    let alloc =
        HubAllocator::new(subnet, cfg.ipam.reserve_probe_slot).map_err(|e| e.to_string())?;
    let store = Store::open_memory().map_err(|e| format!("sqlite init failed: {e}"))?;
    let schema_version = store
        .schema_version()
        .map_err(|e| format!("sqlite schema check failed: {e}"))?;
    println!(
        "subgrid-server v{VERSION} self-check OK (hub={}, subnet={}, capacity={}, schema=v{schema_version})",
        cfg.default_hub.id,
        subnet,
        alloc.capacity()
    );
    Ok(())
}

async fn handle_request(
    mut stream: tokio::net::TcpStream,
    cfg: &AppConfig,
    schema_version: i64,
) -> Result<(), std::io::Error> {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let path = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/");

    let (status, content_type, body): (&str, &str, String) = match path {
        "/healthz" => (
            "200 OK",
            "application/json; charset=utf-8",
            format!(r#"{{"ok":true,"version":"{VERSION}","schema":{schema_version}}}"#),
        ),
        "/" => ("302 Found", "text/plain; charset=utf-8", String::new()),
        "/console" | "/console/" => (
            "200 OK",
            "text/html; charset=utf-8",
            console::render_overview(cfg, schema_version, VERSION),
        ),
        "/console/assets/console.css" => {
            ("200 OK", "text/css; charset=utf-8", console::CSS.to_owned())
        }
        "/console/assets/console.js" => (
            "200 OK",
            "text/javascript; charset=utf-8",
            console::JS.to_owned(),
        ),
        "/console/assets/logo.svg" => (
            "200 OK",
            "image/svg+xml; charset=utf-8",
            console::LOGO_SVG.to_owned(),
        ),
        _ => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "Not Found\n".to_owned(),
        ),
    };

    let extra_header = if path == "/" {
        "Location: /console/\r\n"
    } else {
        ""
    };
    let response = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'\r\n\
         Connection: close\r\n\
         {extra_header}\r\n",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    Ok(())
}

async fn run_server(cfg: AppConfig) -> Result<(), String> {
    let store = Store::open_memory().map_err(|e| format!("sqlite init failed: {e}"))?;
    let schema_version = store
        .schema_version()
        .map_err(|e| format!("sqlite schema check failed: {e}"))?;
    let listener = TcpListener::bind(cfg.server.console_bind)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", cfg.server.console_bind))?;
    println!(
        "subgrid-server v{VERSION} listening on http://{}/console/ (M0 local preview)",
        cfg.server.console_bind
    );

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let _ = handle_request(stream, &cfg, schema_version).await;
                    }
                    Err(e) => eprintln!("accept error: {e}"),
                }
            }
            _ = tokio::signal::ctrl_c() => {
                println!("subgrid-server shutting down");
                break;
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path: Option<String> = None;
    let mut self_check = false;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("subgrid-server v{VERSION}");
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--self-check" => self_check = true,
            "--config" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("subgrid-server: --config requires a path");
                    return ExitCode::from(2);
                }
                config_path = Some(args[i].clone());
            }
            other => {
                eprintln!("subgrid-server: unknown argument `{other}`\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let cfg = match config_path {
        Some(path) => match AppConfig::load(&path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("subgrid-server: {e}");
                return ExitCode::from(1);
            }
        },
        None => AppConfig::builtin_default(),
    };

    if self_check {
        return match run_self_check(&cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("subgrid-server: self-check failed: {e}");
                ExitCode::from(1)
            }
        };
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("subgrid-server: runtime init failed: {e}");
            return ExitCode::from(1);
        }
    };

    match rt.block_on(run_server(cfg)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("subgrid-server: {e}");
            ExitCode::from(1)
        }
    }
}

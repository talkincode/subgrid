//! Subgrid server entry point: `--version`, `--self-check`, `--bootstrap-admin`,
//! and the M1 TLS 1.3 / loopback HTTP control-plane console server.

mod config;
mod console;
mod diagnostics;
mod http;
mod http_m2;
mod http_m3;
mod http_m4;
mod http_m5;
mod reload;
mod security;
#[cfg(test)]
mod tests_hardening;
#[cfg(test)]
mod tests_m1;
#[cfg(test)]
mod tests_m2;
#[cfg(test)]
mod tests_m3;
#[cfg(test)]
mod tests_m4;
#[cfg(test)]
mod tests_m5;
mod tls;
mod uds;
mod webauthn;

use config::AppConfig;
use http::{AppState, build_router};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as HyperBuilder;
use hyper_util::service::TowerToHyperService;
use security::PeerClientIp;
use std::net::SocketAddr;
use std::process::ExitCode;
use subgrid_core::crypto::MasterKey;
use subgrid_core::signing::HubSigningKey;
use subgrid_core::{HubAllocator, Ipv4Cidr};
use subgrid_store::auth::NewOperator;
use subgrid_store::{ALL_CAPABILITIES, OperatorLevel, Store, now_unix};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
subgrid-server — control plane and frameless NOC console for Subnetra

Usage:
  subgrid-server [--config PATH]
      Start control-plane console (TLS 1.3 when tls_cert/tls_key set; loopback HTTP for dev)
  subgrid-server [--config PATH] --self-check
      Validate config, RFC 1918 IPAM, master key permissions, TLS 1.3 files, and SQLite schema
  subgrid-server [--config PATH] --bootstrap-admin --username USER [--password PASS] [--display-name NAME]
      Create an initial admin operator (password may also be passed via SUBGRID_BOOTSTRAP_PASSWORD)
  subgrid-server --version | --help
";

fn run_self_check(cfg: &AppConfig) -> Result<(), String> {
    cfg.validate()?;
    let subnet =
        Ipv4Cidr::parse_rfc1918(&cfg.ipam.default_hub_subnet).map_err(|e| e.to_string())?;
    let alloc =
        HubAllocator::new(subnet, cfg.ipam.reserve_probe_slot).map_err(|e| e.to_string())?;
    if let Some(mk_path) = cfg.server.master_key_file.as_deref() {
        MasterKey::load_file(mk_path, true).map_err(|e| e.to_string())?;
    }
    if let Some(sk_path) = cfg.server.signing_key_file.as_deref() {
        HubSigningKey::load_file(sk_path, true).map_err(|e| e.to_string())?;
    }
    if let (Some(cert), Some(key)) = (&cfg.server.tls_cert, &cfg.server.tls_key) {
        tls::load_tls13_acceptor(cert, key)?;
    }
    if let (Some(cert), Some(key), Some(ca)) = (
        &cfg.server.cluster_tls_cert_file,
        &cfg.server.cluster_tls_key_file,
        &cfg.server.cluster_ca_file,
    ) {
        tls::load_tls13_mtls_acceptor(cert, key, ca)?;
    }
    let store = Store::open_memory().map_err(|e| format!("sqlite init failed: {e}"))?;
    let schema_version = store
        .schema_version()
        .map_err(|e| format!("sqlite schema check failed: {e}"))?;
    println!(
        "subgrid-server v{VERSION} self-check OK (hub={}, subnet={}, capacity={}, schema=v{schema_version}, tls={})",
        cfg.default_hub.id,
        subnet,
        alloc.capacity(),
        cfg.server.tls_enabled()
    );
    Ok(())
}

fn run_bootstrap_admin(
    cfg: &AppConfig,
    username: &str,
    password: &str,
    display_name: &str,
) -> Result<(), String> {
    let mut store = Store::open(&cfg.server.database)
        .map_err(|e| format!("failed to open sqlite {}: {e}", cfg.server.database))?;
    let now = now_unix();
    let op = store
        .create_operator(
            NewOperator {
                id: None,
                username: username.trim().to_lowercase(),
                display_name: display_name.to_owned(),
                password: password.to_owned(),
                access_level: OperatorLevel::Admin,
                capabilities: ALL_CAPABILITIES,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .map_err(|e| e.to_string())?;
    let _ = store.record_audit(
        "cli",
        "operator.bootstrap_admin",
        "operator",
        &op.id,
        "ok",
        &format!("bootstrapped admin {}", op.username),
        now,
    );
    println!(
        "bootstrapped admin operator '{}' (id={})",
        op.username, op.id
    );
    Ok(())
}

async fn serve_tls13(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: axum::Router,
) -> Result<(), String> {
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("subgrid-server shutting down");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, peer) = accepted.map_err(|e| format!("accept error: {e}"))?;
                let acceptor = acceptor.clone();
                let app = app.clone();
                let peer_ip = PeerClientIp(peer.ip());
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = tower::service_fn(move |mut req: hyper::Request<Incoming>| {
                        let app = app.clone();
                        async move {
                            req.extensions_mut().insert(peer_ip);
                            app.oneshot(req).await
                        }
                    });
                    let service = TowerToHyperService::new(svc);
                    let _ = HyperBuilder::new(hyper_util::rt::TokioExecutor::new())
                        .http1_only()
                        .serve_connection(io, service)
                        .await;
                });
            }
        }
    }
}

async fn run_server(cfg: AppConfig) -> Result<(), String> {
    cfg.validate()?;
    let store = Store::open(&cfg.server.database)
        .map_err(|e| format!("failed to open sqlite {}: {e}", cfg.server.database))?;
    let now = now_unix();
    store
        .ensure_default_hub(
            &cfg.default_hub.id,
            &cfg.default_hub.display_name,
            cfg.default_hub.local_id,
            &cfg.default_hub.endpoint,
            cfg.default_hub.listen_port,
            &cfg.ipam.default_hub_subnet,
            cfg.ipam.reserve_probe_slot,
            cfg.default_hub.obfuscate,
            now,
        )
        .map_err(|e| format!("failed to ensure default hub: {e}"))?;

    let tls_acceptor = match (&cfg.server.tls_cert, &cfg.server.tls_key) {
        (Some(cert), Some(key)) => Some(tls::load_tls13_acceptor(cert, key)?),
        _ => None,
    };
    let cluster_mtls = match (
        cfg.server.cluster_mtls_bind,
        &cfg.server.cluster_tls_cert_file,
        &cfg.server.cluster_tls_key_file,
        &cfg.server.cluster_ca_file,
    ) {
        (Some(mtls_bind), Some(cert), Some(key), Some(ca)) => {
            Some((mtls_bind, tls::load_tls13_mtls_acceptor(cert, key, ca)?))
        }
        _ => None,
    };

    let bind = cfg.server.console_bind;
    let scheme = if tls_acceptor.is_some() {
        "https"
    } else {
        "http"
    };
    let master_key = match cfg.server.master_key_file.as_deref() {
        Some(path) => MasterKey::load_file(path, true).map_err(|e| e.to_string())?,
        None => MasterKey::generate(),
    };
    let signing_key = match cfg.server.signing_key_file.as_deref() {
        Some(path) => HubSigningKey::load_file(path, true).map_err(|e| e.to_string())?,
        None => HubSigningKey::generate(),
    };
    let app = build_router(AppState::with_keys(
        cfg,
        store,
        master_key,
        signing_key,
        VERSION,
    ));
    if let Some((mtls_bind, mtls_acceptor)) = cluster_mtls {
        let mtls_listener = TcpListener::bind(mtls_bind)
            .await
            .map_err(|e| format!("failed to bind cluster mTLS {mtls_bind}: {e}"))?;
        let mtls_app = app.clone();
        println!("subgrid-server v{VERSION} cluster mTLS listening on https://{mtls_bind}");
        tokio::spawn(async move {
            if let Err(err) = tls::serve_tls13_mtls(mtls_listener, mtls_acceptor, mtls_app).await {
                eprintln!("cluster mTLS listener exited: {err}");
            }
        });
    }

    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;
    println!("subgrid-server v{VERSION} listening on {scheme}://{bind}/console/");

    if let Some(acceptor) = tls_acceptor {
        serve_tls13(listener, acceptor, app).await
    } else {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            println!("subgrid-server shutting down");
        })
        .await
        .map_err(|e| format!("http server error: {e}"))
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path: Option<String> = None;
    let mut self_check = false;
    let mut bootstrap_admin = false;
    let mut boot_user: Option<String> = None;
    let mut boot_pass: Option<String> = None;
    let mut boot_display: Option<String> = None;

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
            "--bootstrap-admin" => bootstrap_admin = true,
            "--config" | "-c" => {
                i += 1;
                let Some(path) = args.get(i) else {
                    eprintln!("error: --config requires a path");
                    return ExitCode::from(2);
                };
                config_path = Some(path.clone());
            }
            "--username" => {
                i += 1;
                boot_user = args.get(i).cloned();
            }
            "--password" => {
                i += 1;
                boot_pass = args.get(i).cloned();
            }
            "--display-name" => {
                i += 1;
                boot_display = args.get(i).cloned();
            }
            other => {
                eprintln!("error: unknown argument `{other}`\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let cfg = match config_path {
        Some(path) => match AppConfig::load(path) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(1);
            }
        },
        None => AppConfig::builtin_default(),
    };

    if self_check {
        return match run_self_check(&cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("self-check failed: {err}");
                ExitCode::from(1)
            }
        };
    }

    if bootstrap_admin {
        let Some(username) = boot_user else {
            eprintln!("error: --bootstrap-admin requires --username");
            return ExitCode::from(2);
        };
        let password = boot_pass
            .or_else(|| std::env::var("SUBGRID_BOOTSTRAP_PASSWORD").ok())
            .unwrap_or_default();
        if password.is_empty() {
            eprintln!("error: pass --password or set SUBGRID_BOOTSTRAP_PASSWORD");
            return ExitCode::from(2);
        }
        let display = boot_display.unwrap_or_else(|| username.clone());
        return match run_bootstrap_admin(&cfg, &username, &password, &display) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("bootstrap-admin failed: {err}");
                ExitCode::from(1)
            }
        };
    }

    match run_server(cfg).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

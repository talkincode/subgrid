//! Subgrid server entry point: `--version`, `--self-check`, `--bootstrap-admin`, `--backup-once`,
//! and the M1 TLS 1.3 / loopback HTTP control-plane console server.

mod alerts;
mod config;
mod console;
mod diagnostics;
mod enrollment;
mod guard;
mod http;
mod http_m2;
mod http_m3;
mod http_m4;
mod http_m5;
mod http_operators;
mod http_sublink;
mod http_v02;
mod http_wave4;
mod lockfile;
mod posture;
mod reload;
mod scheduler;
mod security;
#[cfg(test)]
mod tests_hardening;

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;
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
#[cfg(test)]
mod tests_sublink;
#[cfg(test)]
mod tests_v02;
#[cfg(test)]
mod tests_wave2;
#[cfg(test)]
mod tests_wave3;
#[cfg(test)]
mod tests_wave4;
mod tls;
mod topology;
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
use std::path::Path;
use std::process::ExitCode;
use subgrid_core::crypto::MasterKey;
use subgrid_core::signing::HubSigningKey;
use subgrid_core::{HubAllocator, Ipv4Cidr};
use subgrid_store::auth::NewOperator;
use subgrid_store::{ALL_CAPABILITIES, OperatorLevel, Store, now_unix};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

fn cfg_alert_secret_path(state: &AppState) -> Option<String> {
    state
        .cfg
        .server
        .alert_webhook_secret_path
        .clone()
        .filter(|s| !s.trim().is_empty())
}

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
  subgrid-server [--config PATH] --backup-once [--retain N]
      Create a verified SQLite online backup + Ed25519-signed manifest, verify it against the
      persistent signing key, and keep at most N managed backup pairs (default 14; 0 = no pruning).
      Requires signing_key_file so scheduled backups stay verifiable against a fixed public key.
  subgrid-server [--config PATH] --rotate-master-key (--new-master-key PATH | --generate-new-master-key PATH) [--dry-run]
      Offline re-wrap of every envelope-encrypted link PSK from the current master.key to a
      new 32-byte (or 64-hex) key, in one SQLite transaction with verification before commit.
      --dry-run performs and verifies all work, then rolls back. Stop the server first:
      rotation refuses to run while <database>.lock is held by a live server.
  subgrid-server --version | --help
";

const DEFAULT_BACKUP_RETAIN: usize = 14;

fn run_backup_once(cfg: &AppConfig, retain: usize) -> Result<(), String> {
    cfg.validate()?;
    let Some(sk_path) = cfg.server.signing_key_file.as_deref() else {
        return Err(
            "--backup-once requires server.signing_key_file (a persistent Ed25519 signing key); \
             refusing to sign scheduled backups with an ephemeral key"
                .to_owned(),
        );
    };
    let signing_key = HubSigningKey::load_file(sk_path, true)
        .map_err(|e| format!("failed to load signing key {sk_path}: {e}"))?;

    let db_path = Path::new(&cfg.server.database);
    if cfg.server.database == ":memory:" || !db_path.is_file() {
        return Err(format!(
            "database {} does not exist; refusing to create an empty database for --backup-once",
            cfg.server.database
        ));
    }
    let store = Store::open(db_path)
        .map_err(|e| format!("failed to open sqlite {}: {e}", cfg.server.database))?;
    let now = now_unix();
    // The server ensures the default hub row on startup; do the same so a backup taken
    // before the first server start (or on a restored DB) does not fail on FK constraints.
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
    let backup_dir = cfg.server.effective_backup_dir();

    let created = store
        .create_verified_online_backup(&cfg.default_hub.id, &backup_dir, &signing_key, None, now)
        .map_err(|e| format!("backup creation failed: {e}"))?;

    let verification = subgrid_store::backup::verify_backup_files(
        &created.db_path,
        &created.manifest_path,
        &signing_key.verifying_key(),
        subgrid_store::LATEST_SCHEMA_VERSION,
        None,
        None,
        true,
    )
    .map_err(|e| {
        format!(
            "newly created backup {} failed verification: {e}",
            created.db_path
        )
    })?;

    let prune = subgrid_store::backup::prune_backup_pairs(&backup_dir, retain, &created.db_path)
        .map_err(|e| format!("backup pruning failed: {e}"))?;

    let _ = store.record_audit(
        "cli",
        "backup.backup_once",
        "backup",
        &created.record.id,
        "ok",
        &format!(
            "unattended backup {} sha256={} retained={} pruned={}",
            created.db_path, created.record.db_sha256, prune.retained, prune.pruned
        ),
        now,
    );

    let sha_prefix: String = created.record.db_sha256.chars().take(16).collect();
    println!(
        "backup-once OK: db={} manifest={} sha256={sha_prefix} schema=v{} retain={retain} retained={} pruned={}",
        created.db_path,
        created.manifest_path,
        verification.actual_schema_version,
        prune.retained,
        prune.pruned
    );
    Ok(())
}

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
    if let Some(tok_path) = cfg
        .server
        .metrics_bearer_token_path
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    {
        config::load_metrics_bearer_token(tok_path)?;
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

/// Resolves once SIGINT (Ctrl-C) or, on Unix, SIGTERM is received.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(err) => {
                eprintln!("warning: cannot install SIGTERM handler: {err}");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Wait until the shared shutdown watch flag becomes true.
async fn wait_shutdown(mut rx: tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

const SHUTDOWN_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

async fn serve_tls13(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: axum::Router,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    loop {
        tokio::select! {
            _ = wait_shutdown(shutdown.clone()) => {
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
    // Hold the exclusive <database>.lock for the whole server lifetime so offline
    // master-key rotation (and a second server instance) cannot race this process.
    let _db_lock = lockfile::DatabaseLock::try_acquire(&cfg.server.database, "subgrid-server")
        .map_err(|e| match e {
            lockfile::LockError::Held(path) => format!(
                "database lock {} is already held: another subgrid-server appears to be running on database {}; stop it first",
                path.display(),
                cfg.server.database
            ),
            other => other.to_string(),
        })?;
    if let Some(lock) = _db_lock.as_ref() {
        println!("database lock acquired: {}", lock.path().display());
    }
    let mut store = Store::open(&cfg.server.database)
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
    let persistent_signing_key = cfg
        .server
        .signing_key_file
        .as_deref()
        .is_some_and(|p| !p.trim().is_empty());
    let previous_signing_key = match cfg.server.signing_key_previous_path.as_deref() {
        Some(path) if !path.trim().is_empty() => Some(
            HubSigningKey::load_file(path, true)
                .map_err(|e| format!("failed to load previous signing key {path}: {e}"))?,
        ),
        _ => None,
    };
    let metrics_bearer_token = match cfg.server.metrics_bearer_token_path.as_deref() {
        Some(path) if !path.trim().is_empty() => Some(std::sync::Arc::new(
            config::load_metrics_bearer_token(path)?,
        )),
        _ => None,
    };
    // Signing-key rollover audit: remember the last active key_id across restarts.
    // Ephemeral (unconfigured) signing keys change on every start and are not tracked.
    if persistent_signing_key {
        match store.observe_active_signing_key(&signing_key.key_id(), now_unix()) {
            Ok(subgrid_store::metadata::SigningKeyObservation::FirstSeen) => {
                println!("active signing key_id {} recorded", signing_key.key_id());
            }
            Ok(subgrid_store::metadata::SigningKeyObservation::Unchanged) => {}
            Ok(subgrid_store::metadata::SigningKeyObservation::RolledOver { previous_key_id }) => {
                println!(
                    "signing key rollover detected: {previous_key_id} -> {} (audit event key.signing.rollover_detected)",
                    signing_key.key_id()
                );
            }
            Err(err) => eprintln!("warning: signing key rollover check failed: {err}"),
        }
    }
    let mut app_state = AppState::with_keys(cfg, store, master_key, signing_key, VERSION);
    app_state.tls_cert_sha256 = app_state
        .cfg
        .server
        .tls_cert
        .as_deref()
        .and_then(|p| tls::load_leaf_cert_sha256_hex(p).ok());
    app_state.previous_signing_key = previous_signing_key;
    app_state.metrics_bearer_token = metrics_bearer_token;
    let alert_secret = match cfg_alert_secret_path(&app_state) {
        Some(path) => Some(alerts::load_alert_secret(&path)?),
        None => None,
    };
    if app_state.cfg.alert_webhook_url().is_some() {
        app_state.alerts = std::sync::Arc::new(alerts::AlertDispatcher::from_config(
            &app_state.cfg.server,
            alert_secret,
        ));
        println!(
            "webhook alerting enabled (signed={})",
            app_state.alerts.is_signed()
        );
    } else if alert_secret.is_some() {
        eprintln!(
            "warning: server.alert_webhook_secret_path is set but no alert_webhook_url is configured; webhook alerting disabled"
        );
    }
    let app = build_router(app_state.clone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let background = scheduler::spawn_background_tasks(app_state.clone(), shutdown_rx.clone());

    // Central signal task: broadcast shutdown to listeners and background jobs.
    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        println!("subgrid-server shutting down");
        let _ = signal_tx.send(true);
    });

    // Watchdog: if draining hangs (e.g. stuck keep-alive connections), exit cleanly anyway.
    let watchdog_store = app_state.store.clone();
    let watchdog_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        wait_shutdown(watchdog_shutdown).await;
        tokio::time::sleep(SHUTDOWN_DRAIN_TIMEOUT * 3).await;
        if let Ok(store) = watchdog_store.lock() {
            let _ = store.wal_checkpoint_truncate();
        }
        eprintln!("subgrid-server drain timed out; exiting");
        std::process::exit(0);
    });

    let mut listener_tasks = Vec::new();
    if let Some((mtls_bind, mtls_acceptor)) = cluster_mtls {
        let mtls_listener = TcpListener::bind(mtls_bind)
            .await
            .map_err(|e| format!("failed to bind cluster mTLS {mtls_bind}: {e}"))?;
        let mtls_app = app.clone();
        let mtls_shutdown = shutdown_rx.clone();
        println!("subgrid-server v{VERSION} cluster mTLS listening on https://{mtls_bind}");
        listener_tasks.push(tokio::spawn(async move {
            if let Err(err) =
                tls::serve_tls13_mtls(mtls_listener, mtls_acceptor, mtls_app, mtls_shutdown).await
            {
                eprintln!("cluster mTLS listener exited: {err}");
            }
        }));
    }

    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("failed to bind {bind}: {e}"))?;
    println!("subgrid-server v{VERSION} listening on {scheme}://{bind}/console/");

    let serve_result = if let Some(acceptor) = tls_acceptor {
        serve_tls13(listener, acceptor, app, shutdown_rx.clone()).await
    } else {
        let http_shutdown = shutdown_rx.clone();
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            wait_shutdown(http_shutdown).await;
        })
        .await
        .map_err(|e| format!("http server error: {e}"))
    };

    // Ensure background tasks stop even if a listener exited with an error.
    let _ = shutdown_tx.send(true);
    background.join_all(SHUTDOWN_DRAIN_TIMEOUT).await;
    for task in listener_tasks {
        let mut task = task;
        if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut task)
            .await
            .is_err()
        {
            task.abort();
        }
    }

    match app_state.store.lock() {
        Ok(store) => match store.wal_checkpoint_truncate() {
            Ok((busy, log_frames, checkpointed)) => println!(
                "sqlite WAL checkpoint(TRUNCATE): busy={busy} log_frames={log_frames} checkpointed={checkpointed}"
            ),
            Err(err) => eprintln!("warning: sqlite WAL checkpoint failed: {err}"),
        },
        Err(_) => eprintln!("warning: store lock poisoned; skipping WAL checkpoint"),
    }
    println!("subgrid-server stopped");
    serve_result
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
    let mut backup_once = false;
    let mut retain: Option<usize> = None;
    let mut rotate_master_key = false;
    let mut new_master_key: Option<String> = None;
    let mut generate_new_master_key: Option<String> = None;
    let mut dry_run = false;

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
            "--backup-once" => backup_once = true,
            "--rotate-master-key" => rotate_master_key = true,
            "--dry-run" => dry_run = true,
            "--new-master-key" => {
                i += 1;
                let Some(path) = args.get(i) else {
                    eprintln!("error: --new-master-key requires a path");
                    return ExitCode::from(2);
                };
                new_master_key = Some(path.clone());
            }
            "--generate-new-master-key" => {
                i += 1;
                let Some(path) = args.get(i) else {
                    eprintln!("error: --generate-new-master-key requires a path");
                    return ExitCode::from(2);
                };
                generate_new_master_key = Some(path.clone());
            }
            "--retain" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    eprintln!("error: --retain requires a non-negative integer");
                    return ExitCode::from(2);
                };
                match raw.parse::<usize>() {
                    Ok(n) => retain = Some(n),
                    Err(_) => {
                        eprintln!("error: --retain must be a non-negative integer, got `{raw}`");
                        return ExitCode::from(2);
                    }
                }
            }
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

    if retain.is_some() && !backup_once {
        eprintln!("error: --retain is only valid together with --backup-once");
        return ExitCode::from(2);
    }

    if backup_once {
        if self_check || bootstrap_admin {
            eprintln!(
                "error: --backup-once cannot be combined with --self-check or --bootstrap-admin"
            );
            return ExitCode::from(2);
        }
        return match run_backup_once(&cfg, retain.unwrap_or(DEFAULT_BACKUP_RETAIN)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("backup-once failed: {err}");
                ExitCode::from(1)
            }
        };
    }

    if (new_master_key.is_some() || generate_new_master_key.is_some() || dry_run)
        && !rotate_master_key
    {
        eprintln!(
            "error: --new-master-key, --generate-new-master-key, and --dry-run are only valid together with --rotate-master-key"
        );
        return ExitCode::from(2);
    }
    if rotate_master_key {
        if self_check || bootstrap_admin || backup_once {
            eprintln!("error: --rotate-master-key cannot be combined with other commands");
            return ExitCode::from(2);
        }
        return match run_rotate_master_key(
            &cfg,
            new_master_key.as_deref(),
            generate_new_master_key.as_deref(),
            dry_run,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("rotate-master-key failed: {err}");
                ExitCode::from(1)
            }
        };
    }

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

/// Loads a rotation key file, requiring 0400/0600 permissions when the file grants
/// any access to group/others is rejected. The file must hold 32 raw bytes or 64 hex chars.
fn load_rotation_key(path: &str) -> Result<MasterKey, String> {
    if !Path::new(path).is_file() {
        return Err(format!("key file {path} does not exist"));
    }
    MasterKey::load_file(path, true).map_err(|e| e.to_string())
}

fn write_new_master_key(path: &str) -> Result<(), String> {
    if Path::new(path).exists() {
        return Err(format!(
            "refusing to overwrite existing file {path} for --generate-new-master-key"
        ));
    }
    let hex = subgrid_core::crypto::generate_psk_hex();
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("failed to create {path}: {e}"))?;
        f.write_all(hex.as_bytes())
            .and_then(|()| f.write_all(b"\n"))
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("failed to write {path}: {e}"))?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, format!("{hex}\n")).map_err(|e| format!("failed to write {path}: {e}"))?;
    Ok(())
}

fn run_rotate_master_key(
    cfg: &AppConfig,
    new_key_path: Option<&str>,
    generate_path: Option<&str>,
    dry_run: bool,
) -> Result<(), String> {
    cfg.validate()?;
    let db_path = Path::new(&cfg.server.database);
    if cfg.server.database == ":memory:" || !db_path.is_file() {
        return Err(format!(
            "database {} does not exist; refusing to create an empty database for --rotate-master-key",
            cfg.server.database
        ));
    }
    // Refuse to rotate underneath a live server: it keeps the old master key in memory and
    // would keep writing envelopes under it. Checked before any key file is generated.
    let _db_lock = lockfile::DatabaseLock::try_acquire(&cfg.server.database, "rotate-master-key")
        .map_err(|e| match e {
            lockfile::LockError::Held(path) => format!(
                "refusing to rotate the master key: {} is held by a running subgrid-server; stop subgrid-server first (systemctl stop subgrid-server), then retry",
                path.display()
            ),
            other => other.to_string(),
        })?;
    let Some(current_path) = cfg.server.master_key_file.as_deref() else {
        return Err(
            "--rotate-master-key requires server.master_key_file (the current master key)"
                .to_owned(),
        );
    };
    let target_path = match (new_key_path, generate_path) {
        (Some(_), Some(_)) => {
            return Err(
                "pass either --new-master-key or --generate-new-master-key, not both".to_owned(),
            );
        }
        (Some(p), None) => p.to_owned(),
        (None, Some(p)) => {
            if dry_run {
                return Err(
                    "--generate-new-master-key cannot be combined with --dry-run (it writes a key file)"
                        .to_owned(),
                );
            }
            write_new_master_key(p)?;
            println!("generated new master key file {p} (mode 0600)");
            p.to_owned()
        }
        (None, None) => {
            return Err(
                "--rotate-master-key requires --new-master-key PATH or --generate-new-master-key PATH"
                    .to_owned(),
            );
        }
    };
    if Path::new(current_path) == Path::new(&target_path) {
        return Err("new master key path must differ from the current master_key_file".to_owned());
    }
    let old_key =
        load_rotation_key(current_path).map_err(|e| format!("current master key: {e}"))?;
    let new_key = load_rotation_key(&target_path).map_err(|e| format!("new master key: {e}"))?;

    let mut store = Store::open(db_path)
        .map_err(|e| format!("failed to open sqlite {}: {e}", cfg.server.database))?;
    let report = store
        .rotate_master_key(
            &old_key,
            &new_key,
            dry_run,
            "cli:rotate-master-key",
            now_unix(),
        )
        .map_err(|e| format!("master key rotation failed (database unchanged): {e}"))?;
    let mut out = serde_json::to_value(&report).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "new_master_key".to_owned(),
            serde_json::Value::String(target_path.clone()),
        );
        obj.insert(
            "next_step".to_owned(),
            serde_json::Value::String(if dry_run {
                "dry run only: database unchanged".to_owned()
            } else {
                format!(
                    "stop subgrid-server, point server.master_key_file at {target_path}, then restart"
                )
            }),
        );
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_owned())
    );
    Ok(())
}

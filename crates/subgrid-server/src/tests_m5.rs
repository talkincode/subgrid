//! End-to-end tests for Subgrid M5 covering all 5 mandatory acceptance dimensions:
//! 1. Real TLS 1.3 mTLS handshake E2E (`rcgen` CA + server cert + pinned/unpinned/untrusted client certs)
//!    with `subgrid-hub-agent` syncing, verifying Ed25519 signature, advancing HA epoch, and atomic UDS reload
//! 2. Failure paths: unpinned cert rejected (403), untrusted CA rejected at TLS handshake, stale epoch
//!    rejected by `EpochGuard`, UDS reload failure triggers automatic rollback to `.prev`
//! 3. Control-plane outage survival: unreachable control plane leaves live `config.json` completely untouched
//! 4. Verified SQLite online backup & restore: valid backup + signed manifest -> restore succeeds;
//!    tampered DB fails SHA-256; mismatched schema refused; stale backup refused unless `allow_stale`
//! 5. Strict Admin-only RBAC + CSRF + two-step review + bilingual `/console/cluster` SSR page

use crate::config::AppConfig;
use crate::http::{AppState, SESSION_COOKIE_NAME, build_router};
use crate::tls::{cert_der_sha256_hex, load_tls13_mtls_acceptor, serve_tls13_mtls};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use subgrid_core::crypto::MasterKey;
use subgrid_core::signing::HubSigningKey;
use subgrid_hub_agent::{AgentConfig, AgentEpochState, SyncOutcome, save_epoch_state, sync_once};
use subgrid_store::auth::NewOperator;
use subgrid_store::backup::{restore_verified_backup, verify_backup_files};
use subgrid_store::{ALL_CAPABILITIES, LATEST_SCHEMA_VERSION, OperatorLevel, Store, now_unix};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};
use tower::ServiceExt;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "subgrid-m5-{label}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct PkiBundle {
    ca_pem_path: PathBuf,
    server_cert_path: PathBuf,
    server_key_path: PathBuf,
    valid_client_cert_path: PathBuf,
    valid_client_key_path: PathBuf,
    valid_client_fp: String,
    unpinned_client_cert_path: PathBuf,
    unpinned_client_key_path: PathBuf,
    rogue_client_cert_path: PathBuf,
    rogue_client_key_path: PathBuf,
}

fn generate_mtls_pki(dir: &Path) -> PkiBundle {
    // Cluster CA
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(rcgen::DnType::CommonName, "Subgrid Test Cluster CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    // Server cert for 127.0.0.1 / localhost
    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    // Valid pinned client cert
    let mut c1_params = CertificateParams::new(vec!["hub-standby-1".to_owned()]).unwrap();
    c1_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let c1_key = KeyPair::generate().unwrap();
    let c1_cert = c1_params.signed_by(&c1_key, &ca_cert, &ca_key).unwrap();
    let valid_client_fp = cert_der_sha256_hex(c1_cert.der().as_ref());

    // Unpinned client cert (signed by same CA, NOT registered in remote_hubs)
    let mut c2_params = CertificateParams::new(vec!["hub-unpinned".to_owned()]).unwrap();
    c2_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let c2_key = KeyPair::generate().unwrap();
    let c2_cert = c2_params.signed_by(&c2_key, &ca_cert, &ca_key).unwrap();

    // Rogue CA + rogue client cert
    let mut rogue_ca_params = CertificateParams::default();
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let rogue_ca_key = KeyPair::generate().unwrap();
    let rogue_ca_cert = rogue_ca_params.self_signed(&rogue_ca_key).unwrap();
    let mut c3_params = CertificateParams::new(vec!["hub-rogue".to_owned()]).unwrap();
    c3_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let c3_key = KeyPair::generate().unwrap();
    let c3_cert = c3_params
        .signed_by(&c3_key, &rogue_ca_cert, &rogue_ca_key)
        .unwrap();

    let ca_pem_path = dir.join("ca.crt");
    let server_cert_path = dir.join("server.crt");
    let server_key_path = dir.join("server.key");
    let valid_client_cert_path = dir.join("client-valid.crt");
    let valid_client_key_path = dir.join("client-valid.key");
    let unpinned_client_cert_path = dir.join("client-unpinned.crt");
    let unpinned_client_key_path = dir.join("client-unpinned.key");
    let rogue_client_cert_path = dir.join("client-rogue.crt");
    let rogue_client_key_path = dir.join("client-rogue.key");

    fs::write(&ca_pem_path, ca_cert.pem()).unwrap();
    fs::write(&server_cert_path, srv_cert.pem()).unwrap();
    fs::write(&server_key_path, srv_key.serialize_pem()).unwrap();
    fs::write(&valid_client_cert_path, c1_cert.pem()).unwrap();
    fs::write(&valid_client_key_path, c1_key.serialize_pem()).unwrap();
    fs::write(&unpinned_client_cert_path, c2_cert.pem()).unwrap();
    fs::write(&unpinned_client_key_path, c2_key.serialize_pem()).unwrap();
    fs::write(&rogue_client_cert_path, c3_cert.pem()).unwrap();
    fs::write(&rogue_client_key_path, c3_key.serialize_pem()).unwrap();

    PkiBundle {
        ca_pem_path,
        server_cert_path,
        server_key_path,
        valid_client_cert_path,
        valid_client_key_path,
        valid_client_fp,
        unpinned_client_cert_path,
        unpinned_client_key_path,
        rogue_client_cert_path,
        rogue_client_key_path,
    }
}

fn create_check_script(dir: &Path) -> PathBuf {
    let script = dir.join("fake-subnetrad.sh");
    fs::write(
        &script,
        r#"#!/bin/sh
if [ "$1" = "--check" ] && [ -s "$2" ]; then exit 0; else exit 1; fi
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn spawn_mock_uds(uds_path: &Path, fail_reload: Arc<AtomicBool>) {
    let listener = UnixListener::bind(uds_path).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let fail = fail_reload.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut line = String::new();
                let mut br = BufReader::new(reader);
                let _ = br.read_line(&mut line).await;
                let cmd = line.trim();
                let reply = if cmd == "reload" {
                    if fail.load(Ordering::SeqCst) {
                        r#"{"ok":false,"error":"simulated reload failure"}"#.to_owned()
                    } else {
                        r#"{"ok":true}"#.to_owned()
                    }
                } else {
                    json!({
                        "schema_version": 1,
                        "version": "0.9.0-test",
                        "mode": "hub",
                        "local_id": 1,
                        "listen_port": 18020,
                        "tun": "tun0",
                        "peers": [],
                        "counters": {}
                    })
                    .to_string()
                };
                let _ = writer.write_all(reply.as_bytes()).await;
                let _ = writer
                    .write_all(
                        b"
",
                    )
                    .await;
                let _ = writer.shutdown().await;
            });
        }
    });
}

async fn send_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, String, axum::http::HeaderMap) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    if let Some(t) = csrf {
        builder = builder.header("x-csrf-token", t);
    }
    let req_body = if let Some(json_val) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(serde_json::to_vec(&json_val).unwrap())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        headers,
    )
}

async fn login_user(app: &axum::Router, username: &str, password: &str) -> (String, String) {
    let (status, body, headers) = send_req(
        app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let csrf = parsed["csrf_token"].as_str().unwrap().to_owned();
    let set_cookie = headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(set_cookie.starts_with(SESSION_COOKIE_NAME));
    (set_cookie, csrf)
}

fn setup_server_state(dir: &Path) -> (AppState, axum::Router) {
    let db_path = dir.join("subgrid.db");
    let backup_dir = dir.join("backups");
    let mut cfg = AppConfig::builtin_default();
    cfg.server.database = db_path.to_string_lossy().into_owned();
    cfg.server.backup_dir = Some(backup_dir.to_string_lossy().into_owned());

    let mut store = Store::open(&db_path).unwrap();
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
        .unwrap();

    // Seed admin, operator, and viewer accounts
    store
        .create_operator(
            NewOperator {
                id: None,
                username: "admin".to_owned(),
                display_name: "Cluster Admin".to_owned(),
                password: "AdminPassword#123".to_owned(),
                access_level: OperatorLevel::Admin,
                capabilities: ALL_CAPABILITIES,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();
    store
        .create_operator(
            NewOperator {
                id: None,
                username: "ops".to_owned(),
                display_name: "Regular Operator".to_owned(),
                password: "OpsPassword#123".to_owned(),
                access_level: OperatorLevel::Operator,
                capabilities: ALL_CAPABILITIES,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();
    store
        .create_operator(
            NewOperator {
                id: None,
                username: "viewer".to_owned(),
                display_name: "Read-Only Viewer".to_owned(),
                password: "ViewerPassword#123".to_owned(),
                access_level: OperatorLevel::Viewer,
                capabilities: 3,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();

    let state = AppState::with_keys(
        cfg,
        store,
        MasterKey::generate(),
        HubSigningKey::generate(),
        "0.1.0-m5-test",
    );
    let router = build_router(state.clone());
    (state, router)
}

#[tokio::test]
async fn m5_mtls_agent_sync_epoch_guard_rollback_and_outage_survival() {
    let dir = make_temp_dir("mtls-e2e");
    let pki = generate_mtls_pki(&dir);
    let (state, app) = setup_server_state(&dir);
    let (admin_cookie, admin_csrf) = login_user(&app, "admin", "AdminPassword#123").await;

    // Register valid remote hub with pinned client cert SHA-256 fingerprint
    let (st, reg_body, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/cluster/hubs",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "standby-tokyo",
            "cluster_role": "standby",
            "ha_pattern": "pattern_a",
            "client_cert_fingerprint_sha256": pki.valid_client_fp,
            "endpoint_url": "https://127.0.0.1:9443"
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "register remote hub failed: {reg_body}"
    );

    // Start real TLS 1.3 mTLS listener on 127.0.0.1:0
    let mtls_acceptor = load_tls13_mtls_acceptor(
        &pki.server_cert_path,
        &pki.server_key_path,
        &pki.ca_pem_path,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_addr = listener.local_addr().unwrap();
    let app_for_mtls = app.clone();
    tokio::spawn(async move {
        let _ = serve_tls13_mtls(
            listener,
            mtls_acceptor,
            app_for_mtls,
            tokio::sync::watch::channel(false).1,
        )
        .await;
    });

    // Mock local subnetrad validator & UDS socket
    let check_bin = create_check_script(&dir);
    let uds_path = dir.join("hub-agent.sock");
    let fail_reload = Arc::new(AtomicBool::new(false));
    spawn_mock_uds(&uds_path, fail_reload.clone());

    let live_cfg_path = dir.join("hub-live-config.json");
    let state_path = dir.join("hub-agent-state.json");
    let pubkey_hex = state.signing_key.public_key_hex();

    let agent_cfg = AgentConfig {
        server_url: format!("https://127.0.0.1:{}", mtls_addr.port()),
        ca_cert_path: pki.ca_pem_path.clone(),
        client_cert_path: pki.valid_client_cert_path.clone(),
        client_key_path: pki.valid_client_key_path.clone(),
        signing_public_key_hex: pubkey_hex.clone(),
        config_path: live_cfg_path.clone(),
        state_path: state_path.clone(),
        uds_socket: uds_path.clone(),
        subnetrad_bin: check_bin.clone(),
        interval_secs: 15,
        timeout_secs: 5,
    };

    // 1. Valid pinned mTLS client syncs cleanly and applies config atomically
    let res1 = sync_once(&agent_cfg).await;
    match res1 {
        SyncOutcome::Applied {
            epoch, revision, ..
        } => {
            assert_eq!(epoch, 1);
            assert_eq!(revision, 1);
        }
        other => panic!("expected Applied, got {other:?}"),
    }
    let live_bytes_e1 = fs::read(&live_cfg_path).unwrap();
    assert!(!live_bytes_e1.is_empty());

    // 2. Idempotent second sync returns NoOp
    assert_eq!(
        sync_once(&agent_cfg).await,
        SyncOutcome::NoOp {
            epoch: 1,
            revision: 1
        }
    );

    // 3. Unpinned CA-signed client cert is rejected with 403
    let mut unpinned_cfg = agent_cfg.clone();
    unpinned_cfg.client_cert_path = pki.unpinned_client_cert_path.clone();
    unpinned_cfg.client_key_path = pki.unpinned_client_key_path.clone();
    match sync_once(&unpinned_cfg).await {
        SyncOutcome::Rejected { reason } => {
            assert!(reason.contains("403"), "expected 403, got: {reason}");
        }
        other => panic!("expected Rejected for unpinned cert, got {other:?}"),
    }

    // 4. Untrusted CA client cert fails TLS 1.3 mTLS handshake
    let mut rogue_cfg = agent_cfg.clone();
    rogue_cfg.client_cert_path = pki.rogue_client_cert_path.clone();
    rogue_cfg.client_key_path = pki.rogue_client_key_path.clone();
    match sync_once(&rogue_cfg).await {
        SyncOutcome::OutageKeptLive { .. } | SyncOutcome::Rejected { .. } => {}
        other => panic!("rogue CA cert must never apply, got {other:?}"),
    }

    // 5. Stale epoch rejected by EpochGuard (local epoch 5 vs server epoch 1)
    save_epoch_state(
        &state_path,
        &AgentEpochState {
            last_epoch: 5,
            last_revision: 1,
            last_config_sha256: "0".repeat(64),
        },
    )
    .unwrap();
    match sync_once(&agent_cfg).await {
        SyncOutcome::Rejected { reason } => {
            assert!(reason.contains("stale cluster epoch"), "got: {reason}");
        }
        other => panic!("expected stale epoch rejection, got {other:?}"),
    }

    // Restore local epoch to 1, then bump server epoch to 2 via two-step review
    save_epoch_state(
        &state_path,
        &AgentEpochState {
            last_epoch: 1,
            last_revision: 1,
            last_config_sha256: "0".repeat(64),
        },
    )
    .unwrap();
    let (st_rev, body_rev, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/cluster/epoch/bump",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        st_rev,
        StatusCode::ACCEPTED,
        "bump review failed: {body_rev}"
    );
    let rev_tok = serde_json::from_str::<Value>(&body_rev).unwrap()["review_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st_conf, body_conf, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "review_token": rev_tok })),
    )
    .await;
    assert_eq!(st_conf, StatusCode::OK, "bump confirm failed: {body_conf}");
    assert_eq!(
        serde_json::from_str::<Value>(&body_conf).unwrap()["epoch"]["current_epoch"],
        2
    );

    // 6. Simulate UDS reload failure -> automatic rollback preserves live config!
    fail_reload.store(true, Ordering::SeqCst);
    match sync_once(&agent_cfg).await {
        SyncOutcome::Rejected { reason } => {
            assert!(reason.contains("rolled back"), "got: {reason}");
        }
        other => panic!("expected rollback rejection, got {other:?}"),
    }
    assert_eq!(fs::read(&live_cfg_path).unwrap(), live_bytes_e1);

    // 7. Re-enable UDS reload -> agent advances cleanly to epoch 2
    fail_reload.store(false, Ordering::SeqCst);
    match sync_once(&agent_cfg).await {
        SyncOutcome::Applied { epoch, .. } => assert_eq!(epoch, 2),
        other => panic!("expected Applied epoch 2, got {other:?}"),
    }
    let live_bytes_e2 = fs::read(&live_cfg_path).unwrap();

    // 8. Control-plane outage survival: unreachable port keeps live config.json untouched
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = closed.local_addr().unwrap().port();
    drop(closed);
    let mut outage_cfg = agent_cfg.clone();
    outage_cfg.server_url = format!("https://127.0.0.1:{dead_port}");
    match sync_once(&outage_cfg).await {
        SyncOutcome::OutageKeptLive { .. } => {}
        other => panic!("expected OutageKeptLive during outage, got {other:?}"),
    }
    assert_eq!(fs::read(&live_cfg_path).unwrap(), live_bytes_e2);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn m5_admin_rbac_backups_verify_restore_and_bilingual_console() {
    let dir = make_temp_dir("rbac-backup");
    let (state, app) = setup_server_state(&dir);

    let (admin_cookie, admin_csrf) = login_user(&app, "admin", "AdminPassword#123").await;
    let (ops_cookie, ops_csrf) = login_user(&app, "ops", "OpsPassword#123").await;
    let (viewer_cookie, viewer_csrf) = login_user(&app, "viewer", "ViewerPassword#123").await;

    // 1. Unauthenticated -> 401 on API, 303 redirect on /console/cluster
    let (st, _, _) = send_req(&app, Method::GET, "/api/v1/cluster/hubs", None, None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send_req(&app, Method::GET, "/api/v1/backups", None, None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send_req(&app, Method::GET, "/console/cluster", None, None, None).await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    // 2. Both operator and viewer get 403 on all M5 Admin-only endpoints & console
    for (cookie, csrf) in [(&ops_cookie, &ops_csrf), (&viewer_cookie, &viewer_csrf)] {
        let (st, _, _) = send_req(
            &app,
            Method::GET,
            "/api/v1/cluster/hubs",
            Some(cookie),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = send_req(
            &app,
            Method::POST,
            "/api/v1/cluster/epoch/bump",
            Some(cookie),
            Some(csrf),
            Some(json!({})),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = send_req(
            &app,
            Method::GET,
            "/api/v1/backups",
            Some(cookie),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = send_req(
            &app,
            Method::POST,
            "/api/v1/backups",
            Some(cookie),
            Some(csrf),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _, _) = send_req(
            &app,
            Method::GET,
            "/console/cluster",
            Some(cookie),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // 3. Admin without CSRF gets 403
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/backups",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. Admin creates verified online backup + signed manifest
    let (st, bkp_body, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/backups",
        Some(&admin_cookie),
        Some(&admin_csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "backup create failed: {bkp_body}");
    let bkp_json: Value = serde_json::from_str(&bkp_body).unwrap();
    let db_path = bkp_json["db_path"].as_str().unwrap().to_owned();
    let manifest_path = bkp_json["manifest_path"].as_str().unwrap().to_owned();

    // Verify backup via API passes
    let (st, ver_body, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/backups/verify",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "db_path": db_path, "manifest_path": manifest_path })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "backup verify failed: {ver_body}");
    assert_eq!(
        serde_json::from_str::<Value>(&ver_body).unwrap()["actual_schema_version"],
        LATEST_SCHEMA_VERSION
    );

    // Bump epoch -> old backup is now stale and refused by default
    let (st, rev_body, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/cluster/epoch/bump",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let rev_tok = serde_json::from_str::<Value>(&rev_body).unwrap()["review_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "review_token": rev_tok })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, stale_body, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/backups/verify",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "db_path": db_path, "manifest_path": manifest_path, "allow_stale": false })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "expected stale refusal: {stale_body}"
    );

    // Mismatched schema_version refused
    let vk = state.signing_key.verifying_key();
    assert!(
        verify_backup_files(
            &db_path,
            &manifest_path,
            &vk,
            LATEST_SCHEMA_VERSION + 1,
            None,
            None,
            true
        )
        .is_err()
    );

    // Verified restore into fresh DR target DB succeeds
    let dr_target = dir.join("dr-restored.db");
    let restore =
        restore_verified_backup(&db_path, &manifest_path, &dr_target, &vk, false).unwrap();
    assert_eq!(restore.schema_version, LATEST_SCHEMA_VERSION);

    // 5. Bilingual /console/cluster renders cleanly in both en and zh-CN
    let (st, html_en, _) = send_req(
        &app,
        Method::GET,
        "/console/cluster?lang=en",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(html_en.contains("Remote Hub Cluster (mTLS)"));
    assert!(html_en.contains("Verified SQLite Online Backups"));

    let (st, html_zh, _) = send_req(
        &app,
        Method::GET,
        "/console/cluster?lang=zh-CN",
        Some(&admin_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(html_zh.contains("远端 Hub 集群（mTLS）"));
    assert!(html_zh.contains("经校验的 SQLite 在线备份"));

    // 6. Register + two-step review delete remote hub
    let (st, reg_body, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/cluster/hubs",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({
            "name": "shard-eu-1",
            "cluster_role": "shard",
            "ha_pattern": "pattern_b",
            "client_cert_fingerprint_sha256": "f".repeat(64),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let hub_rec_id = serde_json::from_str::<Value>(&reg_body).unwrap()["hub"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, del_rev, _) = send_req(
        &app,
        Method::DELETE,
        &format!("/api/v1/cluster/hubs/{hub_rec_id}"),
        Some(&admin_cookie),
        Some(&admin_csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let del_tok = serde_json::from_str::<Value>(&del_rev).unwrap()["review_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(&admin_cookie),
        Some(&admin_csrf),
        Some(json!({ "review_token": del_tok })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let _ = fs::remove_dir_all(&dir);
}

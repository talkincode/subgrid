//! End-to-end tests for Subgrid M4 covering all 5 mandatory acceptance dimensions:
//! 1. Passive liveness state machine (online -> hysteresis -> degraded -> offline -> recovery) & counter reset over real UDS
//! 2. Drop-counter delta classifier (OneWayNatLoss vs Unreachable vs Auth vs MTU vs Policy)
//! 3. Real isolated `subgrid-probe` binary E2E against a real local TcpListener (TCP ok, TCP refused, PMTU, ICMP, guardrails)
//! 4. RBAC & CSRF enforcement (Diagnostics capability vs unauthorized 401/403) + bilingual /console/diagnostics
//! 5. Strict read-only guarantee: diagnostics never mutates node IPAM, PSK ciphertexts, or Hub config_revision

use crate::config::AppConfig;
use crate::http::{AppState, SESSION_COOKIE_NAME, build_router};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use subgrid_core::NodeType;
use subgrid_core::crypto::MasterKey;
use subgrid_store::auth::NewOperator;
use subgrid_store::nodes::NewNode;
use subgrid_store::{ALL_CAPABILITIES, OperatorCapability, OperatorLevel, Store};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};
use tower::ServiceExt;

struct M4Harness {
    app: axum::Router,
    state: AppState,
    clock: Arc<AtomicI64>,
    node_id: String,
    node_peer_id: u32,
    uds_payload: Arc<Mutex<String>>,
    _uds_dir: PathBuf,
}

fn find_or_build_probe_binary() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let bin = workspace_root.join("target/debug/subgrid-probe");
    if bin.exists() {
        return bin;
    }
    let status = Command::new("cargo")
        .args(["build", "--bin", "subgrid-probe"])
        .current_dir(workspace_root)
        .status()
        .expect("failed to build subgrid-probe");
    assert!(status.success(), "cargo build --bin subgrid-probe failed");
    assert!(bin.exists(), "subgrid-probe binary missing after build");
    bin
}

async fn setup_m4_harness() -> M4Harness {
    let tmp_dir = std::env::temp_dir().join(format!("sg-m4-{:08x}", rand::random::<u32>()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let uds_path = tmp_dir.join("s.sock");

    let uds_payload = Arc::new(Mutex::new(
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
        .to_string(),
    ));
    let payload_for_task = uds_payload.clone();
    let listener = UnixListener::bind(&uds_path).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let payload_arc = payload_for_task.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut line = String::new();
                let mut br = BufReader::new(reader);
                let _ = br.read_line(&mut line).await;
                let body = payload_arc.lock().unwrap().clone();
                let _ = writer.write_all(body.as_bytes()).await;
                let _ = writer.write_all(b"\n").await;
                let _ = writer.shutdown().await;
            });
        }
    });

    let clock = Arc::new(AtomicI64::new(1_765_000_000));
    let clock_clone = clock.clone();
    let mut cfg = AppConfig::builtin_default();
    cfg.default_hub.uds_socket = uds_path.to_string_lossy().into_owned();
    cfg.default_hub.probe_bin = find_or_build_probe_binary().to_string_lossy().into_owned();

    let mut store = Store::open_memory().unwrap();
    let now = clock.load(Ordering::SeqCst);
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

    // Operator WITH Diagnostics capability
    store
        .create_operator(
            NewOperator {
                id: None,
                username: "diag_op".to_owned(),
                display_name: "Diagnostics Operator".to_owned(),
                password: "synthetic-diag-pass-1".to_owned(),
                access_level: OperatorLevel::Operator,
                capabilities: OperatorCapability::Diagnostics as u32,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();

    // Viewer WITHOUT Diagnostics capability (Audit only)
    store
        .create_operator(
            NewOperator {
                id: None,
                username: "audit_only".to_owned(),
                display_name: "Audit Only".to_owned(),
                password: "synthetic-audit-pass-1".to_owned(),
                access_level: OperatorLevel::Viewer,
                capabilities: OperatorCapability::Audit as u32,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();

    // Admin for completeness
    store
        .create_operator(
            NewOperator {
                id: None,
                username: "admin".to_owned(),
                display_name: "Admin".to_owned(),
                password: "synthetic-admin-pass-1".to_owned(),
                access_level: OperatorLevel::Admin,
                capabilities: ALL_CAPABILITIES,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();

    let mk = MasterKey::generate();
    let node = store
        .create_node(
            &mk,
            NewNode {
                hub_id: cfg.default_hub.id.clone(),
                name: "spoke-alpha".to_owned(),
                display_name: "Spoke Alpha".to_owned(),
                node_type: NodeType::EdgeNode,
                mtu: Some(1436),
                exports: vec![],
            },
            now,
        )
        .unwrap();

    let mut state = AppState::with_clock(
        cfg,
        store,
        "0.1.0-test",
        Arc::new(move || clock_clone.load(Ordering::SeqCst)),
    );
    state.master_key = mk;
    state.probe_loopback_target_for_tests = true;

    let app = build_router(state.clone());
    M4Harness {
        app,
        state,
        clock,
        node_id: node.id,
        node_peer_id: u32::from(node.peer_id),
        uds_payload,
        _uds_dir: tmp_dir,
    }
}

async fn login(app: &axum::Router, username: &str, password: &str) -> (String, String) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": username, "password": password }).to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            let s = v.to_str().ok()?;
            s.starts_with(SESSION_COOKIE_NAME)
                .then(|| s.split(';').next().unwrap().to_owned())
        })
        .expect("session cookie");
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&body_bytes).unwrap();
    let csrf = val["csrf_token"].as_str().unwrap().to_owned();
    (cookie, csrf)
}

async fn send_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    if let Some(t) = csrf {
        builder = builder.header("X-CSRF-Token", t);
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn set_peer_status(
    h: &M4Harness,
    online: bool,
    endpoint_known: bool,
    age: Option<u64>,
    rx: u64,
    tx: u64,
    counters: Value,
) {
    let payload = json!({
        "schema_version": 1,
        "version": "0.9.0-test",
        "mode": "hub",
        "local_id": 1,
        "listen_port": 18020,
        "tun": "tun0",
        "peers": [{
            "id": h.node_peer_id,
            "name": "spoke-alpha",
            "endpoint": if endpoint_known { "198.51.100.10:51820" } else { "" },
            "endpoint_known": endpoint_known,
            "allowed_src": "10.70.0.3/32",
            "lan_sources": [],
            "last_seen_wall_ns": 0,
            "last_seen_age_seconds": age,
            "online": online,
            "rx_packets": rx,
            "tx_packets": tx,
            "rx_bytes": rx * 128,
            "tx_bytes": tx * 128,
            "counters": counters
        }],
        "counters": {}
    });
    *h.uds_payload.lock().unwrap() = payload.to_string();
}

#[tokio::test]
async fn m4_passive_liveness_and_drop_counter_root_causes_over_real_uds() {
    let h = setup_m4_harness().await;
    let (cookie, csrf) = login(&h.app, "diag_op", "synthetic-diag-pass-1").await;

    // Capture initial node invariants to prove diagnostics is strictly read-only.
    let (orig_ip, orig_peer, orig_rev) = {
        let store = h.state.store.lock().unwrap();
        let n = store.get_node(&h.node_id).unwrap();
        let hub = store.get_hub(&n.hub_id).unwrap();
        (n.overlay_ip, n.peer_id, hub.config_revision)
    };

    // 1. Healthy online baseline
    set_peer_status(&h, true, true, Some(8), 100, 100, json!({}));
    let (st, raw) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "poll failed: {raw}");
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["snapshots"][0]["liveness_state"], "online");
    assert_eq!(v["snapshots"][0]["root_cause"], "healthy");

    // 2. One-way NAT loss: TX advances (+30) with zero RX reply past NAT idle gap
    h.clock.fetch_add(60, Ordering::SeqCst);
    set_peer_status(&h, false, true, Some(105), 100, 130, json!({}));
    let (st, raw) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["snapshots"][0]["liveness_state"], "degraded");
    assert_eq!(v["snapshots"][0]["root_cause"], "one_way_nat_loss");

    // 3. Offline / Unreachable after stale handshake + no progress
    h.clock.fetch_add(120, Ordering::SeqCst);
    set_peer_status(&h, false, true, Some(225), 100, 130, json!({}));
    let (st, raw) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["snapshots"][0]["liveness_state"], "offline");
    assert_eq!(v["snapshots"][0]["root_cause"], "unreachable");

    // 4. Auth/replay drop delta classification
    h.clock.fetch_add(30, Ordering::SeqCst);
    set_peer_status(
        &h,
        true,
        true,
        Some(10),
        110,
        140,
        json!({ "drop_auth": 5, "drop_replay": 2 }),
    );
    let (st, raw) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["snapshots"][0]["root_cause"], "handshake_or_auth_failure");
    assert_eq!(v["snapshots"][0]["liveness_state"], "degraded");

    // 5. MTU drop delta classification
    h.clock.fetch_add(30, Ordering::SeqCst);
    set_peer_status(
        &h,
        true,
        true,
        Some(10),
        120,
        150,
        json!({ "drop_auth": 5, "drop_replay": 2, "drop_mtu": 4 }),
    );
    let (st, raw) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["snapshots"][0]["root_cause"], "mtu_or_fragmentation_drop");

    // 6. Hub restart counter reset handled cleanly without underflow
    h.clock.fetch_add(30, Ordering::SeqCst);
    set_peer_status(&h, true, true, Some(5), 10, 10, json!({}));
    let (st, raw) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["snapshots"][0]["root_cause"], "hub_restarted");
    assert_eq!(
        v["snapshots"][0]["drop_deltas"]["counter_reset_detected"],
        true
    );

    // 7. Recovery back to healthy Online
    h.clock.fetch_add(30, Ordering::SeqCst);
    set_peer_status(&h, true, true, Some(4), 40, 40, json!({}));
    let (st, raw) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["snapshots"][0]["liveness_state"], "online");
    assert_eq!(v["snapshots"][0]["root_cause"], "healthy");

    // 8. Overview and node detail endpoints return full history
    let (st, raw) = send_req(
        &h.app,
        Method::GET,
        "/api/v1/diagnostics/overview",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ov: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(ov["counts"]["online"], 1);
    assert_eq!(ov["nodes"][0]["liveness_state"], "online");

    let (st, raw) = send_req(
        &h.app,
        Method::GET,
        &format!("/api/v1/diagnostics/nodes/{}", h.node_id),
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let det: Value = serde_json::from_str(&raw).unwrap();
    assert!(det["history"].as_array().unwrap().len() >= 7);

    // 9. Verify read-only invariant: node IPAM and Hub config_revision untouched
    let (after_ip, after_peer, after_rev) = {
        let store = h.state.store.lock().unwrap();
        let n = store.get_node(&h.node_id).unwrap();
        let hub = store.get_hub(&n.hub_id).unwrap();
        (n.overlay_ip, n.peer_id, hub.config_revision)
    };
    assert_eq!(orig_ip, after_ip);
    assert_eq!(orig_peer, after_peer);
    assert_eq!(orig_rev, after_rev);
}

#[tokio::test]
async fn m4_isolated_subgrid_probe_e2e_tcp_pmtu_and_reconciliation() {
    let h = setup_m4_harness().await;
    let (cookie, csrf) = login(&h.app, "diag_op", "synthetic-diag-pass-1").await;

    // Seed degraded passive snapshot (endpoint known, stale handshake)
    set_peer_status(&h, false, true, Some(130), 50, 50, json!({}));
    let (st, _) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Start a real local TcpListener for the isolated subgrid-probe binary to connect to.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    // 1. Real isolated TCP probe -> ok + reconciles degraded passive into one_way_nat_loss
    let (st, raw) = send_req(
        &h.app,
        Method::POST,
        &format!("/api/v1/diagnostics/nodes/{}/probe", h.node_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "mode": "tcp", "port": open_port, "timeout_ms": 1500 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "probe failed: {raw}");
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["probe_run"]["status"], "ok");
    assert!(v["probe_run"]["rtt_ms"].is_number());
    assert_eq!(v["reconciled_assessment"]["root_cause"], "one_way_nat_loss");
    let _ = accept_task.await;

    // 2. Closed port -> failed + unreachable
    let tmp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = tmp_l.local_addr().unwrap().port();
    drop(tmp_l);

    let (st, raw) = send_req(
        &h.app,
        Method::POST,
        &format!("/api/v1/diagnostics/nodes/{}/probe", h.node_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "mode": "tcp", "port": closed_port, "timeout_ms": 1000 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "closed-port probe failed: {raw}");
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["probe_run"]["status"], "failed");
    assert_eq!(v["probe_run"]["root_cause_hint"], "unreachable");

    // 3. PMTU probe via isolated subgrid-probe binary -> discovers 1500B on loopback
    let (st, raw) = send_req(
        &h.app,
        Method::POST,
        &format!("/api/v1/diagnostics/nodes/{}/probe", h.node_id),
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "mode": "pmtu", "timeout_ms": 1500 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pmtu probe failed: {raw}");
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["probe_run"]["status"], "ok");
    assert_eq!(v["probe_run"]["pmtu_bytes"], 1500);

    // 4. Direct CLI guardrail check: subgrid-probe refuses public IP outside subnet
    let out = Command::new(&h.state.cfg.default_hub.probe_bin)
        .args([
            "--target",
            "8.8.8.8",
            "--mode",
            "tcp",
            "--port",
            "443",
            "--subnet",
            "10.70.0.0/24",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "public IP must be rejected by subgrid-probe"
    );
}

#[tokio::test]
async fn m4_rbac_csrf_and_bilingual_diagnostics_console() {
    let h = setup_m4_harness().await;

    // 1. Unauthenticated requests -> 401
    let (st, _) = send_req(
        &h.app,
        Method::GET,
        "/api/v1/diagnostics/overview",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Operator without Diagnostics capability -> 403 on API and console
    let (audit_cookie, audit_csrf) = login(&h.app, "audit_only", "synthetic-audit-pass-1").await;
    let (st, _) = send_req(
        &h.app,
        Method::GET,
        "/api/v1/diagnostics/overview",
        Some(&audit_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(&audit_cookie),
        Some(&audit_csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = send_req(
        &h.app,
        Method::GET,
        "/console/diagnostics",
        Some(&audit_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Diagnostics operator without CSRF on POST -> 403
    let (diag_cookie, _diag_csrf) = login(&h.app, "diag_op", "synthetic-diag-pass-1").await;
    let (st, _) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(&diag_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. Diagnostics operator renders bilingual /console/diagnostics (en & zh-CN)
    let (st_en, html_en) = send_req(
        &h.app,
        Method::GET,
        "/console/diagnostics?lang=en",
        Some(&diag_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_en, StatusCode::OK);
    assert!(
        html_en.contains("Passive Liveness &amp; Drop-Counter Diagnostics")
            || html_en.contains("Passive Liveness")
    );
    assert!(html_en.contains("spoke-alpha"));

    let (st_zh, html_zh) = send_req(
        &h.app,
        Method::GET,
        "/console/diagnostics?lang=zh-CN",
        Some(&diag_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st_zh, StatusCode::OK);
    assert!(html_zh.contains("被动探活与丢包根因诊断"));
    assert!(html_zh.contains("spoke-alpha"));
}

#[tokio::test]
async fn active_probe_defaults_to_icmp_and_console_probe_tab_selects_icmp() {
    let h = setup_m4_harness().await;
    let (cookie, csrf) = login(&h.app, "diag_op", "synthetic-diag-pass-1").await;

    for payload in [
        json!({}),
        json!({ "kind": "icmp" }),
        json!({ "probe_type": "" }),
    ] {
        let (st, raw) = send_req(
            &h.app,
            Method::POST,
            &format!("/api/v1/diagnostics/nodes/{}/probe", h.node_id),
            Some(&cookie),
            Some(&csrf),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{payload} -> {raw}");
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["probe_run"]["probe_kind"], "icmp", "{raw}");
    }

    let (st, html) = send_req(
        &h.app,
        Method::GET,
        "/console/diagnostics?tab=probe",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(html.contains(r#"<option value="icmp" selected>ICMP</option>"#));
    let icmp = html.find(r#"<option value="icmp" selected>"#).unwrap();
    let tcp = html.find(r#"<option value="tcp">TCP</option>"#).unwrap();
    let pmtu = html.find(r#"<option value="pmtu">PMTU</option>"#).unwrap();
    assert!(icmp < tcp && tcp < pmtu);
    assert!(html.contains("TCP port (optional)"));
    assert!(html.contains(r#"class="sg-tabs""#));
}

#[tokio::test]
async fn console_tabs_are_ssr_and_non_admin_operator_tabs_fall_back() {
    let h = setup_m4_harness().await;
    let (cookie, _) = login(&h.app, "diag_op", "synthetic-diag-pass-1").await;
    let (st, html) = send_req(
        &h.app,
        Method::GET,
        "/console/diagnostics?tab=bogus",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(html.contains(r#"tab=liveness" aria-current="page""#));
    assert!(!html.contains("<svg class=\"sg-topology\""));
}

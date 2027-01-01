//! End-to-end tests for Subgrid M3 covering all 5 mandatory acceptance dimensions:
//! 1. RFC 8628 Device Flow zero-paste onboarding (start, poll, approve, deny, expiry, replay, underlay conflict, IP release)
//! 2. Scoped Pre-Auth Enrollment Tokens (create, scope, max_uses, expiry, revoke, RBAC)
//! 3. Ed25519-signed config sync (public-key, sync/config, LAN group remote exports, disabled node rejection, tamper & wrong-key rejection)
//! 4. Bilingual SSR console (/console/onboarding, en / zh-CN, RBAC visibility)
//! 5. Real subgrid-ctl CLI binary E2E against live loopback subgrid-server (enroll + sync + wrong-key safety)

use crate::config::AppConfig;
use crate::http::{AppState, SESSION_COOKIE_NAME, build_router};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use subgrid_core::crypto::MasterKey;
use subgrid_core::signing::{HubSigningKey, HubVerifyingKey, SignedSyncEnvelope};
use subgrid_store::auth::NewOperator;
use subgrid_store::nodes::NodeUpdate;
use subgrid_store::{ALL_CAPABILITIES, OperatorCapability, OperatorLevel, Store};
use tokio::net::TcpListener;
use tower::ServiceExt;

struct TestHarness {
    app: axum::Router,
    state: AppState,
    clock: Arc<AtomicI64>,
}

fn setup_m3_harness() -> TestHarness {
    let clock = Arc::new(AtomicI64::new(1_760_000_000));
    let clock_clone = clock.clone();
    let cfg = AppConfig::builtin_default();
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

    store
        .create_operator(
            NewOperator {
                id: None,
                username: "onboarder".to_owned(),
                display_name: "Onboarding Op".to_owned(),
                password: "synthetic-onboard-pass-1".to_owned(),
                access_level: OperatorLevel::Operator,
                capabilities: (OperatorCapability::Diagnostics as u32)
                    | (OperatorCapability::Onboarding as u32),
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
                display_name: "Viewer".to_owned(),
                password: "synthetic-viewer-pass-1".to_owned(),
                access_level: OperatorLevel::Viewer,
                capabilities: (OperatorCapability::Diagnostics as u32)
                    | (OperatorCapability::Audit as u32),
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();

    let state = AppState {
        cfg,
        store: Arc::new(Mutex::new(store)),
        master_key: MasterKey::generate(),
        signing_key: HubSigningKey::generate(),
        previous_signing_key: None,
        version: "0.1.0-test",
        clock: Arc::new(move || clock_clone.load(Ordering::SeqCst)),
        rate_limiter: crate::security::RateLimiter::default_limiter(),
        background_stats: std::sync::Arc::new(crate::scheduler::BackgroundStats::default()),
        metrics_bearer_token: None,
        alerts: Arc::new(crate::alerts::AlertDispatcher::default()),
        tls_cert_sha256: None,
        operator_device_flows: Arc::new(Mutex::new(
            crate::http_sublink::OperatorDeviceFlowStore::default(),
        )),
        probe_loopback_target_for_tests: false,
    };
    let app = build_router(state.clone());
    TestHarness { app, state, clock }
}

async fn send_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, format!("{SESSION_COOKIE_NAME}={c}"));
    }
    if let Some(t) = csrf {
        builder = builder.header("x-csrf-token", t);
    }
    if let Some(b) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let req = if let Some(json_body) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json_body.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn login_as(app: &axum::Router, username: &str, password: &str) -> (String, String) {
    let (status, headers, body) = send_req(
        app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");
    let cookie_hdr = headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let token = cookie_hdr
        .split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        .unwrap()
        .to_owned();
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let csrf = parsed["csrf_token"].as_str().unwrap().to_owned();
    (token, csrf)
}

#[tokio::test]
async fn m3_device_flow_e2e_approve_deny_expiry_replay_underlay_and_rbac() {
    let h = setup_m3_harness();
    let (onb_cookie, onb_csrf) = login_as(&h.app, "onboarder", "synthetic-onboard-pass-1").await;
    let (view_cookie, view_csrf) = login_as(&h.app, "viewer", "synthetic-viewer-pass-1").await;

    // Fetch Hub Ed25519 public key.
    let (st, _, pk_body) = send_req(
        &h.app,
        Method::GET,
        "/api/v1/sync/public-key",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pk_json: Value = serde_json::from_str(&pk_body).unwrap();
    let pinned_vk = HubVerifyingKey::from_hex(pk_json["public_key"].as_str().unwrap()).unwrap();

    // 1. Conflicting underlay subnet overlapping hub management subnet (10.70.0.0/24) is rejected.
    let (st, _, err_body) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/device-flow/start",
        None,
        None,
        None,
        Some(json!({
            "requested_name": "bad-underlay",
            "underlay_subnets": ["10.70.0.0/24"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400: {err_body}");

    // 2. Start Device Flow request #1 -> reserves 10.70.0.3/32.
    let (st, _, start1_body) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/device-flow/start",
        None,
        None,
        None,
        Some(json!({
            "requested_name": "field-laptop",
            "node_type": "general_host",
            "underlay_subnets": ["192.168.88.0/24"],
            "ttl_secs": 120
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{start1_body}");
    let s1: Value = serde_json::from_str(&start1_body).unwrap();
    let dc1 = s1["device_code"].as_str().unwrap().to_owned();
    let uc1 = s1["user_code"].as_str().unwrap().to_owned();
    assert_eq!(s1["reserved_overlay_ip"].as_str(), Some("10.70.0.3/32"));

    // Poll while pending -> 400 authorization_pending.
    let (st, _, poll_pend) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/device-flow/poll",
        None,
        None,
        None,
        Some(json!({ "device_code": dc1 })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let pend_json: Value = serde_json::from_str(&poll_pend).unwrap();
    assert_eq!(pend_json["code"].as_str(), Some("authorization_pending"));

    // 3. Viewer cannot list or approve Device Flow requests (403).
    let (st, _, _) = send_req(
        &h.app,
        Method::GET,
        "/api/v1/device-flow/requests",
        Some(&view_cookie),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = send_req(
        &h.app,
        Method::POST,
        &format!("/api/v1/device-flow/requests/{uc1}/approve"),
        Some(&view_cookie),
        Some(&view_csrf),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. Onboarding operator denies request #1 -> releases 10.70.0.3/32 immediately!
    let (st, _, deny_body) = send_req(
        &h.app,
        Method::POST,
        &format!("/api/v1/device-flow/requests/{uc1}/deny"),
        Some(&onb_cookie),
        Some(&onb_csrf),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{deny_body}");

    let (st, _, poll_denied) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/device-flow/poll",
        None,
        None,
        None,
        Some(json!({ "device_code": dc1 })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(poll_denied.contains("access_denied"));

    // 5. Start request #2 -> reuses released 10.70.0.3/32!
    let (st, _, start2_body) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/device-flow/start",
        None,
        None,
        None,
        Some(json!({
            "requested_name": "field-edge",
            "node_type": "edge_node",
            "exported_subnets": ["192.168.90.0/24"],
            "ttl_secs": 300
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{start2_body}");
    let s2: Value = serde_json::from_str(&start2_body).unwrap();
    let dc2 = s2["device_code"].as_str().unwrap().to_owned();
    let uc2 = s2["user_code"].as_str().unwrap().to_owned();
    assert_eq!(s2["reserved_overlay_ip"].as_str(), Some("10.70.0.3/32"));

    // Approve #2 as onboarding operator.
    let (st, _, app_body) = send_req(
        &h.app,
        Method::POST,
        &format!("/api/v1/device-flow/requests/{uc2}/approve"),
        Some(&onb_cookie),
        Some(&onb_csrf),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{app_body}");

    // Poll #2 -> receives signed config.json + sync_token with Cache-Control: no-store.
    let (st, headers, poll_ok) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/device-flow/poll",
        None,
        None,
        None,
        Some(json!({ "device_code": dc2 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{poll_ok}");
    assert!(
        headers
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    let ok_json: Value = serde_json::from_str(&poll_ok).unwrap();
    let env: SignedSyncEnvelope = serde_json::from_value(ok_json["signed_config"].clone()).unwrap();
    pinned_vk
        .verify_sync_envelope(&env, Some(h.clock.load(Ordering::SeqCst)))
        .expect("Ed25519 signature must verify");
    assert_eq!(env.node_name, "field-edge");
    assert_eq!(env.config.local_tun_ip.as_deref(), Some("10.70.0.3/32"));

    // Second poll (replay) -> 410 Gone!
    let (st, _, _) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/device-flow/poll",
        None,
        None,
        None,
        Some(json!({ "device_code": dc2 })),
    )
    .await;
    assert_eq!(st, StatusCode::GONE);

    // 6. Expiry test: start request #3 (reserves 10.70.0.4/32), advance clock past TTL -> cannot approve or poll & IP released.
    let (st, _, start3_body) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/device-flow/start",
        None,
        None,
        None,
        Some(json!({ "requested_name": "expiring-node", "ttl_secs": 60 })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let s3: Value = serde_json::from_str(&start3_body).unwrap();
    let dc3 = s3["device_code"].as_str().unwrap().to_owned();
    let uc3 = s3["user_code"].as_str().unwrap().to_owned();
    assert_eq!(s3["reserved_overlay_ip"].as_str(), Some("10.70.0.4/32"));

    h.clock.fetch_add(120, Ordering::SeqCst);

    let (st, _, poll_exp) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/device-flow/poll",
        None,
        None,
        None,
        Some(json!({ "device_code": dc3 })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(poll_exp.contains("expired_token"));

    let (st, _, _) = send_req(
        &h.app,
        Method::POST,
        &format!("/api/v1/device-flow/requests/{uc3}/approve"),
        Some(&onb_cookie),
        Some(&onb_csrf),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Request #4 reuses the expired request's released 10.70.0.4/32!
    let (st, _, start4_body) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/device-flow/start",
        None,
        None,
        None,
        Some(json!({ "requested_name": "reused-slot-node", "ttl_secs": 300 })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let s4: Value = serde_json::from_str(&start4_body).unwrap();
    assert_eq!(s4["reserved_overlay_ip"].as_str(), Some("10.70.0.4/32"));
}

#[tokio::test]
async fn application_node_provisioning_and_scoped_enrollment() {
    let h = setup_m3_harness();
    let (op, csrf) = login_as(&h.app, "onboarder", "synthetic-onboard-pass-1").await;
    let (viewer, viewer_csrf) = login_as(&h.app, "viewer", "synthetic-viewer-pass-1").await;
    for page in [
        "/console/nodes?lang=zh-CN",
        "/console/onboarding?lang=en&tab=tokens",
    ] {
        let (status, _, html) =
            send_req(&h.app, Method::GET, page, Some(&op), None, None, None).await;
        assert_eq!(status, StatusCode::OK);
        let caption = if page.contains("zh-CN") {
            "应用节点"
        } else {
            "application"
        };
        assert!(html.contains(&format!(
            r#"<option value="application">{caption}</option>"#
        )));
        assert!(html.contains("class=\"sg-add\""));
    }

    let node = json!({"name":"reports", "display_name":"Reports", "node_type":"application"});
    let (status, _, _) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&viewer),
        Some(&viewer_csrf),
        None,
        Some(node.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, body) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&op),
        Some(&csrf),
        None,
        Some(node),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let created: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(created["node"]["node_type"], "application");
    assert_eq!(created["node"]["mtu"], 1436);

    let (status, _, body) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(&op),
        Some(&csrf),
        None,
        Some(json!({"node_type":"application","max_uses":1})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let issued: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(issued["record"]["node_type"], "application");
    let token = issued["token"].as_str().unwrap();

    // Neither a scope mismatch nor a forbidden export consumes the single use.
    for (request, expected) in [
        (
            json!({"name":"worker","node_type":"general_host"}),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({"name":"worker","exported_subnets":["192.168.71.0/24"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"name":"worker","node_type":"application"}),
            StatusCode::CREATED,
        ),
    ] {
        let (status, _, body) = send_req(
            &h.app,
            Method::POST,
            "/api/v1/enroll",
            None,
            None,
            Some(token),
            Some(request),
        )
        .await;
        assert_eq!(status, expected);
        if status == StatusCode::CREATED {
            let enrolled: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(enrolled["node"]["node_type"], "application");
            let env: SignedSyncEnvelope =
                serde_json::from_value(enrolled["signed_config"].clone()).unwrap();
            h.state
                .signing_key
                .verifying_key()
                .verify_sync_envelope(&env, Some(h.clock.load(Ordering::SeqCst)))
                .unwrap();
            assert_eq!(env.config.role, "spoke");
            assert_eq!(env.config.local_tun_mtu, 1436);
            assert!(env.config.local_routes.is_none());
        }
    }
}

#[tokio::test]
async fn m3_preauth_token_and_signed_sync_e2e_with_roles_and_disabled_node() {
    let h = setup_m3_harness();
    let (onb_cookie, onb_csrf) = login_as(&h.app, "onboarder", "synthetic-onboard-pass-1").await;
    let (view_cookie, view_csrf) = login_as(&h.app, "viewer", "synthetic-viewer-pass-1").await;

    let (_, _, pk_body) = send_req(
        &h.app,
        Method::GET,
        "/api/v1/sync/public-key",
        None,
        None,
        None,
        None,
    )
    .await;
    let pk_json: Value = serde_json::from_str(&pk_body).unwrap();
    let pinned_vk = HubVerifyingKey::from_hex(pk_json["public_key"].as_str().unwrap()).unwrap();

    // Viewer cannot create enrollment tokens (403).
    let (st, _, _) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(&view_cookie),
        Some(&view_csrf),
        None,
        Some(json!({ "node_type": "edge_node", "max_uses": 2 })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Onboarding operator creates scoped Pre-Auth token (edge_node, max_uses=2).
    let (st, headers, tok_body) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/enrollment-tokens",
        Some(&onb_cookie),
        Some(&onb_csrf),
        None,
        Some(json!({
            "node_type": "edge_node",
            "max_uses": 2,
            "ttl_secs": 3600,
            "description": "Edge fleet batch"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{tok_body}");
    assert!(
        headers
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    let tok_json: Value = serde_json::from_str(&tok_body).unwrap();
    let raw_token = tok_json["token"].as_str().unwrap().to_owned();
    let tok_id = tok_json["record"]["id"].as_str().unwrap().to_owned();

    // Out-of-scope node_type rejected (403) without consuming a use.
    let (st, _, _) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/enroll",
        None,
        None,
        Some(&raw_token),
        Some(json!({ "name": "wrong-scope", "node_type": "general_host" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Valid enrollment #1 succeeds & returns Ed25519 signed config + sync token.
    let (st, _, enr1_body) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/enroll",
        None,
        None,
        Some(&raw_token),
        Some(json!({
            "name": "edge-alpha",
            "node_type": "edge_node",
            "exported_subnets": ["192.168.71.0/24"],
            "underlay_subnets": ["172.16.71.0/24"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{enr1_body}");
    let enr1: Value = serde_json::from_str(&enr1_body).unwrap();
    let node1_id = enr1["node"]["id"].as_str().unwrap().to_owned();
    let sync_token1 = enr1["sync_token"].as_str().unwrap().to_owned();
    let env1: SignedSyncEnvelope = serde_json::from_value(enr1["signed_config"].clone()).unwrap();
    pinned_vk
        .verify_sync_envelope(&env1, Some(h.clock.load(Ordering::SeqCst)))
        .unwrap();

    // Valid enrollment #2 succeeds -> exhausts max_uses=2.
    let (st, _, _) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/enroll",
        None,
        None,
        Some(&raw_token),
        Some(json!({ "name": "edge-beta" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Enrollment #3 rejected as exhausted (403).
    let (st, _, exh_body) = send_req(
        &h.app,
        Method::POST,
        "/api/v1/enroll",
        None,
        None,
        Some(&raw_token),
        Some(json!({ "name": "edge-gamma" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(exh_body.contains("token_exhausted"));

    // Viewer cannot revoke token (403); onboarding operator can revoke.
    let (st, _, _) = send_req(
        &h.app,
        Method::POST,
        &format!("/api/v1/enrollment-tokens/{tok_id}/revoke"),
        Some(&view_cookie),
        Some(&view_csrf),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = send_req(
        &h.app,
        Method::POST,
        &format!("/api/v1/enrollment-tokens/{tok_id}/revoke"),
        Some(&onb_cookie),
        Some(&onb_csrf),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Signed config sync works with valid sync_token.
    let (st, _, sync_body) = send_req(
        &h.app,
        Method::GET,
        "/api/v1/sync/config",
        None,
        None,
        Some(&sync_token1),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sync_body}");
    let synced_env: SignedSyncEnvelope = serde_json::from_str(&sync_body).unwrap();
    pinned_vk
        .verify_sync_envelope(&synced_env, Some(h.clock.load(Ordering::SeqCst)))
        .unwrap();

    // Tampered envelope or wrong public key is strictly rejected.
    let mut tampered = synced_env.clone();
    tampered.config.local_tun_mtu = 1200;
    assert!(pinned_vk.verify_sync_envelope(&tampered, None).is_err());
    let wrong_vk = HubSigningKey::generate().verifying_key();
    assert!(wrong_vk.verify_sync_envelope(&synced_env, None).is_err());

    // Disabling/suspending the node immediately blocks /api/v1/sync/config (403 node_disabled).
    {
        let mut store = h.state.store.lock().unwrap();
        store
            .update_node(
                &node1_id,
                NodeUpdate {
                    enabled: Some(false),
                    ..Default::default()
                },
                h.clock.load(Ordering::SeqCst),
            )
            .unwrap();
    }
    let (st, _, dis_body) = send_req(
        &h.app,
        Method::GET,
        "/api/v1/sync/config",
        None,
        None,
        Some(&sync_token1),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(dis_body.contains("node_disabled"));

    // Bilingual SSR console /console/onboarding renders cleanly for en & zh-CN and enforces RBAC UI visibility.
    let (st, _, _) = send_req(
        &h.app,
        Method::GET,
        "/console/onboarding",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);

    let (st, _, en_html) = send_req(
        &h.app,
        Method::GET,
        "/console/onboarding?lang=en&tab=tokens",
        Some(&onb_cookie),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(en_html.contains("data-create-enrtok-form"));
    let (_, _, df_html) = send_req(
        &h.app,
        Method::GET,
        "/console/onboarding?lang=en",
        Some(&onb_cookie),
        None,
        None,
        None,
    )
    .await;
    assert!(df_html.contains("Device Flow Requests (RFC 8628)"));
    assert!(df_html.contains(&pinned_vk.to_hex()));

    let (st, _, zh_viewer_html) = send_req(
        &h.app,
        Method::GET,
        "/console/onboarding?lang=zh-CN",
        Some(&view_cookie),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(zh_viewer_html.contains("节点接入与签名同步"));
    assert!(!zh_viewer_html.contains("data-create-enrtok-form"));
    assert!(!zh_viewer_html.contains("class=\"sg-add\""));
    assert!(!zh_viewer_html.contains("id=\"access\""));
    assert!(df_html.contains("#provision-node"));
}

#[tokio::test]
async fn m3_subgrid_ctl_binary_e2e_enroll_and_signed_sync() {
    // Build/locate the subgrid-ctl binary in the same target directory as subgrid-server test binary.
    let exe = std::env::current_exe().unwrap();
    let target_debug_dir = exe.parent().unwrap().parent().unwrap();
    let ctl_bin = target_debug_dir.join("subgrid-ctl");
    if !ctl_bin.exists() {
        // Ensure binary is built if only subgrid-server tests were invoked directly.
        let status = Command::new("cargo")
            .args(["build", "-p", "subgrid-ctl"])
            .status()
            .expect("cargo build subgrid-ctl");
        assert!(status.success());
    }

    // Start a real loopback HTTP server with wall-clock time so subgrid-ctl's now_unix() matches.
    let cfg = AppConfig::builtin_default();
    let mut store = Store::open_memory().unwrap();
    let now = subgrid_store::now_unix();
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
    let (_tok, raw_token) = store
        .create_enrollment_token(
            subgrid_store::onboarding::NewEnrollmentToken {
                hub_id: cfg.default_hub.id.clone(),
                node_type: subgrid_core::NodeType::EdgeNode,
                lan_group_id: None,
                description: "cli-e2e".to_owned(),
                max_uses: 2,
                ttl_secs: Some(3600),
                created_by: "test".to_owned(),
            },
            now,
        )
        .unwrap();

    let state = AppState::with_keys(
        cfg,
        store,
        MasterKey::generate(),
        HubSigningKey::generate(),
        "0.1.0-test",
    );
    let hub_pubkey = state.signing_key.public_key_hex();
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_url = format!("http://{addr}");
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp_dir: PathBuf =
        std::env::temp_dir().join(format!("subgrid-m3-cli-e2e-{}-{}", std::process::id(), now));
    let _ = fs::create_dir_all(&tmp_dir);
    let cfg_path = tmp_dir.join("config.json");
    let state_path = tmp_dir.join("ctl.state.json");

    // 1. Run real `subgrid-ctl enroll --token ...`
    let enroll_out = tokio::task::spawn_blocking({
        let ctl_bin = ctl_bin.clone();
        let server_url = server_url.clone();
        let raw_token = raw_token.clone();
        let hub_pubkey = hub_pubkey.clone();
        let cfg_path = cfg_path.clone();
        let state_path = state_path.clone();
        move || {
            Command::new(&ctl_bin)
                .args([
                    "enroll",
                    "--server",
                    &server_url,
                    "--name",
                    "cli-edge-01",
                    "--node-type",
                    "edge_node",
                    "--export",
                    "192.168.120.0/24",
                    "--token",
                    &raw_token,
                    "--hub-pubkey",
                    &hub_pubkey,
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--state",
                    state_path.to_str().unwrap(),
                ])
                .output()
                .expect("run subgrid-ctl enroll")
        }
    })
    .await
    .unwrap();
    assert!(
        enroll_out.status.success(),
        "subgrid-ctl enroll failed: stdout={} stderr={}",
        String::from_utf8_lossy(&enroll_out.stdout),
        String::from_utf8_lossy(&enroll_out.stderr)
    );
    assert!(cfg_path.exists());
    assert!(state_path.exists());
    let enrolled_cfg_bytes = fs::read(&cfg_path).unwrap();
    let enrolled_cfg_str = String::from_utf8_lossy(&enrolled_cfg_bytes);
    assert!(enrolled_cfg_str.contains("10.70.0.3/32"));
    assert!(enrolled_cfg_str.contains("192.168.120.0/24"));

    // 2. Run real `subgrid-ctl sync --state ...` -> succeeds with verified Ed25519 signature.
    let sync_ok = tokio::task::spawn_blocking({
        let ctl_bin = ctl_bin.clone();
        let state_path = state_path.clone();
        move || {
            Command::new(&ctl_bin)
                .args(["sync", "--state", state_path.to_str().unwrap()])
                .output()
                .expect("run subgrid-ctl sync")
        }
    })
    .await
    .unwrap();
    assert!(
        sync_ok.status.success(),
        "subgrid-ctl sync failed: {}",
        String::from_utf8_lossy(&sync_ok.stderr)
    );

    // 3. Run real `subgrid-ctl sync` with a WRONG pinned --hub-pubkey -> fails cleanly & leaves config.json untouched!
    let wrong_pubkey = HubSigningKey::generate().public_key_hex();
    let sync_bad = tokio::task::spawn_blocking({
        let ctl_bin = ctl_bin.clone();
        let state_path = state_path.clone();
        move || {
            Command::new(&ctl_bin)
                .args([
                    "sync",
                    "--state",
                    state_path.to_str().unwrap(),
                    "--hub-pubkey",
                    &wrong_pubkey,
                ])
                .output()
                .expect("run subgrid-ctl sync with wrong key")
        }
    })
    .await
    .unwrap();
    assert!(!sync_bad.status.success());
    assert_eq!(fs::read(&cfg_path).unwrap(), enrolled_cfg_bytes);

    srv_handle.abort();
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn service_enrollment_review_and_handoff() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut h = setup_m3_harness();
    let path = std::env::temp_dir().join(format!("sg-{:016x}.sock", rand::random::<u64>()));
    let socket = tokio::net::UnixListener::bind(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    h.state.cfg.server.enrollment_socket = Some(path.to_string_lossy().into_owned());
    let app = build_router(h.state.clone());
    let worker = tokio::spawn(async move {
        let mut devices = vec![];
        let mut version = 0;
        while let Ok((conn, _)) = socket.accept().await {
            let mut conn = BufReader::new(conn);
            let mut line = String::new();
            conn.read_line(&mut line).await.unwrap();
            let r: Value = serde_json::from_str(&line).unwrap();
            let c = &r["change"];
            let response = match c["action"].as_str().unwrap() {
                "list" => json!({"ok":true,"inventory":{"revision":version.to_string(),"services":[
                    {"id":"a","label":"Alpha","ready":true},{"id":"b","label":"Beta","ready":true}
                ],"devices":devices}}),
                _ if c["revision"].as_str().and_then(|s| s.parse::<u32>().ok())
                    != Some(version) =>
                {
                    json!({"ok":false})
                }
                "issue" | "switch" => {
                    version += 1;
                    devices = vec![
                        json!({"id":"one","label":"demo","state":"active","target":c["target"],"ready":true}),
                    ];
                    json!({"ok":true,"ticket":"synthetic-ticket","expires":1760000300})
                }
                "revoke" => {
                    version += 1;
                    devices.clear();
                    json!({"ok":true})
                }
                _ => unreachable!(),
            };
            conn.write_all(format!("{response}\n").as_bytes())
                .await
                .unwrap();
        }
    });
    let (op, csrf) = login_as(&app, "onboarder", "synthetic-onboard-pass-1").await;
    let (viewer, _) = login_as(&app, "viewer", "synthetic-viewer-pass-1").await;
    let api = "/api/v1/service-enrollment";
    let get = async |user: &str, url: &str| {
        send_req(&app, Method::GET, url, Some(user), None, None, None).await
    };
    assert_eq!(get(&viewer, api).await.0, StatusCode::FORBIDDEN);
    assert!(
        get(&op, "/console/onboarding?tab=qr&lang=zh-CN")
            .await
            .2
            .contains("生成二维码")
    );
    let post = async |url: &str, body: Value| {
        send_req(
            &app,
            Method::POST,
            url,
            Some(&op),
            Some(&csrf),
            None,
            Some(body),
        )
        .await
    };
    let review = format!("{api}/review");
    let confirm = "/api/v1/reviews/confirm";
    for (version, (action, id, target)) in [
        ("issue", "", "a"),
        ("switch", "one", "b"),
        ("revoke", "one", "b"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut payload =
            json!({"action":action,"label":"demo","id":id,"target":target,"revision":"stale"});
        assert_eq!(post(&review, payload.clone()).await.0, StatusCode::CONFLICT);
        payload["revision"] = json!(version.to_string());
        let (status, _, body) = post(&review, payload).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if action == "switch" {
            assert!(body.contains("private access rules will be cleared"));
        }
        let token =
            json!({"review_token":serde_json::from_str::<Value>(&body).unwrap()["review_token"]});
        let (status, headers, response) = post(confirm, token.clone()).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert!(
            headers["cache-control"]
                .to_str()
                .unwrap()
                .contains("no-store")
        );
        assert_eq!(response.contains("<svg"), action == "issue");
        assert!(!response.contains("synthetic-ticket"));
        assert!(!post(confirm, token).await.0.is_success());
        let view: Value = serde_json::from_str(&get(&op, api).await.2).unwrap();
        if action == "revoke" {
            assert_eq!(view["devices"], json!([]));
        } else {
            assert_eq!(view["devices"][0]["target"], target);
        }
    }
    worker.abort();
    std::fs::remove_file(path).unwrap();
    assert_eq!(get(&op, api).await.0, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn application_pairing_scopes_admin_reviews_and_rejects_replay() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut h = setup_m3_harness();
    let mut workers = Vec::new();
    let mut paths = Vec::new();
    for name in ["orchard", "workshop"] {
        let path = std::env::temp_dir().join(format!("sg-{:016x}.sock", rand::random::<u64>()));
        let socket = tokio::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        h.state
            .cfg
            .server
            .applications
            .insert(name.into(), path.to_string_lossy().into_owned());
        paths.push(path);
        workers.push(tokio::spawn(async move {
            let mut nodes=vec![];
            let mut default=Value::Null;
            let mut revision=0;
            while let Ok((stream,_))=socket.accept().await {
                let mut conn=BufReader::new(stream);
                let mut line=String::new();
                conn.read_line(&mut line).await.unwrap();
                let request:Value=serde_json::from_str(&line).unwrap();
                assert_eq!(request["application"],name);
                assert_eq!(request["version"],2);
                let c=&request["change"];
                let mut response=match c["action"].as_str().unwrap(){
                    "list"=>json!({"ok":true,"inventory":{"revision":revision.to_string(),"services":nodes,"devices":[],"default_node":default}}),
                    "resolve" if name=="orchard" && c["code"]=="00001234" =>
                        json!({"ok":true,"request":"1122334455667788","fingerprint":"abcdef0123456789"}),
                    "resolve"=>json!({"ok":false}),
                    _ if c["revision"].as_str().and_then(|v| v.parse::<u32>().ok()) != Some(revision)=>json!({"ok":false}),
                    action=>{
                        assert!(c.get("code").is_none());
                        match action{
                            "pair"=>{assert_eq!(c["id"],"1122334455667788"); nodes.push(json!({"id":"n","label":"pump","ready":true}));},
                            "reject"=>assert_eq!(c["label"],"request-1122334455667788"),
                            "default"=>default=json!("n"),
                            "remove"=>{nodes.clear();default=Value::Null;},
                            _=>panic!(),
                        }
                        revision+=1;
                        json!({"ok":true})
                    }
                };
                response["application"]=json!(name);
                conn.write_all(format!("{response}\n").as_bytes()).await.unwrap();
            }
        }));
    }
    let app = build_router(h.state.clone());
    let admin = login_as(&app, "admin", "synthetic-admin-pass-1").await;
    let op = login_as(&app, "onboarder", "synthetic-onboard-pass-1").await;
    let get =
        async |url: &str| send_req(&app, Method::GET, url, Some(&admin.0), None, None, None).await;
    let post = async |user: &(String, String), url: &str, body: Value| {
        send_req(
            &app,
            Method::POST,
            url,
            Some(&user.0),
            Some(&user.1),
            None,
            Some(body),
        )
        .await
    };
    let review = "/api/v1/service-enrollment/review";
    let confirm = "/api/v1/reviews/confirm";
    let page = get("/console/applications?lang=zh-CN").await.2;
    assert!(page.contains("配对节点") && page.contains("workshop") && !page.contains(".sock"));
    let center = get("/console/onboarding?lang=zh-CN").await.2;
    for fragment in [
        "#provision-node",
        "#pair",
        "#issue",
        "tab=tokens",
        "/console/sublink",
    ] {
        assert!(center.contains(fragment));
    }
    assert!(page.contains("data-services") && page.contains("data-devices"));
    let (_, _, limited) = send_req(
        &app,
        Method::GET,
        "/console/onboarding?lang=en",
        Some(&op.0),
        None,
        None,
        None,
    )
    .await;
    assert!(limited.contains("#issue") && !limited.contains("#pair"));
    let mut pair = json!({"application":"orchard","action":"pair","code":"00001234","id":"","target":"","label":"pump","revision":"0"});
    assert_eq!(
        post(&op, review, pair.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    for invalid in ["workshop", "unknown", ""] {
        pair["application"] = json!(invalid);
        assert_eq!(
            post(&admin, review, pair.clone()).await.0,
            StatusCode::CONFLICT
        );
    }
    pair["application"] = json!("orchard");
    for (i, action) in ["pair", "default", "remove"].iter().enumerate() {
        let change = if i == 0 {
            pair.clone()
        } else {
            json!({"application":"orchard","action":action,"label":"pump","id":"n","target":"","revision":i.to_string()})
        };
        let (status, _, body) = post(&admin, review, change).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains("00001234"));
        if i == 0 {
            assert!(body.contains("abcdef0123456789"));
        }
        let token =
            json!({"review_token":serde_json::from_str::<Value>(&body).unwrap()["review_token"]});
        assert_eq!(post(&admin, confirm, token.clone()).await.0, StatusCode::OK);
        assert!(!post(&admin, confirm, token).await.0.is_success());
        for name in ["orchard", "workshop"] {
            let body = get(&format!("/api/v1/service-enrollment?application={name}"))
                .await
                .2;
            let view: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                view["services"].as_array().unwrap().len(),
                usize::from(name == "orchard" && i < 2)
            );
            assert_eq!(view["default_node"] == "n", name == "orchard" && i == 1);
        }
    }
    let reject = json!({"action":"reject","label":"","application":"orchard",
        "code":"00001234","id":"","target":"","revision":"3"});
    assert_eq!(
        post(&op, review, reject.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, body) = post(&admin, review, reject).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("abcdef0123456789") && !body.contains("00001234"));
    let token =
        json!({"review_token":serde_json::from_str::<Value>(&body).unwrap()["review_token"]});
    assert_eq!(post(&admin, confirm, token).await.0, StatusCode::OK);
    for task in workers {
        task.abort();
    }
    for path in paths {
        std::fs::remove_file(path).unwrap();
    }
}

#[tokio::test]
async fn gateway_lab_alias_review_is_scoped_and_reversible() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut h = setup_m3_harness();
    let mut providers = Vec::new();
    for name in ["orchard", "workshop"] {
        let path = std::env::temp_dir().join(format!("sg-{:016x}.sock", rand::random::<u64>()));
        let socket = tokio::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        h.state
            .cfg
            .server
            .applications
            .insert(name.into(), path.to_string_lossy().into_owned());
        let worker = tokio::spawn(async move {
            let mut revision = 0;
            let mut alias = json!("");
            while let Ok((stream, _)) = socket.accept().await {
                let mut conn = BufReader::new(stream);
                let mut line = String::new();
                conn.read_line(&mut line).await.unwrap();
                let r: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(r["application"], name);
                let c = &r["change"];
                let mut response = if c["action"] == "list" {
                    json!({"ok":true, "inventory":{
                        "revision":format!("{name}-{revision}"), "private_follows_device":true,
                        "services":[
                            {"id":"a","label":"north","ready":true,"lab":1,"alias":alias},
                            {"id":"b","label":"south","ready":true,"lab":3,"alias":"Annex"},
                            {"id":"c","label":"legacy","ready":false}
                        ],
                        "devices":[{"id":"d","label":"phone","target":"a","ready":true,
                            "state":"active","private_tcp":["10.0.8.2:8080"]}]
                    }})
                } else {
                    assert_eq!(name, "orchard");
                    assert_eq!(c["action"], "alias");
                    assert_eq!(c["id"], "a");
                    assert_eq!(c["label"], "north");
                    assert_eq!(c["target"], "");
                    if c["revision"] == format!("{name}-{revision}") {
                        alias = c["alias"].clone();
                        revision += 1;
                        json!({"ok":true})
                    } else {
                        json!({"ok":false})
                    }
                };
                response["application"] = json!(name);
                conn.write_all(format!("{response}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        providers.push((path, worker));
    }
    let app = build_router(h.state);
    let admin = login_as(&app, "admin", "synthetic-admin-pass-1").await;
    let op = login_as(&app, "onboarder", "synthetic-onboard-pass-1").await;
    let get = async |name: &str| {
        let api = format!("/api/v1/service-enrollment?application={name}");
        let (status, _, body) =
            send_req(&app, Method::GET, &api, Some(&op.0), None, None, None).await;
        assert_eq!(status, StatusCode::OK);
        let inventory: Value = serde_json::from_str(&body).unwrap();
        assert!(inventory["devices"][0].get("private_tcp").is_none());
        assert_eq!(inventory["devices"][0]["target"], "a");
        assert_eq!(inventory["private_follows_device"], true);
        assert_eq!(inventory["services"][0]["lab"], 1);
        inventory["services"][0]["alias"].clone()
    };
    let post = async |who: &(String, String), path: &str, body: Value| {
        send_req(
            &app,
            Method::POST,
            path,
            Some(&who.0),
            Some(&who.1),
            None,
            Some(body),
        )
        .await
    };
    let review = "/api/v1/service-enrollment/review";
    let confirm = "/api/v1/reviews/confirm";
    let edit = |alias: &str, r: u32| {
        json!({"application":"orchard","action":"alias",
        "id":"a","label":"north","target":"","alias":alias,"revision":format!("orchard-{r}")})
    };
    let change = edit("实验楼 A", 0);
    assert_eq!(
        post(&op, review, change.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    for invalid in [
        "a\n",
        "A  B",
        " B",
        "B ",
        "A\u{200b}",
        "A\u{202e}B",
        "A\u{a0}B",
        "Lab 3",
        "LAB3",
        "三号实验室",
        "12号实验室",
        &"测".repeat(49),
    ] {
        assert_eq!(
            post(&admin, review, edit(invalid, 0)).await.0,
            StatusCode::BAD_REQUEST,
            "{invalid:?}"
        );
    }
    for invalid in ["north", "SOUTH", "annex", ""] {
        assert_eq!(
            post(&admin, review, edit(invalid, 0)).await.0,
            StatusCode::CONFLICT
        );
    }
    for (field, value) in [
        ("application", "workshop"),
        ("application", ""),
        ("id", "b"),
        ("label", "south"),
        ("target", "b"),
    ] {
        let mut invalid = change.clone();
        invalid[field] = json!(value);
        assert_eq!(post(&admin, review, invalid).await.0, StatusCode::CONFLICT);
    }
    let mut unsupported = change.clone();
    unsupported["id"] = json!("c");
    unsupported["label"] = json!("legacy");
    assert_eq!(
        post(&admin, review, unsupported).await.0,
        StatusCode::CONFLICT
    );
    let stage = async |payload: Value| {
        let clearing = payload["alias"] == "";
        let (status, _, body) = post(&admin, review, payload).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if clearing {
            assert!(
                body.contains("Clear gateway display name") && body.contains("清除网关管理名称")
            );
        } else {
            assert!(body.contains("Set gateway display name") && body.contains("设置网关管理名称"));
        }
        let r: Value = serde_json::from_str(&body).unwrap();
        assert!(
            body.contains("Lab 1") && body.contains("一号实验室") && body.contains("north [a]")
        );
        json!({"review_token":r["review_token"]})
    };
    let stale = stage(edit("Old", 0)).await;
    let token = stage(change.clone()).await;
    assert_eq!(get("orchard").await, "");
    assert_eq!(post(&admin, confirm, token.clone()).await.0, StatusCode::OK);
    assert!(!post(&admin, confirm, token).await.0.is_success());
    assert_eq!(post(&admin, confirm, stale).await.0, StatusCode::CONFLICT);
    assert_eq!(post(&admin, review, change).await.0, StatusCode::CONFLICT);
    assert_eq!(get("orchard").await, "实验楼 A");
    assert_eq!(get("workshop").await, "");

    let switch = json!({"application":"orchard","action":"switch","label":"phone",
        "target":"b","id":"d","revision":"orchard-1"});
    let (status, _, body) = post(&op, review, switch).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(
        "Lab 1 / 一号实验室 · 实验楼 A · north [a] → Lab 3 / 三号实验室 · Annex · south [b]"
    ));
    assert!(body.contains("内网白名单保持不变") && !body.contains("10.0.8.2"));
    let clear = stage(edit("", 1)).await;
    assert_eq!(post(&admin, confirm, clear).await.0, StatusCode::OK);
    assert_eq!(get("orchard").await, "");
    for (path, worker) in providers {
        worker.abort();
        std::fs::remove_file(path).unwrap();
    }
}

#[tokio::test]
async fn gateway_lab_inventory_rejects_ambiguous_mappings_and_recovers() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut h = setup_m3_harness();
    let path = std::env::temp_dir().join(format!("sg-{:016x}.sock", rand::random::<u64>()));
    let socket = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    h.state
        .cfg
        .server
        .applications
        .insert("orchard".into(), path.to_string_lossy().into_owned());
    let app = build_router(h.state);
    let (op, _) = login_as(&app, "onboarder", "synthetic-onboard-pass-1").await;
    let cases = [
        (0, "West"),
        (129, "West"),
        (1, "West"),
        (2, "EAST"),
        (2, "West"),
    ];
    let worker = tokio::spawn(async move {
        for (lab, alias) in cases {
            let (stream, _) = socket.accept().await.unwrap();
            let mut conn = BufReader::new(stream);
            let mut line = String::new();
            conn.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["change"]["action"], "list");
            let reply = json!({"ok":true,"application":"orchard","inventory":{
            "revision":"r1","devices":[],"services":[
                {"id":"a","label":"alpha","ready":true,"lab":1,"alias":"East"},
                {"id":"b","label":"beta","ready":false,"lab":lab,"alias":alias}
            ]}});
            conn.write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
        }
    });
    for index in 0..cases.len() {
        let (status, _, _) = send_req(
            &app,
            Method::GET,
            "/api/v1/service-enrollment?application=orchard",
            Some(&op),
            None,
            None,
            None,
        )
        .await;
        let expected = if index + 1 == cases.len() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        assert_eq!(status, expected);
    }
    worker.await.unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn bandwidth_socket_must_be_a_dedicated_absolute_path() {
    let mut cfg = AppConfig::builtin_default();
    assert!(cfg.validate().is_ok());
    cfg.server.bandwidth_socket = Some("/run/demo/bandwidth.sock".into());
    assert!(cfg.validate().is_err());
    cfg.server
        .applications
        .insert("orchard".into(), "/run/demo/app.sock".into());
    assert!(cfg.validate().is_ok());
    for invalid in ["", "relative.sock", "/run/demo/app.sock"] {
        cfg.server.bandwidth_socket = Some(invalid.into());
        assert!(cfg.validate().is_err());
    }
}

#[tokio::test]
async fn gateway_bandwidth_review_is_scoped_and_reversible() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    fn serve(
        mut handle: impl FnMut(Value) -> Value + Send + 'static,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let path = std::env::temp_dir().join(format!("sg-{:016x}.sock", rand::random::<u64>()));
        let socket = tokio::net::UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let worker = tokio::spawn(async move {
            while let Ok((stream, _)) = socket.accept().await {
                let mut conn = BufReader::new(stream);
                let mut line = String::new();
                conn.read_line(&mut line).await.unwrap();
                let response = handle(serde_json::from_str(&line).unwrap());
                conn.write_all(format!("{response}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });
        (path.to_string_lossy().into_owned(), worker)
    }
    let inventory = Arc::new(Mutex::new(json!({
        "revision":"inventory1", "devices":[], "bandwidth_unavailable":true,
        "services":[
            {"id":"a","label":"north","ready":true,"lab":3,"alias":"Annex"},
            {"id":"b","label":"west","ready":true,"lab":2,"bandwidth":{"applied":true}},
            {"id":"c","label":"legacy","ready":true}
        ]
    })));
    let view = inventory.clone();
    let (provider, provider_task) = serve(move |r| {
        assert_eq!(r["change"]["action"], "list");
        json!({"ok":true,"application":"orchard","inventory":*view.lock().unwrap()})
    });
    let rates = Arc::new(Mutex::new(json!({
        "download_kbps":0,"upload_kbps":0,"revision":"limits0","applied":true
    })));
    let current = rates.clone();
    let mut seq = 0;
    let (helper, helper_task) = serve(move |r| {
        assert_eq!(r["application"], "orchard");
        let mut state = current.lock().unwrap();
        if r["action"] == "list" {
            assert_eq!(r, json!({"action":"list","application":"orchard"}));
            return json!({"ok":true,"application":"orchard","services":{"a":*state,"c":*state}});
        }
        assert_eq!(r["action"], "set");
        assert_eq!(r["id"], "a");
        assert_eq!(r["revision"], state["revision"]);
        assert_eq!(r.as_object().unwrap().len(), 6);
        if r["download_kbps"] == 7998 {
            // Echoing the previous revision does not acknowledge this write.
            return json!({"ok":true,"application":"orchard","id":"a","bandwidth":{
                "revision":r["revision"],"download_kbps":7998,"upload_kbps":2000,"applied":true
            }});
        }
        if r["download_kbps"] == 7999 {
            // A failed kernel update leaves the committed state intact.
            return json!({"ok":false,"error":"apply_failed"});
        }
        seq += 1;
        *state = json!({
            "download_kbps":r["download_kbps"],"upload_kbps":r["upload_kbps"],
            "revision":format!("limits{seq}"),"applied":true
        });
        json!({"ok":true,"application":"orchard","id":"a","bandwidth":*state})
    });

    let mut h = setup_m3_harness();
    h.state
        .cfg
        .server
        .applications
        .insert("orchard".into(), provider.clone());
    h.state.cfg.server.bandwidth_socket = Some(helper.clone());
    let app = build_router(h.state.clone());
    let admin = login_as(&app, "admin", "synthetic-admin-pass-1").await;
    let op = login_as(&app, "onboarder", "synthetic-onboard-pass-1").await;
    let api = "/api/v1/service-enrollment?application=orchard";
    let review = "/api/v1/service-enrollment/review";
    let confirm = "/api/v1/reviews/confirm";
    let list = async || {
        let (status, _, body) =
            send_req(&app, Method::GET, api, Some(&op.0), None, None, None).await;
        assert_eq!(status, StatusCode::OK);
        let data: Value = serde_json::from_str(&body).unwrap();
        assert!(data["services"][1].get("bandwidth").is_none());
        assert!(data["services"][2].get("bandwidth").is_none());
        data
    };
    let post = async |who: &(String, String), path: &str, change: Value| {
        send_req(
            &app,
            Method::POST,
            path,
            Some(&who.0),
            Some(&who.1),
            None,
            Some(change),
        )
        .await
    };
    let edit = |down, up, revision: &str| {
        json!({"action":"bandwidth","application":"orchard","id":"a","label":"north","target":"",
               "revision":"inventory1","bandwidth":{"download_kbps":down,"upload_kbps":up,"revision":revision}})
    };
    let stage = async |change: Value| {
        let (code, _, body) = post(&admin, review, change).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert!(body.contains("Lab 3 / 三号实验室 · Annex · north [a]"));
        assert!(
            body.contains("Shared bandwidth for all devices") && body.contains("所有设备共享带宽")
        );
        let value: Value = serde_json::from_str(&body).unwrap();
        json!({"review_token":value["review_token"]})
    };
    let initial = list().await;
    assert!(initial.get("bandwidth_unavailable").is_none());
    assert_eq!(initial["services"][0]["bandwidth"], *rates.lock().unwrap());
    let change = edit(8000, 2000, "limits0");
    assert_eq!(
        post(&op, review, change.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_req(
            &app,
            Method::POST,
            review,
            Some(&admin.0),
            None,
            None,
            Some(change.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    for invalid in [
        edit(63, 0, "limits0"),
        edit(0, 1_000_001, "limits0"),
        edit(64, 64, ""),
    ] {
        assert_eq!(
            post(&admin, review, invalid).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    for invalid in [edit(0, 0, "limits0"), edit(8000, 0, "stale")] {
        assert_eq!(post(&admin, review, invalid).await.0, StatusCode::CONFLICT);
    }
    for (field, value) in [
        ("application", "workshop"),
        ("target", "a"),
        ("revision", "stale"),
        ("label", "west"),
    ] {
        let mut invalid = change.clone();
        invalid[field] = json!(value);
        assert_eq!(post(&admin, review, invalid).await.0, StatusCode::CONFLICT);
    }
    let mut unsupported = change.clone();
    unsupported["id"] = json!("b");
    unsupported["label"] = json!("west");
    assert_eq!(
        post(&admin, review, unsupported).await.0,
        StatusCode::CONFLICT
    );

    for (field, mut changed) in [("lab", json!(1)), ("alias", json!("East"))] {
        let token = stage(change.clone()).await;
        std::mem::swap(
            &mut changed,
            &mut inventory.lock().unwrap()["services"][0][field],
        );
        assert_eq!(post(&admin, confirm, token).await.0, StatusCode::CONFLICT);
        inventory.lock().unwrap()["services"][0][field] = changed;
    }
    let stale_provider = stage(change.clone()).await;
    inventory.lock().unwrap()["revision"] = json!("inventory2");
    assert_eq!(
        post(&admin, confirm, stale_provider).await.0,
        StatusCode::CONFLICT
    );
    inventory.lock().unwrap()["revision"] = json!("inventory1");

    for down in [7998, 7999] {
        let failed = stage(edit(down, 2000, "limits0")).await;
        assert_eq!(
            post(&admin, confirm, failed).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(list().await, initial);
    }
    let stale = stage(change.clone()).await;
    let token = stage(change).await;
    assert_eq!(post(&admin, confirm, token.clone()).await.0, StatusCode::OK);
    assert!(!post(&admin, confirm, token).await.0.is_success());
    assert_eq!(post(&admin, confirm, stale).await.0, StatusCode::CONFLICT);
    assert_eq!(
        list().await["services"][0]["bandwidth"],
        json!({"download_kbps":8000,"upload_kbps":2000,"revision":"limits1","applied":true})
    );
    rates.lock().unwrap()["applied"] = json!(false);
    let repair = stage(edit(8000, 2000, "limits1")).await;
    assert_eq!(post(&admin, confirm, repair).await.0, StatusCode::OK);
    assert_eq!(list().await["services"][0]["bandwidth"]["applied"], true);

    // A missing or insecure helper cannot disable enrollment or mimic unlimited rates.
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o666)).unwrap();
    let offline = list().await;
    assert_eq!(offline["bandwidth_unavailable"], true);
    assert!(offline["services"][0].get("bandwidth").is_none());
    assert_eq!(
        post(&admin, review, edit(0, 0, "limits2")).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o600)).unwrap();
    let clear = stage(edit(0, 0, "limits2")).await;
    assert_eq!(post(&admin, confirm, clear).await.0, StatusCode::OK);
    assert_eq!(
        list().await["services"][0]["bandwidth"],
        json!({"download_kbps":0,"upload_kbps":0,"revision":"limits3","applied":true})
    );
    let events = h
        .state
        .store
        .lock()
        .unwrap()
        .list_audit_events(20, Some("enrollment.bandwidth"))
        .unwrap();
    assert!(
        events.iter().any(|e| e.outcome == "ok"
            && e.detail.contains("8 Mbps")
            && e.detail.contains("2 Mbps"))
    );
    assert!(events.iter().any(|e| e.outcome == "failed"));
    provider_task.abort();
    helper_task.abort();
    fs::remove_file(provider).unwrap();
    fs::remove_file(helper).unwrap();
}

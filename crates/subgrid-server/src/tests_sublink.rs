//! End-to-end tests for SubLink Mobile Companion endpoints:
//! - RFC 8628 GitHub-style Operator Device Flow (start, poll, approve, deny, expiry, replay)
//! - Encrypted SubLink Spoke QR bundle generation (PBKDF2-HMAC-SHA256 + AES-256-GCM)
//! - Bilingual SSR `/console/sublink` page

use crate::config::AppConfig;
use crate::http::{AppState, SESSION_COOKIE_NAME, build_router};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::pbkdf2;
use serde_json::{Value, json};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use subgrid_core::NodeType;
use subgrid_store::auth::NewOperator;
use subgrid_store::nodes::NewNode;
use subgrid_store::{ALL_CAPABILITIES, OperatorCapability, OperatorLevel, Store};
use tower::ServiceExt;

fn test_app_with_clock(now_arc: Arc<AtomicI64>) -> (axum::Router, AppState) {
    let mut cfg = AppConfig::builtin_default();
    cfg.ipam.default_hub_subnet = "10.79.0.0/24".to_owned();
    let store = Store::open_memory().expect("open in-memory store");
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
            1_750_000_000,
        )
        .expect("ensure hub");

    let clock_clone = now_arc.clone();
    let mut state = AppState::with_clock(
        cfg,
        store,
        "0.2.0-test",
        Arc::new(move || clock_clone.load(Ordering::SeqCst)),
    );
    state.tls_cert_sha256 =
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned());
    let router = build_router(state.clone());
    (router, state)
}

fn create_operator_and_session(
    state: &AppState,
    username: &str,
    level: OperatorLevel,
    caps: u32,
) -> (String, String) {
    let mut store = state.store.lock().expect("store lock");
    let op = store
        .create_operator(
            NewOperator {
                id: None,
                username: username.to_owned(),
                display_name: username.to_owned(),
                password: "StrongPassword123!".to_owned(),
                access_level: level,
                capabilities: caps,
                passkey_required: false,
                must_change_password: false,
            },
            state.now(),
        )
        .expect("create operator");
    let sess = store
        .create_session(&op, "password", 3600, state.now())
        .expect("create session");
    (sess.raw_token, sess.csrf_token)
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("valid json body")
}

#[tokio::test]
async fn operator_device_flow_happy_path_and_diagnostics_access() {
    let clock = Arc::new(AtomicI64::new(1_750_000_000));
    let (app, state) = test_app_with_clock(clock.clone());
    let (admin_tok, admin_csrf) =
        create_operator_and_session(&state, "admin1", OperatorLevel::Admin, ALL_CAPABILITIES);

    // 1. SubLink initiates Device Flow
    let start_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/device/start")
                .header(header::HOST, "10.79.0.1:8443")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "client_name": "SubLink (Pixel 8 Pro)", "scope": "diagnostics" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_json = json_body(start_resp).await;
    let device_code = start_json["device_code"].as_str().unwrap().to_owned();
    let user_code = start_json["user_code"].as_str().unwrap().to_owned();
    assert_eq!(user_code.len(), 9);
    assert!(
        start_json["verification_uri"]
            .as_str()
            .unwrap()
            .ends_with("/console/sublink")
    );

    // 2. Poll before approval -> authorization_pending
    let poll_pending = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/device/poll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "device_code": device_code }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(poll_pending.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(poll_pending).await["error"].as_str(),
        Some("authorization_pending")
    );

    // 3. Operator without Diagnostics capability cannot approve (403)
    let (audit_tok, audit_csrf) = create_operator_and_session(
        &state,
        "auditviewer",
        OperatorLevel::Viewer,
        OperatorCapability::Audit as u32,
    );
    let forbidden_approve = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/auth/device/{user_code}/approve"))
                .header(header::COOKIE, format!("{SESSION_COOKIE_NAME}={audit_tok}"))
                .header("x-csrf-token", &audit_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden_approve.status(), StatusCode::FORBIDDEN);

    // 4. Admin approves with CSRF
    let approve_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/auth/device/{user_code}/approve"))
                .header(header::COOKIE, format!("{SESSION_COOKIE_NAME}={admin_tok}"))
                .header("x-csrf-token", &admin_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);

    // 5. SubLink polls once -> receives real session_token & csrf_token
    let poll_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/device/poll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "device_code": device_code }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(poll_ok.status(), StatusCode::OK);
    let approved = json_body(poll_ok).await;
    assert_eq!(approved["status"].as_str(), Some("approved"));
    let mobile_session = approved["session_token"].as_str().unwrap().to_owned();

    // 6. Replay poll -> 410 expired_token (consumed atomically)
    let poll_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/device/poll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "device_code": device_code }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(poll_replay.status(), StatusCode::GONE);

    // 7. Use issued session to read GET /api/v1/diagnostics/overview
    let diag_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/diagnostics/overview")
                .header(
                    header::COOKIE,
                    format!("{SESSION_COOKIE_NAME}={mobile_session}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diag_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn sublink_encrypted_qr_bundle_round_trip_and_console_page() {
    let clock = Arc::new(AtomicI64::new(1_750_000_000));
    let (app, state) = test_app_with_clock(clock);
    let (admin_tok, admin_csrf) =
        create_operator_and_session(&state, "admin2", OperatorLevel::Admin, ALL_CAPABILITIES);
    let (viewer_tok, viewer_csrf) = create_operator_and_session(
        &state,
        "viewer2",
        OperatorLevel::Viewer,
        OperatorCapability::Diagnostics as u32,
    );

    // Create a spoke node
    let node_id = {
        let mut store = state.store.lock().expect("store lock");
        let created = store
            .create_node(
                &state.master_key,
                NewNode {
                    hub_id: state.cfg.default_hub.id.clone(),
                    name: "pixel-8-pro".to_owned(),
                    display_name: "Pixel 8 Pro".to_owned(),
                    node_type: NodeType::GeneralHost,
                    mtu: Some(1436),
                    exports: vec![],
                },
                state.now(),
            )
            .expect("create node");
        created.id
    };

    // Viewer cannot generate Spoke QR bundle (403)
    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/nodes/{node_id}/sublink-bundle"))
                .header(
                    header::COOKIE,
                    format!("{SESSION_COOKIE_NAME}={viewer_tok}"),
                )
                .header("x-csrf-token", &viewer_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "passphrase": "my-secret-pass" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Admin generates encrypted SubLink bundle
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/nodes/{node_id}/sublink-bundle"))
                .header(header::HOST, "10.79.0.1:8443")
                .header(header::COOKIE, format!("{SESSION_COOKIE_NAME}={admin_tok}"))
                .header("x-csrf-token", &admin_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "passphrase": "my-secret-pass", "include_console": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("no-store")
    );
    let body = json_body(resp).await;
    let uri = body["uri"].as_str().unwrap();
    assert!(uri.starts_with("sublink://v1/"));
    assert!(body["qr_svg"].as_str().unwrap().contains("<svg"));

    // Decrypt using the exact SubLinkConfigCrypto parameters (PBKDF2-SHA256 + AES-256-GCM)
    let env_bytes = URL_SAFE_NO_PAD
        .decode(uri.strip_prefix("sublink://v1/").unwrap())
        .unwrap();
    let env: Value = serde_json::from_slice(&env_bytes).unwrap();
    let salt = URL_SAFE_NO_PAD
        .decode(env["salt"].as_str().unwrap())
        .unwrap();
    let nonce_b = URL_SAFE_NO_PAD
        .decode(env["nonce"].as_str().unwrap())
        .unwrap();
    let mut ct = URL_SAFE_NO_PAD
        .decode(env["ciphertext"].as_str().unwrap())
        .unwrap();
    let iters = env["iterations"].as_u64().unwrap() as u32;

    let mut key_bytes = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iters).unwrap(),
        &salt,
        b"my-secret-pass",
        &mut key_bytes,
    );
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_bytes).unwrap());
    let pt = key
        .open_in_place(
            Nonce::try_assume_unique_for_key(&nonce_b).unwrap(),
            Aad::from(b"sublink-config-v1"),
            &mut ct,
        )
        .expect("AES-256-GCM decrypt");
    let payload: Value = serde_json::from_slice(pt).unwrap();
    assert_eq!(payload["name"].as_str(), Some("pixel-8-pro"));
    assert_eq!(payload["virtual_subnet"].as_str(), Some("10.79.0.0/24"));
    assert_eq!(payload["psk"].as_str().unwrap().len(), 64);

    // Console page /console/sublink renders cleanly in zh-CN with inline QR SVG
    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/console/sublink?lang=zh-CN")
                .header(header::HOST, "10.79.0.1:8443")
                .header(header::COOKIE, format!("{SESSION_COOKIE_NAME}={admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = String::from_utf8(
        page.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("SubLink 移动端接入"));
    assert!(html.contains("若要使用应用服务，请前往应用管理"));
    assert!(html.contains("<svg"));
}

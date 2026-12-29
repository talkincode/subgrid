//! End-to-end tests for Subgrid M2 covering all 5 mandatory acceptance dimensions:
//! 1. Node CRUD (rename/retype preserving /32 IP & encrypted PSK), lan_groups, RBAC, CSRF, two-step review
//! 2. Atomic Hub config.json compile -> --check -> swap -> supervised restart -> status --json verify -> automatic rollback
//! 3. One-time offline onboarding bundles (RouterOS .rsc + JSON), single-use consume, replay & expiry rejection

use crate::config::AppConfig;
use crate::http::{AppState, SESSION_COOKIE_NAME, build_router};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use subgrid_core::crypto::{MasterKey, decrypt_psk};
use subgrid_store::auth::NewOperator;
use subgrid_store::{ALL_CAPABILITIES, OperatorCapability, OperatorLevel, Store};
use tower::ServiceExt;

struct TestHarness {
    app: axum::Router,
    state: AppState,
    clock: Arc<AtomicI64>,
}

fn setup_m2_harness(cfg_override: Option<AppConfig>) -> TestHarness {
    let clock = Arc::new(AtomicI64::new(1_760_000_000));
    let clock_clone = clock.clone();
    let cfg = cfg_override.unwrap_or_else(AppConfig::builtin_default);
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
                    | (OperatorCapability::Onboarding as u32)
                    | (OperatorCapability::NodeProfile as u32),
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
        signing_key: subgrid_core::signing::HubSigningKey::generate(),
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

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, format!("{SESSION_COOKIE_NAME}={c}"));
    }
    if let Some(t) = csrf {
        builder = builder.header("x-csrf-token", t);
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
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn login(app: &axum::Router, username: &str, password: &str) -> (String, String) {
    let (status, headers, body) = send(
        app,
        Method::POST,
        "/api/v1/auth/login",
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
async fn e2e_m2_node_crud_lan_groups_rbac_csrf_and_review() {
    let h = setup_m2_harness(None);
    let (admin_tok, admin_csrf) = login(&h.app, "admin", "synthetic-admin-pass-1").await;
    let (op_tok, op_csrf) = login(&h.app, "onboarder", "synthetic-onboard-pass-1").await;
    let (viewer_tok, viewer_csrf) = login(&h.app, "viewer", "synthetic-viewer-pass-1").await;

    // 1. CSRF rejected on mutating node creation.
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&admin_tok),
        None,
        Some(json!({"name": "n-no-csrf", "display_name": "No CSRF", "node_type": "general_host"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. RBAC: Viewer denied write, allowed read & bilingual SSR console.
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&viewer_tok),
        Some(&viewer_csrf),
        Some(json!({"name": "viewer-node", "display_name": "Viewer Node", "node_type": "general_host"})),
    ).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, html_en) = send(
        &h.app,
        Method::GET,
        "/console/nodes?lang=en",
        Some(&viewer_tok),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(html_en.contains("Managed Nodes"));
    let (st, _, html_zh) = send(
        &h.app,
        Method::GET,
        "/console/nodes?lang=zh-CN",
        Some(&viewer_tok),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(html_zh.contains("受管节点"));

    // 3. RBAC: Operator without Routing denied node with exports.
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&op_tok),
        Some(&op_csrf),
        Some(json!({"name": "op-routed", "display_name": "Op Routed", "node_type": "network_device", "exports": ["192.168.10.0/24"]})),
    ).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. Admin creates two network_device nodes with valid RFC 1918 exports.
    let (st, _, b1) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({"name": "bj-gw", "display_name": "Beijing GW", "node_type": "network_device", "mtu": 1428, "exports": ["192.168.10.0/24"]})),
    ).await;
    assert_eq!(st, StatusCode::CREATED, "create n1 failed: {b1}");
    let n1: Value = serde_json::from_str(&b1).unwrap();
    let n1_id = n1["node"]["id"].as_str().unwrap().to_owned();
    assert_eq!(n1["node"]["peer_id"], 3);
    assert_eq!(n1["node"]["overlay_ip"], "10.70.0.3/32");

    let (st, _, b2) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({"name": "sh-gw", "display_name": "Shanghai GW", "node_type": "network_device", "exports": ["192.168.20.0/24"]})),
    ).await;
    assert_eq!(st, StatusCode::CREATED, "create n2 failed: {b2}");
    let n2: Value = serde_json::from_str(&b2).unwrap();
    let n2_id = n2["node"]["id"].as_str().unwrap().to_owned();
    assert_eq!(n2["node"]["peer_id"], 4);
    assert_eq!(n2["node"]["overlay_ip"], "10.70.0.4/32");

    let (psk_blob_before, psk_plain_before) = {
        let store = h.state.store.lock().unwrap();
        let nws = store.get_node_with_secret(&n1_id).unwrap();
        let psk = decrypt_psk(
            &h.state.master_key,
            &nws.node.hub_id,
            nws.node.peer_id,
            nws.node.psk_version,
            &nws.psk_ciphertext,
        )
        .unwrap();
        (nws.psk_ciphertext, psk)
    };

    for (session, writable) in [(&admin_tok, true), (&viewer_tok, false)] {
        let (status, _, page) = send(
            &h.app,
            Method::GET,
            "/console/nodes?lang=zh-CN&q=gw&kind=network_device",
            Some(session),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains(&format!(r#"data-node-id="{n1_id}""#)));
        assert!(page.contains("网络设备"));
        for marker in [
            "data-create-node-form",
            "data-issue-bundle",
            "data-delete-node",
        ] {
            assert_eq!(page.contains(marker), writable, "{marker}");
        }
    }

    // 5. Failure paths: reject CGNAT, overlapping CIDR, non-canonical CIDR, reserved name.
    for bad in [
        json!({"name": "bad-cgnat", "display_name": "Bad", "node_type": "network_device", "exports": ["100.64.1.0/24"]}),
        json!({"name": "bad-overlap", "display_name": "Bad", "node_type": "network_device", "exports": ["192.168.10.128/25"]}),
        json!({"name": "bad-noncanon", "display_name": "Bad", "node_type": "network_device", "exports": ["192.168.30.1/24"]}),
        json!({"name": "hub", "display_name": "Bad", "node_type": "general_host"}),
    ] {
        let (st, _, _) = send(
            &h.app,
            Method::POST,
            "/api/v1/nodes",
            Some(&admin_tok),
            Some(&admin_csrf),
            Some(bad),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    // 6. Rename via PATCH & Retype via Two-Step Review MUST preserve IP & encrypted PSK.
    let (st, _, upd_body) = send(
        &h.app,
        Method::PATCH,
        &format!("/api/v1/nodes/{n1_id}"),
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({ "name": "bj-edge-gw", "display_name": "Beijing Edge GW" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "rename failed: {upd_body}");
    let upd: Value = serde_json::from_str(&upd_body).unwrap();
    assert_eq!(upd["node"]["name"], "bj-edge-gw");
    assert_eq!(upd["node"]["overlay_ip"], "10.70.0.3/32");

    let (st, _, rev_body) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes/review",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(
            json!({"kind": "node_retype", "node_id": n1_id, "node_type": "edge_node", "mtu": 1380}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "retype review failed: {rev_body}");
    let rev_tok = serde_json::from_str::<Value>(&rev_body).unwrap()["review_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, conf_body) = send(
        &h.app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({ "review_token": rev_tok })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "retype confirm failed: {conf_body}");
    let conf: Value = serde_json::from_str(&conf_body).unwrap();
    assert_eq!(conf["node"]["node_type"], "edge_node");
    assert_eq!(conf["node"]["peer_id"], 3);
    assert_eq!(conf["node"]["overlay_ip"], "10.70.0.3/32");

    let (psk_blob_after, psk_plain_after) = {
        let store = h.state.store.lock().unwrap();
        let nws = store.get_node_with_secret(&n1_id).unwrap();
        let psk = decrypt_psk(
            &h.state.master_key,
            &nws.node.hub_id,
            nws.node.peer_id,
            nws.node.psk_version,
            &nws.psk_ciphertext,
        )
        .unwrap();
        (nws.psk_ciphertext, psk)
    };
    assert_eq!(psk_blob_after, psk_blob_before);
    assert_eq!(psk_plain_after, psk_plain_before);

    // 7. LAN Group CRUD + reload status preview (no PSKs leaked).
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/lan-groups",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({ "name": "too-small", "member_node_ids": [n1_id] })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, g_body) = send(
        &h.app,
        Method::POST,
        "/api/v1/lan-groups",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({ "name": "office-mesh", "member_node_ids": [n1_id, n2_id] })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create lan_group failed: {g_body}");

    let (st, _, status_body) = send(
        &h.app,
        Method::GET,
        "/api/v1/hub/reload/status",
        Some(&viewer_tok),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!status_body.contains(&psk_plain_before));
    let status_val: Value = serde_json::from_str(&status_body).unwrap();
    assert_eq!(status_val["candidate"]["hub_role"], "routed_hub");
    assert_eq!(status_val["candidate"]["peer_count"], 2);

    // 8. Delete node 2 via two-step review -> IP quarantined -> next node gets peer_id=5.
    let (st, _, del_rev) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes/review",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({ "kind": "node_delete", "node_id": n2_id })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let del_tok = serde_json::from_str::<Value>(&del_rev).unwrap()["review_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({ "review_token": del_tok })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, b3) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({"name": "gz-host", "display_name": "Guangzhou Host", "node_type": "general_host"})),
    ).await;
    assert_eq!(st, StatusCode::CREATED);
    let n3: Value = serde_json::from_str(&b3).unwrap();
    assert_eq!(n3["node"]["peer_id"], 5);
    assert_eq!(n3["node"]["overlay_ip"], "10.70.0.5/32");
}

#[tokio::test]
async fn e2e_m2_atomic_hub_reload_check_swap_uds_and_rollback() {
    let dir = std::env::temp_dir().join(format!("sg-m2-{:08x}", rand::random::<u32>()));
    fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("config.json");
    let uds_path = dir.join("s.sock");
    let check_bin = dir.join("fake-subnetrad.sh");
    let check_mode_file = dir.join("check-mode");
    fs::write(&check_mode_file, "ok").unwrap();

    // Real executable validator script supporting --check --config <path>.
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" != \"--check\" ] || [ \"$2\" != \"--config\" ] || [ ! -f \"$3\" ]; then echo 'bad args' >&2; exit 2; fi\nMODE=$(cat '{}')\nif [ \"$MODE\" != \"ok\" ]; then echo 'synthetic check rejection' >&2; exit 1; fi\nexit 0\n",
        check_mode_file.display()
    );
    fs::write(&check_bin, script).unwrap();
    fs::set_permissions(&check_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let helper = crate::support::supervisor(&uds_path, &config_path);
    let reload_count = || {
        fs::read_to_string(uds_path.with_extension("sock.log"))
            .unwrap()
            .lines()
            .count()
    };
    let mut cfg = AppConfig::builtin_default();
    cfg.default_hub.config_path = config_path.to_string_lossy().into_owned();
    cfg.default_hub.uds_socket = uds_path.to_string_lossy().into_owned();
    cfg.default_hub.supervisor = helper.to_string_lossy().into_owned();
    cfg.default_hub.subnetrad_bin = check_bin.to_string_lossy().into_owned();

    let h = setup_m2_harness(Some(cfg));
    let (admin_tok, admin_csrf) = login(&h.app, "admin", "synthetic-admin-pass-1").await;
    let (viewer_tok, viewer_csrf) = login(&h.app, "viewer", "synthetic-viewer-pass-1").await;

    // Role check: viewer cannot trigger hub reload.
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/hub/reload",
        Some(&viewer_tok),
        Some(&viewer_csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Provision 2 nodes + lan_group.
    let (_, _, b1) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({"name": "site-a", "display_name": "Site A", "node_type": "network_device", "exports": ["192.168.10.0/24"]})),
    ).await;
    let id1 = serde_json::from_str::<Value>(&b1).unwrap()["node"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, _, b2) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({"name": "site-b", "display_name": "Site B", "node_type": "network_device", "exports": ["192.168.20.0/24"]})),
    ).await;
    let id2 = serde_json::from_str::<Value>(&b2).unwrap()["node"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/lan-groups",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({"name": "sites", "member_node_ids": [id1, id2]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    for (token, writable) in [(&admin_tok, true), (&viewer_tok, false)] {
        let (status, _, workspace) = send(
            &h.app,
            Method::GET,
            "/console/?lang=en",
            Some(token),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(workspace.contains("data-workbench") && workspace.contains("sg-shortcuts"));
        let (status, _, page) = send(
            &h.app,
            Method::GET,
            "/console/hub?lang=zh-CN",
            Some(token),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains("data-diff-preview=\"true\""));
        assert_eq!(page.contains("data-hub-reload-btn"), writable);
    }

    // 1. Happy path via two-step review.
    let (st, _, rev_body) = send(
        &h.app,
        Method::POST,
        "/api/v1/hub/reload/review",
        Some(&admin_tok),
        Some(&admin_csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let review: Value = serde_json::from_str(&rev_body).unwrap();
    assert_eq!(review["preview"]["after"], 2);
    assert_eq!(review["preview"]["changes"][0]["kind"], "add");
    assert!(!rev_body.contains("psk") && !rev_body.contains("binding"));
    let rev_tok = review["review_token"].as_str().unwrap().to_owned();

    let (st, _, reload_body) = send(
        &h.app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({ "review_token": rev_tok })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "happy reload failed: {reload_body}");
    let reload_val: Value = serde_json::from_str(&reload_body).unwrap();
    assert_eq!(reload_val["reload"]["revision"], 2);
    assert_eq!(reload_val["reload"]["hub_role"], "routed_hub");
    assert_eq!(reload_val["reload"]["peer_count"], 2);

    let known_good_bytes = fs::read(&config_path).unwrap();
    let mode = fs::metadata(&config_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "live config.json must be mode 0600");
    let known_good_json: Value = serde_json::from_slice(&known_good_bytes).unwrap();
    assert_eq!(known_good_json["role"], "routed_hub");
    assert_eq!(known_good_json["lan_groups"], json!([[3, 4]]));

    // The review must not follow changes to either the installed file or the candidate.
    let stage = || {
        send(
            &h.app,
            Method::POST,
            "/api/v1/hub/reload/review",
            Some(&admin_tok),
            Some(&admin_csrf),
            None,
        )
    };
    let confirm = |review: Value| {
        send(
            &h.app,
            Method::POST,
            "/api/v1/reviews/confirm",
            Some(&admin_tok),
            Some(&admin_csrf),
            Some(json!({"review_token":review["review_token"]})),
        )
    };
    let baseline = reload_count();
    let (_, _, body) = stage().await;
    let unmanaged_key = subgrid_core::crypto::generate_psk_hex();
    let mut drift = known_good_json.clone();
    drift["peers"][0]["name"] = json!("old-name");
    drift["peers"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":90,"name":"outside","psk":unmanaged_key}));
    fs::write(&config_path, serde_json::to_vec(&drift).unwrap()).unwrap();
    let (status, _, error) = confirm(serde_json::from_str(&body).unwrap()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(error.contains("stale_review"));
    let (status, _, body) = send(
        &h.app,
        Method::GET,
        "/api/v1/hub/reload/status?compact=true",
        Some(&viewer_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains(&unmanaged_key) && !body.contains("psk") && !body.contains("snapshots"));
    let compact: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(compact["last_status"], "applied");
    assert_eq!(compact["preview"]["changes"][0]["kind"], "update");
    assert_eq!(compact["preview"]["changes"][1]["kind"], "remove");
    fs::write(&config_path, &known_good_bytes).unwrap();
    let (_, _, staged) = stage().await;

    // 2. Failure path: --check rejects candidate BEFORE touching live config.json.
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({"name": "site-c", "display_name": "Site C", "node_type": "general_host"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (status, _, error) = confirm(serde_json::from_str(&staged).unwrap()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(error.contains("stale_review"));
    assert_eq!(reload_count(), baseline);
    fs::write(&check_mode_file, "fail").unwrap();
    let (st, _, fail_body) = send(
        &h.app,
        Method::POST,
        "/api/v1/hub/reload",
        Some(&admin_tok),
        Some(&admin_csrf),
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNPROCESSABLE_ENTITY,
        "expected 422: {fail_body}"
    );
    assert_eq!(
        fs::read(&config_path).unwrap(),
        known_good_bytes,
        "live config must remain untouched on --check failure"
    );

    // 3. Recovery / Rollback path: --check passes, swap happens, UDS status --json fails -> automatic rollback.
    fs::write(&check_mode_file, "ok").unwrap();
    fs::write(uds_path.with_extension("fail"), "").unwrap();
    let reloads_before = reload_count();

    let (st, _, rb_body) = send(
        &h.app,
        Method::POST,
        "/api/v1/hub/reload",
        Some(&admin_tok),
        Some(&admin_csrf),
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_GATEWAY,
        "expected 502 rollback: {rb_body}"
    );
    assert!(
        rb_body.contains("rollback_ok=true"),
        "rollback should succeed: {rb_body}"
    );
    assert_eq!(
        fs::read(&config_path).unwrap(),
        known_good_bytes,
        "live config.json must be rolled back"
    );
    assert_eq!(reload_count(), reloads_before + 2);

    // Hub console SSR page renders snapshots cleanly in zh-CN.
    let (st, _, hub_html) = send(
        &h.app,
        Method::GET,
        "/console/hub?lang=zh-CN",
        Some(&admin_tok),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(hub_html.contains("rolled_back"));
    assert!(hub_html.contains("Hub 受控重启"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_m2_one_time_offline_bundles_routeros_and_json() {
    let h = setup_m2_harness(None);
    let (admin_tok, admin_csrf) = login(&h.app, "admin", "synthetic-admin-pass-1").await;
    let (op_tok, op_csrf) = login(&h.app, "onboarder", "synthetic-onboard-pass-1").await;
    let (viewer_tok, viewer_csrf) = login(&h.app, "viewer", "synthetic-viewer-pass-1").await;

    let (_, _, b1) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({"name": "ros-branch", "display_name": "RouterOS Branch", "node_type": "network_device", "mtu": 1428, "exports": ["192.168.10.0/24"]})),
    ).await;
    let n1_id = serde_json::from_str::<Value>(&b1).unwrap()["node"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (_, _, b2) = send(
        &h.app,
        Method::POST,
        "/api/v1/nodes",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({"name": "hq-gw", "display_name": "HQ GW", "node_type": "network_device", "exports": ["192.168.20.0/24"]})),
    ).await;
    let n2_id = serde_json::from_str::<Value>(&b2).unwrap()["node"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/lan-groups",
        Some(&admin_tok),
        Some(&admin_csrf),
        Some(json!({"name": "wan-mesh", "member_node_ids": [n1_id, n2_id]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let expected_psk = {
        let store = h.state.store.lock().unwrap();
        let nws = store.get_node_with_secret(&n1_id).unwrap();
        decrypt_psk(
            &h.state.master_key,
            &nws.node.hub_id,
            nws.node.peer_id,
            nws.node.psk_version,
            &nws.psk_ciphertext,
        )
        .unwrap()
    };

    // Role check: viewer denied issuing bundle; onboarding operator allowed.
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        &format!("/api/v1/nodes/{n1_id}/bundles"),
        Some(&viewer_tok),
        Some(&viewer_csrf),
        Some(json!({ "format": "routeros_rsc" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 1. RouterOS .rsc one-time bundle: succeeds once, replay returns 410 Gone.
    let (st, _, create_rsc) = send(
        &h.app,
        Method::POST,
        &format!("/api/v1/nodes/{n1_id}/bundles"),
        Some(&op_tok),
        Some(&op_csrf),
        Some(json!({ "format": "routeros_rsc", "ttl_secs": 300 })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "create rsc bundle failed: {create_rsc}"
    );
    let rsc_val: Value = serde_json::from_str(&create_rsc).unwrap();
    let rsc_url = rsc_val["download_url"].as_str().unwrap().to_owned();
    let rsc_tok = rsc_val["token"].as_str().unwrap().to_owned();

    let (st, hdrs, rsc_body) = send(&h.app, Method::GET, &rsc_url, None, None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert!(rsc_body.contains("MikroTik RouterOS v7"));
    assert!(rsc_body.contains("ros-branch"));
    assert!(rsc_body.contains(&expected_psk));
    assert!(rsc_body.contains("192.168.20.0/24"));

    let (st, _, replay_body) = send(&h.app, Method::GET, &rsc_url, None, None, None).await;
    assert_eq!(
        st,
        StatusCode::GONE,
        "expected 410 on replay: {replay_body}"
    );
    assert!(replay_body.contains("bundle_consumed"));

    // 2. Standard JSON one-time bundle.
    let (st, _, create_json) = send(
        &h.app,
        Method::POST,
        &format!("/api/v1/nodes/{n1_id}/bundles"),
        Some(&op_tok),
        Some(&op_csrf),
        Some(json!({ "format": "json", "ttl_secs": 120 })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let json_url = serde_json::from_str::<Value>(&create_json).unwrap()["download_url"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _, json_body) = send(&h.app, Method::GET, &json_url, None, None, None).await;
    assert_eq!(st, StatusCode::OK);
    let spoke_cfg: Value = serde_json::from_str(&json_body).unwrap();
    assert_eq!(spoke_cfg["role"], "routed_spoke");
    assert_eq!(spoke_cfg["local_id"], 3);
    assert_eq!(spoke_cfg["peers"][0]["psk"], expected_psk);
    assert_eq!(
        spoke_cfg["remote_routes"],
        json!(["10.70.0.0/24", "192.168.20.0/24"])
    );

    // 3. Expired bundle token returns 410 Gone; unknown token returns 404 Not Found.
    let (st, _, create_exp) = send(
        &h.app,
        Method::POST,
        &format!("/api/v1/nodes/{n1_id}/bundles"),
        Some(&op_tok),
        Some(&op_csrf),
        Some(json!({ "format": "json", "ttl_secs": 60 })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let exp_url = serde_json::from_str::<Value>(&create_exp).unwrap()["download_url"]
        .as_str()
        .unwrap()
        .to_owned();
    h.clock.fetch_add(120, Ordering::SeqCst);
    let (st, _, exp_body) = send(&h.app, Method::GET, &exp_url, None, None, None).await;
    assert_eq!(st, StatusCode::GONE);
    assert!(exp_body.contains("bundle_expired"));

    let (st, _, _) = send(
        &h.app,
        Method::GET,
        "/api/v1/bundles/download/nonexistenttoken",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 4. Audit trail recorded bundle events and NEVER logged plaintext PSK or raw bundle token.
    let (st, _, audit_body) = send(
        &h.app,
        Method::GET,
        "/api/v1/audit?limit=100",
        Some(&admin_tok),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(audit_body.contains("bundle.create"));
    assert!(audit_body.contains("bundle.download"));
    assert!(
        !audit_body.contains(&expected_psk),
        "audit trail must never log plaintext PSK"
    );
    assert!(
        !audit_body.contains(&rsc_tok),
        "audit trail must never log raw bundle token"
    );
}

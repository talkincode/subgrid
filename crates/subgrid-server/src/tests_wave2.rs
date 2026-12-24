//! v0.2 Wave 2 tests: operator/Passkey administration, sessions, console SSR,
//! signing-key overlap publication, and OpenWrt / Linux systemd offline bundles.

use crate::config::AppConfig;
use crate::http::{AppState, build_router};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use subgrid_core::crypto::decrypt_psk;
use subgrid_store::auth::NewOperator;
use subgrid_store::{ALL_CAPABILITIES, OperatorLevel, Store, now_unix};
use tower::ServiceExt;

struct Env {
    state: AppState,
    app: axum::Router,
    admin_id: String,
    admin: (String, String),
    viewer: (String, String),
    viewer_id: String,
    operator: (String, String),
    operator_id: String,
}

fn mk_op(
    store: &mut Store,
    name: &str,
    level: OperatorLevel,
    caps: u32,
    now: i64,
) -> (String, (String, String)) {
    let op = store
        .create_operator(
            NewOperator {
                id: None,
                username: name.to_owned(),
                display_name: name.to_owned(),
                password: format!("synthetic-{name}-password"),
                access_level: level,
                capabilities: caps,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();
    let s = store.create_session(&op, "password", 3600, now).unwrap();
    (
        op.id,
        (format!("subgrid_session={}", s.raw_token), s.csrf_token),
    )
}

fn setup() -> Env {
    let cfg = AppConfig::builtin_default();
    let mut store = Store::open_memory().unwrap();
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
    let (admin_id, admin) = mk_op(
        &mut store,
        "w2admin",
        OperatorLevel::Admin,
        ALL_CAPABILITIES,
        now,
    );
    let (viewer_id, viewer) = mk_op(&mut store, "w2viewer", OperatorLevel::Viewer, 0, now);
    let (operator_id, operator) = mk_op(&mut store, "w2oper", OperatorLevel::Operator, 8, now);
    let state = AppState::with_keys(
        cfg,
        store,
        subgrid_core::crypto::MasterKey::generate(),
        subgrid_core::signing::HubSigningKey::generate(),
        "0.2.0-test",
    );
    let app = build_router(state.clone());
    Env {
        state,
        app,
        admin_id,
        admin,
        viewer,
        viewer_id,
        operator,
        operator_id,
    }
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    auth: Option<&(String, String)>,
    csrf: bool,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some((cookie, token)) = auth {
        b = b.header(header::COOKIE, cookie);
        if csrf {
            b = b.header("x-csrf-token", token);
        }
    }
    let req = match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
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

fn js(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or(Value::Null)
}

/// Stages a reviewed mutation and confirms it; returns (stage status, confirm status, confirm body).
async fn reviewed(
    app: &axum::Router,
    uri: &str,
    auth: &(String, String),
    body: Value,
) -> (StatusCode, StatusCode, String) {
    let (st, _, staged) = send(app, Method::POST, uri, Some(auth), true, Some(body)).await;
    if st != StatusCode::ACCEPTED {
        return (st, st, staged);
    }
    let token = js(&staged)["review_token"].as_str().unwrap().to_owned();
    let (cst, _, cbody) = send(
        app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(auth),
        true,
        Some(json!({ "review_token": token })),
    )
    .await;
    (st, cst, cbody)
}

#[tokio::test]
async fn operator_admin_crud_last_admin_guard_and_rbac() {
    let env = setup();
    let app = &env.app;

    // RBAC: unauthenticated 401, non-admin 403.
    assert_eq!(
        send(app, Method::GET, "/api/v1/operators", None, false, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            "/api/v1/operators",
            Some(&env.viewer),
            false,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            app,
            Method::POST,
            "/api/v1/operators",
            Some(&env.operator),
            true,
            Some(json!({"username": "newbie", "password": "synthetic-newbie-pass", "access_level": "viewer"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    // CSRF required.
    assert_eq!(
        send(
            app,
            Method::POST,
            "/api/v1/operators",
            Some(&env.admin),
            false,
            Some(json!({"username": "newbie", "password": "synthetic-newbie-pass", "access_level": "viewer"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // Create operator through two-step review.
    let (st, cst, body) = reviewed(
        app,
        "/api/v1/operators",
        &env.admin,
        json!({"username": "newbie", "display_name": "New Bie", "password": "synthetic-newbie-pass", "access_level": "operator", "capabilities": 8}),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    assert_eq!(cst, StatusCode::OK, "{body}");
    let new_id = js(&body)["operator"]["id"].as_str().unwrap().to_owned();

    // Weak password rejected at staging.
    let (st, _, _) = send(
        app,
        Method::POST,
        "/api/v1/operators",
        Some(&env.admin),
        true,
        Some(json!({"username": "weakpw", "password": "short", "access_level": "viewer"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (_, _, list) = send(
        app,
        Method::GET,
        "/api/v1/operators",
        Some(&env.admin),
        false,
        None,
    )
    .await;
    let ops = js(&list)["operators"].as_array().unwrap().clone();
    assert_eq!(ops.len(), 4);
    let created = ops.iter().find(|o| o["username"] == "newbie").unwrap();
    assert_eq!(created["access_level"], "operator");
    assert_eq!(created["passkey_count"], 0);
    assert_eq!(created["active_session_count"], 0);
    assert!(created["created_at"].as_i64().unwrap() > 0);
    assert!(created["updated_at"].as_i64().unwrap() > 0);
    // Password hash is Argon2id and never returned.
    assert!(!list.contains("argon2"));
    {
        let store = env.state.store.lock().unwrap();
        let hash: String = store
            .connection()
            .query_row(
                "SELECT password_hash FROM operators WHERE username = 'newbie'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(hash.starts_with("$argon2id$"));
    }

    // Role change viewer<->operator applies after review.
    let (_, cst, body) = reviewed(
        app,
        &format!("/api/v1/operators/{new_id}/role"),
        &env.admin,
        json!({"access_level": "viewer", "capabilities": 0}),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "{body}");
    assert_eq!(js(&body)["operator"]["access_level"], "viewer");

    // Disable / enable.
    let (_, cst, body) = reviewed(
        app,
        &format!("/api/v1/operators/{new_id}/status"),
        &env.admin,
        json!({"enabled": false}),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "{body}");
    assert_eq!(js(&body)["operator"]["enabled"], false);

    // Last admin guard: disabling the only admin is refused (409) before review.
    let (st, _, body) = send(
        app,
        Method::POST,
        &format!("/api/v1/operators/{}/status", env.admin_id),
        Some(&env.admin),
        true,
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(js(&body)["code"], "last_admin_protected");
    let (st, _, body) = send(
        app,
        Method::POST,
        &format!("/api/v1/operators/{}/role", env.admin_id),
        Some(&env.admin),
        true,
        Some(json!({"access_level": "operator", "capabilities": 0})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");

    // With a second admin, demotion is allowed, and afterwards the remaining one is protected.
    let (_, cst, body) = reviewed(
        app,
        &format!("/api/v1/operators/{}/role", env.operator_id),
        &env.admin,
        json!({"access_level": "admin"}),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "{body}");
    let (_, cst, body) = reviewed(
        app,
        &format!("/api/v1/operators/{}/role", env.admin_id),
        &env.admin,
        json!({"access_level": "viewer", "capabilities": 0}),
    )
    .await;
    assert_eq!(cst, StatusCode::OK, "{body}");
    // The acting admin demoted itself -> its session is invalidated by revision bump.
    let (st, _, _) = send(
        app,
        Method::GET,
        "/api/v1/operators",
        Some(&env.admin),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Store-level guard still refuses demoting/disabling the last enabled admin.
    {
        let mut store = env.state.store.lock().unwrap();
        let err = store
            .set_operator_enabled(&env.operator_id, false, now_unix())
            .unwrap_err();
        assert!(matches!(err, subgrid_store::StoreError::LastAdminProtected));
        let err = store
            .set_operator_role(&env.operator_id, OperatorLevel::Viewer, 0, now_unix())
            .unwrap_err();
        assert!(matches!(err, subgrid_store::StoreError::LastAdminProtected));
    }

    // Audit trail recorded denials and successes.
    let store = env.state.store.lock().unwrap();
    let events = store.list_audit_events(200, None).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.action == "operator.create" && e.outcome == "ok")
    );
    assert!(
        events
            .iter()
            .any(|e| e.detail.contains("last enabled admin") && e.outcome == "denied")
    );
    assert!(events.iter().any(|e| e.action == "auth.denied"));
}

#[tokio::test]
async fn sessions_listing_and_revocation_self_and_admin() {
    let env = setup();
    let app = &env.app;

    // Viewer sees only own sessions.
    let (st, _, body) = send(
        app,
        Method::GET,
        "/api/v1/operators/sessions",
        Some(&env.viewer),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let sessions = js(&body)["sessions"].as_array().unwrap().clone();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["username"], "w2viewer");
    assert_eq!(sessions[0]["current"], true);
    let viewer_sid = sessions[0]["session_id"].as_str().unwrap().to_owned();
    assert!(sessions[0].get("token_hash").is_none());

    // Viewer cannot list others.
    let (st, _, _) = send(
        app,
        Method::GET,
        &format!("/api/v1/operators/sessions?operator_id={}", env.admin_id),
        Some(&env.viewer),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Admin sees all.
    let (_, _, body) = send(
        app,
        Method::GET,
        "/api/v1/operators/sessions",
        Some(&env.admin),
        false,
        None,
    )
    .await;
    assert_eq!(js(&body)["sessions"].as_array().unwrap().len(), 3);

    // Viewer cannot revoke admin session.
    let (_, _, body) = send(
        app,
        Method::GET,
        "/api/v1/operators/sessions",
        Some(&env.admin),
        false,
        None,
    )
    .await;
    let admin_sid = js(&body)["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["username"] == "w2admin")
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _, _) = send(
        app,
        Method::POST,
        &format!("/api/v1/operators/sessions/{admin_sid}/revoke"),
        Some(&env.viewer),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // CSRF required.
    let (st, _, _) = send(
        app,
        Method::POST,
        &format!("/api/v1/operators/sessions/{viewer_sid}/revoke"),
        Some(&env.viewer),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Admin revokes viewer session; viewer is logged out.
    let (st, _, body) = send(
        app,
        Method::POST,
        &format!("/api/v1/operators/sessions/{viewer_sid}/revoke"),
        Some(&env.admin),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, _, _) = send(
        app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&env.viewer),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Second revoke -> 404.
    let (st, _, _) = send(
        app,
        Method::POST,
        &format!("/api/v1/operators/sessions/{viewer_sid}/revoke"),
        Some(&env.admin),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Revoke all for operator bumps revision and invalidates its sessions.
    let (_, _, body) = send(
        app,
        Method::GET,
        "/api/v1/operators/sessions",
        Some(&env.admin),
        false,
        None,
    )
    .await;
    let oper_sid = js(&body)["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["username"] == "w2oper")
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let rev_before = {
        let store = env.state.store.lock().unwrap();
        store.get_operator_by_id(&env.operator_id).unwrap().revision
    };
    let (st, _, body) = send(
        app,
        Method::POST,
        &format!("/api/v1/operators/sessions/{oper_sid}/revoke"),
        Some(&env.operator),
        true,
        Some(json!({"all": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(js(&body)["revoked_count"], 1);
    {
        let store = env.state.store.lock().unwrap();
        assert_eq!(
            store.get_operator_by_id(&env.operator_id).unwrap().revision,
            rev_before + 1
        );
    }
    let (st, _, _) = send(
        app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&env.operator),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn passkey_list_rename_delete_scope_and_console_ssr() {
    let env = setup();
    let app = &env.app;
    let now = now_unix();
    {
        let store = env.state.store.lock().unwrap();
        store
            .store_passkey(&[1, 2, 3, 4, 5], &env.viewer_id, "Viewer key", "{}", now)
            .unwrap();
        store
            .store_passkey(&[9, 9, 9], &env.admin_id, "Admin key", "{}", now)
            .unwrap();
    }
    let viewer_cred = crate::webauthn::encode_b64url(&[1, 2, 3, 4, 5]);
    let admin_cred = crate::webauthn::encode_b64url(&[9, 9, 9]);

    // Self list via "me" and own id.
    let (st, _, body) = send(
        app,
        Method::GET,
        "/api/v1/operators/me/passkeys",
        Some(&env.viewer),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(js(&body)["passkeys"][0]["label"], "Viewer key");
    assert!(!body.contains("material"));

    // Operator cannot view viewer's passkeys.
    let (st, _, _) = send(
        app,
        Method::GET,
        &format!("/api/v1/operators/{}/passkeys", env.viewer_id),
        Some(&env.operator),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Self rename.
    let (st, _, body) = send(
        app,
        Method::POST,
        &format!(
            "/api/v1/operators/{}/passkeys/{viewer_cred}/rename",
            env.viewer_id
        ),
        Some(&env.viewer),
        true,
        Some(json!({"label": "  YubiKey 5C "})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(js(&body)["passkey"]["label"], "YubiKey 5C");
    // Empty label rejected.
    let (st, _, _) = send(
        app,
        Method::POST,
        &format!(
            "/api/v1/operators/{}/passkeys/{viewer_cred}/rename",
            env.viewer_id
        ),
        Some(&env.viewer),
        true,
        Some(json!({"label": "   "})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // Non-admin cannot rename someone else's key.
    let (st, _, _) = send(
        app,
        Method::POST,
        &format!(
            "/api/v1/operators/{}/passkeys/{admin_cred}/rename",
            env.admin_id
        ),
        Some(&env.viewer),
        true,
        Some(json!({"label": "hijack"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Wrong owner path cannot rename another operator's credential even as admin.
    let (st, _, _) = send(
        app,
        Method::POST,
        &format!(
            "/api/v1/operators/{}/passkeys/{viewer_cred}/rename",
            env.admin_id
        ),
        Some(&env.admin),
        true,
        Some(json!({"label": "x"})),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // Admin renames viewer's key.
    let (st, _, _) = send(
        app,
        Method::POST,
        &format!(
            "/api/v1/operators/{}/passkeys/{viewer_cred}/rename",
            env.viewer_id
        ),
        Some(&env.admin),
        true,
        Some(json!({"label": "Renamed by admin"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Console SSR (en) for admin.
    let (st, headers, html) = send(
        app,
        Method::GET,
        "/console/operators?tab=sessions",
        Some(&env.admin),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let csp = headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert!(!html.contains("<script>"));
    assert!(!html.contains(" style="));
    assert!(!html.contains("onclick"));
    assert!(html.contains("Active sessions (all operators)"));
    let (_, _, ops_html) = send(
        app,
        Method::GET,
        "/console/operators",
        Some(&env.admin),
        false,
        None,
    )
    .await;
    assert!(ops_html.contains("data-op-create"));
    assert!(ops_html.contains("last admin protected"));
    assert!(ops_html.contains("w2viewer"));
    let (_, _, pk_html) = send(
        app,
        Method::GET,
        "/console/operators?tab=passkeys",
        Some(&env.admin),
        false,
        None,
    )
    .await;
    assert!(pk_html.contains("Renamed by admin"));
    assert!(pk_html.contains("data-register-passkey-form"));
    assert!(pk_html.contains(r#"name="current_password""#));

    let (_, _, zh) = send(
        app,
        Method::GET,
        "/console/operators?lang=zh-CN&tab=sessions",
        Some(&env.admin),
        false,
        None,
    )
    .await;
    assert!(zh.contains("活动会话（全部操作员）"));
    assert!(zh.contains("lang=\"zh-CN\""));

    // Non-admin console shows self-service only.
    let (st, _, html) = send(
        app,
        Method::GET,
        "/console/operators?lang=zh-CN&tab=sessions",
        Some(&env.viewer),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(html.contains("我的活动会话"));
    assert!(!html.contains("data-op-create"));
    assert!(!html.contains("w2oper"));
    let (_, _, html) = send(app, Method::GET, "/console/operators", None, false, None).await;
    assert!(!html.contains("data-op-create"));

    // Delete: non-admin cannot delete admin key; self can delete own.
    let (st, _, _) = send(
        app,
        Method::DELETE,
        &format!("/api/v1/operators/{}/passkeys/{admin_cred}", env.admin_id),
        Some(&env.viewer),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = send(
        app,
        Method::DELETE,
        &format!("/api/v1/operators/{}/passkeys/{viewer_cred}", env.viewer_id),
        Some(&env.viewer),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, _, body) = send(
        app,
        Method::GET,
        "/api/v1/operators/me/passkeys",
        Some(&env.viewer),
        false,
        None,
    )
    .await;
    assert!(js(&body)["passkeys"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn sync_public_key_lists_active_and_previous_keys() {
    let mut env = setup();
    let (_, _, body) = send(
        &env.app,
        Method::GET,
        "/api/v1/sync/public-key",
        None,
        false,
        None,
    )
    .await;
    let v = js(&body);
    assert_eq!(v["public_key"], env.state.signing_key.public_key_hex());
    assert_eq!(v["public_keys"].as_array().unwrap().len(), 1);
    assert_eq!(v["public_keys"][0]["status"], "active");
    assert!(v["public_key_b64"].as_str().unwrap().len() >= 43);

    let prev = subgrid_core::signing::HubSigningKey::generate();
    env.state.previous_signing_key = Some(prev.clone());
    let app = build_router(env.state.clone());
    let (_, _, body) = send(
        &app,
        Method::GET,
        "/api/v1/sync/public-key",
        None,
        false,
        None,
    )
    .await;
    let v = js(&body);
    // Backward compatible legacy fields describe the active key.
    assert_eq!(v["public_key"], env.state.signing_key.public_key_hex());
    assert_eq!(v["key_id"], env.state.signing_key.key_id());
    let keys = v["public_keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["status"], "active");
    assert_eq!(keys[1]["status"], "previous");
    assert_eq!(keys[1]["public_key"], prev.public_key_hex());
    assert_eq!(keys[1]["key_id"], prev.key_id());
}

#[tokio::test]
async fn openwrt_and_systemd_bundles_are_single_use_and_well_formed() {
    let env = setup();
    let app = &env.app;
    let (st, _, body) = send(
        app,
        Method::POST,
        "/api/v1/nodes",
        Some(&env.admin),
        true,
        Some(json!({"name": "edge-owrt", "display_name": "Edge OpenWrt", "node_type": "network_device", "exports": ["192.168.50.0/24"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let node_id = js(&body)["node"]["id"].as_str().unwrap().to_owned();
    // Second node so the first has a remote LAN route.
    let (st, _, b2) = send(
        app,
        Method::POST,
        "/api/v1/nodes",
        Some(&env.admin),
        true,
        Some(json!({"name": "hq-lan", "display_name": "HQ", "node_type": "network_device", "exports": ["192.168.60.0/24"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b2}");
    let n2 = js(&b2)["node"]["id"].as_str().unwrap().to_owned();
    let (st, _, _) = send(
        app,
        Method::POST,
        "/api/v1/lan-groups",
        Some(&env.admin),
        true,
        Some(json!({"name": "mesh", "member_node_ids": [node_id, n2]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let psk = {
        let store = env.state.store.lock().unwrap();
        let nws = store.get_node_with_secret(&node_id).unwrap();
        decrypt_psk(
            &env.state.master_key,
            &nws.node.hub_id,
            nws.node.peer_id,
            nws.node.psk_version,
            &nws.psk_ciphertext,
        )
        .unwrap()
    };

    // Viewer cannot issue bundles.
    let (st, _, _) = send(
        app,
        Method::POST,
        &format!("/api/v1/nodes/{node_id}/bundles"),
        Some(&env.viewer),
        true,
        Some(json!({"format": "openwrt"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    for (fmt, fname, needles) in [
        (
            "openwrt",
            "subgrid-openwrt-edge-owrt.sh",
            vec![
                "#!/bin/sh",
                "chmod 0600 \"$SG_TMP\"",
                "/etc/subnetra/spoke.json",
                "uci set network.subnetra=interface",
                "firewall.subnetra_zone=zone",
                "/etc/init.d/subnetrad",
                "USE_PROCD=1",
                "procd_set_param respawn",
                "192.168.60.0/24",
            ],
        ),
        (
            "linux-systemd",
            "subgrid-linux-edge-owrt.sh",
            vec![
                "#!/bin/sh",
                "/etc/systemd/system/subnetrad-spoke.service",
                "NoNewPrivileges=yes",
                "ProtectSystem=strict",
                "systemctl daemon-reload",
                "systemctl enable --now subnetrad-spoke",
                "192.168.50.0/24",
            ],
        ),
    ] {
        let (st, _, body) = send(
            app,
            Method::POST,
            &format!("/api/v1/nodes/{node_id}/bundles"),
            Some(&env.admin),
            true,
            Some(json!({"format": fmt, "ttl_secs": 600})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{body}");
        assert_eq!(js(&body)["bundle"]["format"], fmt.replace('-', "_"));
        let url = js(&body)["download_url"].as_str().unwrap().to_owned();
        let (st, headers, script) = send(app, Method::GET, &url, None, false, None).await;
        assert_eq!(st, StatusCode::OK, "{script}");
        let cd = headers
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cd.contains(fname), "{cd}");
        for n in &needles {
            assert!(script.contains(n), "{fmt} script missing {n}:\n{script}");
        }
        assert!(script.contains(&psk), "script must embed link PSK");
        // Embedded spoke.json is valid JSON.
        let start =
            script.find("<<'SUBGRID_SPOKE_EOF'\n").unwrap() + "<<'SUBGRID_SPOKE_EOF'\n".len();
        let end = script[start..].find("\nSUBGRID_SPOKE_EOF").unwrap() + start;
        let cfg: Value = serde_json::from_str(&script[start..end]).unwrap();
        assert_eq!(cfg["peers"][0]["psk"], psk);
        // Shell syntax check.
        let path = std::env::temp_dir().join(format!("subgrid-w2-{fmt}-{}.sh", std::process::id()));
        std::fs::write(&path, &script).unwrap();
        let out = std::process::Command::new("sh")
            .arg("-n")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sh -n failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = std::fs::remove_file(&path);

        // Replay -> 410 Gone.
        let (st, _, _) = send(app, Method::GET, &url, None, false, None).await;
        assert_eq!(st, StatusCode::GONE);
    }

    // Unknown format rejected.
    let (st, _, _) = send(
        app,
        Method::POST,
        &format!("/api/v1/nodes/{node_id}/bundles"),
        Some(&env.admin),
        true,
        Some(json!({"format": "macos"})),
    )
    .await;
    assert!(st.is_client_error());

    // Console nodes page offers the new formats.
    let (_, _, html) = send(
        app,
        Method::GET,
        "/console/nodes",
        Some(&env.admin),
        false,
        None,
    )
    .await;
    assert!(html.contains("data-bundle-format=\"openwrt\""));
    assert!(html.contains("data-bundle-format=\"linux-systemd\""));

    let store = env.state.store.lock().unwrap();
    let events = store.list_audit_events(200, None).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.action == "bundle.download" && e.detail.contains("replay rejected"))
    );
}

//! End-to-end M1 acceptance tests covering Argon2id login, WebAuthn Passkey
//! registration/login/step-up, CSRF enforcement, RBAC (viewer/operator/admin),
//! two-step review confirmation, session revision invalidation, rollback on
//! failure, and strict TLS 1.3 console serving.

use crate::config::AppConfig;
use crate::http::{AppState, build_router};
use crate::tls;
use crate::webauthn::test_helpers::SyntheticAuthenticator;
use crate::webauthn::{decode_b64url, encode_b64url};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use subgrid_store::auth::NewOperator;
use subgrid_store::{ALL_CAPABILITIES, OperatorCapability, OperatorLevel, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

fn test_state() -> (AppState, Arc<AtomicI64>) {
    let mut cfg = AppConfig::builtin_default();
    cfg.server.rp_id = Some("localhost".to_owned());
    cfg.server.rp_origin = Some("http://localhost:8443".to_owned());
    let mut store = Store::open_memory().unwrap();
    let now = 1_760_000_000i64;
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
                id: Some("op-admin".to_owned()),
                username: "admin".to_owned(),
                display_name: "Primary Admin".to_owned(),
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
                id: Some("op-diag".to_owned()),
                username: "noc_op".to_owned(),
                display_name: "NOC Operator".to_owned(),
                password: "synthetic-oper-pass-2".to_owned(),
                access_level: OperatorLevel::Operator,
                capabilities: OperatorCapability::Diagnostics as u32,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();
    store
        .create_operator(
            NewOperator {
                id: Some("op-viewer".to_owned()),
                username: "readonly".to_owned(),
                display_name: "Viewer".to_owned(),
                password: "synthetic-view-pass-3".to_owned(),
                access_level: OperatorLevel::Viewer,
                capabilities: 0,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();

    let clock_val = Arc::new(AtomicI64::new(now));
    let clock_clone = clock_val.clone();
    let state = AppState::with_clock(
        cfg,
        store,
        "0.1.0-test",
        Arc::new(move || clock_clone.load(Ordering::SeqCst)),
    );
    (state, clock_val)
}

async fn send_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    json_body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    if let Some(t) = csrf {
        builder = builder.header("x-csrf-token", t);
    }
    let body = if let Some(v) = json_body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(v.to_string())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&bytes).to_string())
}

fn extract_cookie_pair(headers: &axum::http::HeaderMap) -> String {
    let set_cookie = headers
        .get(header::SET_COOKIE)
        .expect("Set-Cookie header")
        .to_str()
        .unwrap();
    set_cookie.split(';').next().unwrap().to_owned()
}

async fn login_password(app: &axum::Router, username: &str, password: &str) -> (String, String) {
    let (status, headers, body) = send_req(
        app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");
    let cookie = extract_cookie_pair(&headers);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let csrf = parsed["csrf_token"].as_str().unwrap().to_owned();
    (cookie, csrf)
}

#[tokio::test]
async fn e2e_password_login_csrf_rbac_and_console_routes() {
    let (state, _clock) = test_state();
    let app = build_router(state);

    // Healthz and static assets
    let (st, _, body) = send_req(&app, Method::GET, "/healthz", None, None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains(&format!(
        r#""schema":{}"#,
        subgrid_store::LATEST_SCHEMA_VERSION
    )));

    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/console/assets/missing.js",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Unauthenticated /console/ redirects to /console/login
    let (st, hdrs, _) = send_req(&app, Method::GET, "/console/", None, None, None).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/console/login");

    // Bilingual login page
    let (st, _, zh_html) = send_req(
        &app,
        Method::GET,
        "/console/login?lang=zh-CN",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(zh_html.contains("操作员登录"));

    // Wrong password rejected
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({ "username": "admin", "password": "wrong-password-123" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Role 1: Viewer (no capabilities) denied on operators, audit, diagnostics, and /console/audit
    let (v_cookie, _v_csrf) = login_password(&app, "readonly", "synthetic-view-pass-3").await;
    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/api/v1/operators",
        Some(&v_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/api/v1/audit",
        Some(&v_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/console/audit",
        Some(&v_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/api/v1/diagnostics/summary",
        Some(&v_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Role 2: Operator (Diagnostics only) allowed on diagnostics, denied on operators & audit
    let (o_cookie, _o_csrf) = login_password(&app, "noc_op", "synthetic-oper-pass-2").await;
    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/api/v1/diagnostics/summary",
        Some(&o_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/api/v1/operators",
        Some(&o_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Role 3: Admin allowed everywhere, CSRF enforced on POST
    let (a_cookie, a_csrf) = login_password(&app, "admin", "synthetic-admin-pass-1").await;
    let (st, _, ov_html) =
        send_req(&app, Method::GET, "/console/", Some(&a_cookie), None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(ov_html.contains("Default Hub #1"));

    let (st, _, audit_body) = send_req(
        &app,
        Method::GET,
        "/api/v1/audit",
        Some(&a_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(audit_body.contains("auth.denied"));

    // CSRF mismatch rejected
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&a_cookie),
        Some("bad-csrf-token"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Valid logout revokes session
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&a_cookie),
        Some(&a_csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&a_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn e2e_passkey_registration_login_step_up_and_two_step_review() {
    let (state, clock) = test_state();
    let app = build_router(state);
    let (a_cookie, a_csrf) = login_password(&app, "admin", "synthetic-admin-pass-1").await;

    // 1. Register a real ES256 Passkey
    let (st, _, start_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/register/start",
        Some(&a_cookie),
        Some(&a_csrf),
        Some(json!({ "current_password": "synthetic-admin-pass-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let start_json: Value = serde_json::from_str(&start_body).unwrap();
    let chg_vec = decode_b64url(start_json["challenge"].as_str().unwrap(), "chg").unwrap();
    let chg_arr: [u8; 32] = chg_vec.try_into().unwrap();

    let mut authn = SyntheticAuthenticator::new(b"admin-yubikey-01");
    let (cd_reg, att_reg) =
        authn.build_registration("localhost", "http://localhost:8443", &chg_arr);

    let (st, _, reg_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/register/finish",
        Some(&a_cookie),
        Some(&a_csrf),
        Some(json!({
            "label": "Admin Hardware Key",
            "client_data_json": cd_reg,
            "attestation_object": att_reg,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "passkey reg failed: {reg_body}");

    // Replaying same registration challenge fails
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/register/finish",
        Some(&a_cookie),
        Some(&a_csrf),
        Some(json!({
            "label": "Replay Key",
            "client_data_json": cd_reg,
            "attestation_object": att_reg,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 2. Expired login challenge rejected
    let (st, _, lstart_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/login/start",
        None,
        None,
        Some(json!({ "username": "admin" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let lstart_json: Value = serde_json::from_str(&lstart_body).unwrap();
    let exp_chg: [u8; 32] = decode_b64url(lstart_json["challenge"].as_str().unwrap(), "chg")
        .unwrap()
        .try_into()
        .unwrap();
    clock.fetch_add(600, Ordering::SeqCst);
    let (cd_exp, ad_exp, sig_exp) =
        authn.build_assertion("localhost", "http://localhost:8443", &exp_chg, true);
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/login/finish",
        None,
        None,
        Some(json!({
            "credential_id": encode_b64url(&authn.credential_id),
            "client_data_json": cd_exp,
            "authenticator_data": ad_exp,
            "signature": sig_exp,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 3. Valid Passkey login succeeds
    let (st, _, lstart2_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/login/start",
        None,
        None,
        Some(json!({ "username": "admin" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let lstart2_json: Value = serde_json::from_str(&lstart2_body).unwrap();
    let login_chg: [u8; 32] = decode_b64url(lstart2_json["challenge"].as_str().unwrap(), "chg")
        .unwrap()
        .try_into()
        .unwrap();
    let (cd_log, ad_log, sig_log) =
        authn.build_assertion("localhost", "http://localhost:8443", &login_chg, true);
    let (st, hdrs, login_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/login/finish",
        None,
        None,
        Some(json!({
            "credential_id": encode_b64url(&authn.credential_id),
            "client_data_json": cd_log,
            "authenticator_data": ad_log,
            "signature": sig_log,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "passkey login failed: {login_body}");
    let pk_cookie = extract_cookie_pair(&hdrs);
    let pk_csrf = serde_json::from_str::<Value>(&login_body).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4. Advance clock past step-up window (301s), then request two-step review
    clock.fetch_add(301, Ordering::SeqCst);
    let (st, _, rev_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/operators/review",
        Some(&pk_cookie),
        Some(&pk_csrf),
        Some(json!({
            "kind": "create",
            "username": "alice",
            "display_name": "Alice NOC",
            "password": "synthetic-alice-pass-4",
            "access_level": "operator",
            "capabilities": 9,
            "must_change_password": true,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "review create failed: {rev_body}");
    let review_token = serde_json::from_str::<Value>(&rev_body).unwrap()["review_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Confirming without fresh step-up returns 428 Precondition Required
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(&pk_cookie),
        Some(&pk_csrf),
        Some(json!({ "review_token": review_token })),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_REQUIRED);

    // Complete Passkey step-up
    let (st, _, su_start_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/step-up/start",
        Some(&pk_cookie),
        Some(&pk_csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let su_chg: [u8; 32] = decode_b64url(
        serde_json::from_str::<Value>(&su_start_body).unwrap()["challenge"]
            .as_str()
            .unwrap(),
        "chg",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let (cd_su, ad_su, sig_su) =
        authn.build_assertion("localhost", "http://localhost:8443", &su_chg, true);
    let (st, _, su_fin_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/step-up/finish",
        Some(&pk_cookie),
        Some(&pk_csrf),
        Some(json!({
            "credential_id": encode_b64url(&authn.credential_id),
            "client_data_json": cd_su,
            "authenticator_data": ad_su,
            "signature": sig_su,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "step-up failed: {su_fin_body}");

    // Confirm review now succeeds
    let (st, _, conf_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(&pk_cookie),
        Some(&pk_csrf),
        Some(json!({ "review_token": review_token })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "review confirm failed: {conf_body}");
    assert!(conf_body.contains(r#""username":"alice""#));

    // Replaying review_token fails
    let (st, _, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(&pk_cookie),
        Some(&pk_csrf),
        Some(json!({ "review_token": review_token })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn e2e_session_revision_invalidation_and_rollback_on_failure() {
    let (state, _clock) = test_state();
    let app = build_router(state);

    let (a_cookie, a_csrf) = login_password(&app, "admin", "synthetic-admin-pass-1").await;
    let (o_cookie, _o_csrf) = login_password(&app, "noc_op", "synthetic-oper-pass-2").await;

    // noc_op session is initially valid
    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&o_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Admin updates noc_op capabilities via two-step review
    let (st, _, rev_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/operators/review",
        Some(&a_cookie),
        Some(&a_csrf),
        Some(json!({
            "kind": "update_access",
            "operator_id": "op-diag",
            "access_level": "operator",
            "capabilities": 3,
            "enabled": true,
            "passkey_required": false,
        })),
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
        Some(&a_cookie),
        Some(&a_csrf),
        Some(json!({ "review_token": rev_tok })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // noc_op's old session is immediately invalidated
    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&o_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Attempting to disable the last enabled admin fails and rolls back cleanly
    let (st, _, rev2_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/operators/review",
        Some(&a_cookie),
        Some(&a_csrf),
        Some(json!({
            "kind": "update_access",
            "operator_id": "op-admin",
            "access_level": "admin",
            "capabilities": 63,
            "enabled": false,
            "passkey_required": false,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let rev2_tok = serde_json::from_str::<Value>(&rev2_body).unwrap()["review_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _, err_body) = send_req(
        &app,
        Method::POST,
        "/api/v1/reviews/confirm",
        Some(&a_cookie),
        Some(&a_csrf),
        Some(json!({ "review_token": rev2_tok })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(err_body.contains("last_admin_protected"));

    // Admin session is still valid because the transaction rolled back
    let (st, _, _) = send_req(
        &app,
        Method::GET,
        "/api/v1/auth/me",
        Some(&a_cookie),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn e2e_tls13_console_listener_serves_https_and_rejects_non_loopback_plaintext() {
    // Non-loopback without TLS must fail config validation
    let mut bad_cfg = AppConfig::builtin_default();
    bad_cfg.server.console_bind = "0.0.0.0:8443".parse().unwrap();
    assert!(bad_cfg.validate().is_err());

    // Generate synthetic self-signed cert in temp dir
    let dir = std::env::temp_dir().join(format!("subgrid-tls-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

    let acceptor = tls::load_tls13_acceptor(&cert_path, &key_path).unwrap();

    let mut cfg = AppConfig::builtin_default();
    cfg.server.tls_cert = Some(cert_path.display().to_string());
    cfg.server.tls_key = Some(key_path.display().to_string());
    let store = Store::open_memory().unwrap();
    let app = build_router(AppState::new(cfg, store, "0.1.0-test"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let tls_stream = acceptor.accept(stream).await.unwrap();
        let io = hyper_util::rt::TokioIo::new(tls_stream);
        let service = hyper_util::service::TowerToHyperService::new(app);
        let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
            .http1_only()
            .serve_connection(io, service)
            .await;
    });

    // Connect with TLS 1.3 client trusting the synthetic cert
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls_stream = connector.connect(server_name, tcp).await.unwrap();

    tls_stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp_buf = Vec::new();
    tls_stream.read_to_end(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_str.starts_with("HTTP/1.1 200 OK"),
        "unexpected resp: {resp_str}"
    );
    assert!(
        resp_str.contains(r#""tls":true"#),
        "unexpected body: {resp_str}"
    );

    let _ = server_task.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn passkey_registration_requires_current_password_and_audits_denial() {
    let (state, _clock) = test_state();
    let store = state.store.clone();
    let app = build_router(state);
    let (cookie, csrf) = login_password(&app, "admin", "synthetic-admin-pass-1").await;

    // Missing body -> 400, no challenge.
    let (st, _, body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/register/start",
        Some(&cookie),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "invalid_current_password");
    assert!(v.get("challenge").is_none());

    // Empty password -> 400.
    let (st, _, body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/register/start",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "current_password": "" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // Wrong password -> 401.
    let (st, _, body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/register/start",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "current_password": "wrong-password-xyz" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "invalid_current_password");
    assert!(v.get("challenge").is_none());

    let denied = {
        let st = store.lock().unwrap();
        st.list_audit_events(200, None)
            .unwrap()
            .into_iter()
            .filter(|e| {
                e.action == "auth.passkey.register_denied"
                    && e.detail.contains("invalid_current_password")
            })
            .count()
    };
    assert_eq!(denied, 3);

    // Correct password -> challenge issued.
    let (st, _, body) = send_req(
        &app,
        Method::POST,
        "/api/v1/auth/passkey/register/start",
        Some(&cookie),
        Some(&csrf),
        Some(json!({ "current_password": "synthetic-admin-pass-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["challenge"].is_string());

    // Console passkey tab shows the current password field.
    let (_, _, html) = send_req(
        &app,
        Method::GET,
        "/console/operators?tab=passkeys&lang=zh-CN",
        Some(&cookie),
        None,
        None,
    )
    .await;
    assert!(html.contains("data-register-passkey-form"));
    assert!(html.contains(r#"name="current_password""#));
    assert!(html.contains(r#"autocomplete="current-password""#));
    assert!(html.contains("当前密码"));
}

//! Post-M5 security hardening tests: backup verify path confinement,
//! HTTP security headers + HSTS + Cache-Control, 1 MiB body limit,
//! unauthenticated endpoint rate limiting, and CSP-clean /console/cluster.

use crate::config::AppConfig;
use crate::http::{AppState, build_router};
use crate::security::{PeerClientIp, RateLimitConfig, RateLimiter};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::symlink;
use subgrid_core::crypto::MasterKey;
use subgrid_core::signing::HubSigningKey;
use subgrid_store::auth::NewOperator;
use subgrid_store::{ALL_CAPABILITIES, OperatorLevel, Store, now_unix};
use tower::ServiceExt;

fn setup_admin_state(tmp_dir: &std::path::Path) -> (AppState, String, String) {
    let db_path = tmp_dir.join("subgrid.db");
    let backup_dir = tmp_dir.join("backups");
    std::os::unix::fs::DirBuilderExt::mode(fs::DirBuilder::new().recursive(true), 0o700)
        .create(&backup_dir)
        .unwrap();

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
    let admin = store
        .create_operator(
            NewOperator {
                id: None,
                username: "secadmin".to_owned(),
                display_name: "Security Admin".to_owned(),
                password: "synthetic-sec-pass-99".to_owned(),
                access_level: OperatorLevel::Admin,
                capabilities: ALL_CAPABILITIES,
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();
    let sess = store.create_session(&admin, "password", 3600, now).unwrap();
    let state = AppState::with_keys(
        cfg,
        store,
        MasterKey::generate(),
        HubSigningKey::generate(),
        "0.1.0-test",
    );
    (state, sess.raw_token, sess.csrf_token)
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn backup_verify_rejects_traversal_outside_paths_and_escaping_symlinks() {
    let tmp = std::env::temp_dir().join(format!("subgrid-hardening-bkp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let (state, cookie, csrf) = setup_admin_state(&tmp);
    let app = build_router(state);

    // 1. Create a legitimate verified backup inside backup_dir.
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/backups")
                .header(header::COOKIE, format!("subgrid_session={cookie}"))
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created = read_json(create_resp).await;
    let valid_db = created["db_path"].as_str().unwrap().to_owned();

    // Legitimate backup inside backup_dir verifies OK.
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/backups/verify")
                .header(header::COOKIE, format!("subgrid_session={cookie}"))
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "db_path": valid_db, "allow_stale": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // 2. Parent-directory traversal ("..") must be rejected with 400.
    let trav_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/backups/verify")
                .header(header::COOKIE, format!("subgrid_session={cookie}"))
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "db_path": "../subgrid.db" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trav_resp.status(), StatusCode::BAD_REQUEST);
    let trav_body = read_json(trav_resp).await;
    assert_eq!(trav_body["code"], "invalid_backup_path");

    // 3. Absolute path outside backup_dir must be rejected with 400.
    let outside_file = tmp.join("outside.db");
    fs::write(&outside_file, b"not-a-backup").unwrap();
    let outside_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/backups/verify")
                .header(header::COOKIE, format!("subgrid_session={cookie}"))
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "db_path": outside_file.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(outside_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(outside_resp).await["code"], "invalid_backup_path");

    // 4. Symlink inside backup_dir pointing outside backup_dir must be rejected with 400.
    let escape_link = tmp.join("backups").join("escape.db");
    symlink(&outside_file, &escape_link).unwrap();
    let symlink_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/backups/verify")
                .header(header::COOKIE, format!("subgrid_session={cookie}"))
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "db_path": escape_link.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(symlink_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(read_json(symlink_resp).await["code"], "invalid_backup_path");

    // 5. /console/cluster renders Verify Backup & Delete Hub controls without inline style=.
    let cluster_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/console/cluster?tab=backups")
                .header(header::COOKIE, format!("subgrid_session={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cluster_resp.status(), StatusCode::OK);
    assert_eq!(
        cluster_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let html = String::from_utf8(
        cluster_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("data-sg-verify-backup="));
    assert!(html.contains("id=\"cluster-status\""));
    assert!(!html.contains("style="));

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn security_headers_hsts_body_limit_and_rate_limiting_enforced() {
    let tmp = std::env::temp_dir().join(format!("subgrid-hardening-hdr-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let (mut state, _cookie, _csrf) = setup_admin_state(&tmp);
    state.cfg.server.tls_cert = Some("/etc/subgrid/tls.crt".to_owned());
    state.rate_limiter = RateLimiter::new(RateLimitConfig {
        window_secs: 60,
        max_keys: 64,
        auth_login_max: 2,
        ..RateLimitConfig::default()
    });
    let app = build_router(state);

    // Security headers + HSTS + Cache-Control on /api/v1/auth/me.
    let api_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        api_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        api_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    assert_eq!(
        api_resp.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    assert!(
        api_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("script-src 'self'")
    );
    assert_eq!(
        api_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert!(
        api_resp
            .headers()
            .get(header::STRICT_TRANSPORT_SECURITY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("max-age=31536000")
    );

    // Static assets remain cacheable (not forced to no-store).
    let asset_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/console/assets/console.css")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(asset_resp.status(), StatusCode::OK);
    assert_ne!(
        asset_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Oversized body (>1 MiB) is rejected with 413 Payload Too Large.
    let huge_body = vec![b'a'; 1024 * 1024 + 128];
    let big_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .extension(PeerClientIp(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))))
                .body(Body::from(huge_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Unauthenticated rate limiting triggers 429 + Retry-After after 2 requests from same IP.
    let ip_a = PeerClientIp(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
    let ip_b = PeerClientIp(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)));
    for _ in 0..2 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .extension(ip_a)
                    .body(Body::from(
                        json!({ "username": "nobody", "password": "wrong-password-1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let limited = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .extension(ip_a)
                .body(Body::from(
                    json!({ "username": "nobody", "password": "wrong-password-1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key(header::RETRY_AFTER));
    assert_eq!(read_json(limited).await["code"], "rate_limited");

    // Independent IP is still allowed.
    let other_ip = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .extension(ip_b)
                .body(Body::from(
                    json!({ "username": "nobody", "password": "wrong-password-1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(other_ip.status(), StatusCode::UNAUTHORIZED);

    let _ = fs::remove_dir_all(&tmp);
}

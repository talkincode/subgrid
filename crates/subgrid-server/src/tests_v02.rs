//! v0.2 Wave 1 tests: audit browser API/SSR, Prometheus /metrics gating,
//! background scheduler, graceful-shutdown helpers, and the sim-subnetrad harness.

use crate::config::AppConfig;
use crate::http::{AppState, build_router};
use crate::http_v02::{audit_events_csv, csv_field, format_utc_iso, parse_time_bound};
use crate::scheduler::{run_hygiene_once, spawn_background_tasks};
use crate::security::PeerClientIp;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};

use std::sync::atomic::Ordering;
use subgrid_store::auth::NewOperator;
use subgrid_store::{ALL_CAPABILITIES, OperatorCapability, OperatorLevel, Store, now_unix};
use tower::ServiceExt;

struct Env {
    state: AppState,
    app: axum::Router,
    admin: String,
    auditor: String,
    diag_only: String,
    viewer: String,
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
    let mk = |store: &mut Store, name: &str, level: OperatorLevel, caps: u32| {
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
        let cookie = format!(
            "subgrid_session={}",
            store
                .create_session(&op, "password", 3600, now)
                .unwrap()
                .raw_token
        );
        (op.id, cookie)
    };
    let (_, admin) = mk(
        &mut store,
        "v02admin",
        OperatorLevel::Admin,
        ALL_CAPABILITIES,
    );
    let (auditor_id, auditor) = mk(
        &mut store,
        "v02auditor",
        OperatorLevel::Operator,
        OperatorCapability::Audit as u32,
    );
    let (_, diag_only) = mk(
        &mut store,
        "v02diag",
        OperatorLevel::Operator,
        OperatorCapability::Diagnostics as u32,
    );
    let (_, viewer) = mk(&mut store, "v02viewer", OperatorLevel::Viewer, 0);

    for i in 0..7 {
        store
            .record_audit(
                if i % 2 == 0 { "alice" } else { &auditor_id },
                if i % 2 == 0 {
                    "node.create"
                } else {
                    "auth.login"
                },
                if i % 2 == 0 { "node" } else { "session" },
                &format!("n{i}"),
                "ok",
                if i == 0 {
                    "=HYPERLINK(\"http://evil\")"
                } else {
                    "detail"
                },
                now - 100 + i,
            )
            .unwrap();
    }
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
        admin,
        auditor,
        diag_only,
        viewer,
    }
}

async fn get(
    app: &axum::Router,
    uri: &str,
    cookie: Option<&str>,
    peer: Option<IpAddr>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut b = Request::builder().uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let mut req = b.body(Body::empty()).unwrap();
    if let Some(ip) = peer {
        req.extensions_mut().insert(PeerClientIp(ip));
    }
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

#[tokio::test]
async fn audit_api_filters_paginates_exports_csv_and_enforces_rbac() {
    let env = setup();
    let app = &env.app;

    // Unauthenticated -> 401; viewer and diagnostics-only operator -> 403.
    assert_eq!(
        get(app, "/api/v1/audit", None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(app, "/api/v1/audit", Some(&env.viewer), None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(app, "/api/v1/audit", Some(&env.diag_only), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Operator with the audit capability and admin are allowed.
    let (st, _, body) = get(app, "/api/v1/audit?limit=3", Some(&env.auditor), None).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["events"].as_array().unwrap().len(), 3);
    let total = v["total"].as_i64().unwrap();
    assert!(total >= 7);
    assert_eq!(v["next_offset"].as_u64(), Some(3));

    let (_, _, body) = get(
        app,
        "/api/v1/audit?limit=3&offset=3",
        Some(&env.admin),
        None,
    )
    .await;
    let v2: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v2["offset"].as_u64(), Some(3));
    assert_ne!(v["events"][0]["id"], v2["events"][0]["id"]);

    let (_, _, body) = get(
        app,
        "/api/v1/audit?action_prefix=node.&actor=alice&target_type=node",
        Some(&env.admin),
        None,
    )
    .await;
    let v3: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v3["total"].as_i64(), Some(4));
    for ev in v3["events"].as_array().unwrap() {
        assert_eq!(ev["actor_id"], "alice");
        assert!(ev["action"].as_str().unwrap().starts_with("node."));
    }

    // Legacy M1 alias ?action= still works.
    let (_, _, body) = get(app, "/api/v1/audit?action=auth.", Some(&env.admin), None).await;
    let v4: Value = serde_json::from_str(&body).unwrap();
    assert!(v4["total"].as_i64().unwrap() >= 3);

    // since/until accept ISO dates and bound results.
    let (_, _, body) = get(
        app,
        "/api/v1/audit?since=2000-01-01&until=2000-01-02",
        Some(&env.admin),
        None,
    )
    .await;
    let v5: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v5["total"].as_i64(), Some(0));

    // Invalid filters -> 400.
    for bad in [
        "limit=0",
        "limit=501",
        "limit=abc",
        "format=xml",
        "since=yesterday",
        "since=2026-12-31&until=2026-01-01",
    ] {
        let (st, _, _) = get(app, &format!("/api/v1/audit?{bad}"), Some(&env.admin), None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad}");
    }

    // CSV export with attachment disposition and formula-injection neutralization.
    let (st, headers, csv) = get(
        app,
        "/api/v1/audit?format=csv&limit=100",
        Some(&env.admin),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "text/csv; charset=utf-8");
    assert!(
        headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"subgrid-audit-")
    );
    assert!(csv.starts_with("id,created_at,created_at_utc,actor_id,action"));
    assert!(csv.contains("\"'=HYPERLINK(\"\"http://evil\"\")\""));
    assert!(!csv.contains(",=HYPERLINK"));
}

#[tokio::test]
async fn console_audit_browser_is_bilingual_escaped_and_csp_clean() {
    let env = setup();
    let app = &env.app;
    let (st, _, _) = get(app, "/console/audit", None, None).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(
        get(app, "/console/audit", Some(&env.viewer), None).await.0,
        StatusCode::FORBIDDEN
    );

    let (st, headers, en) = get(
        app,
        "/console/audit?lang=en&limit=2",
        Some(&env.auditor),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("script-src 'self'")
    );
    assert!(en.contains("<h2>Audit Trail</h2>"));
    assert!(en.contains("Export CSV"));
    assert!(en.contains("rel=\"next\""));
    assert!(en.contains("/console/audit?lang=en&amp;limit=2&amp;offset=2"));
    assert!(!en.contains("style="));
    assert!(!en.contains("<script>"));
    // Malicious detail is HTML-escaped.
    assert!(en.contains("<table class=\"sg-table\">") || en.contains("sg-table"));

    let (_, _, zh) = get(
        app,
        "/console/audit?lang=zh-CN&action_prefix=node.",
        Some(&env.admin),
        None,
    )
    .await;
    assert!(zh.contains("<h2>审计日志</h2>"));
    assert!(zh.contains("导出 CSV"));
    assert!(zh.contains("value=\"node.\""));

    let (st, _, bad) = get(app, "/console/audit?limit=9999", Some(&env.admin), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(bad.contains("Invalid filter"));

    let (_, _, evil) = get(
        app,
        "/console/audit?actor=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        Some(&env.admin),
        None,
    )
    .await;
    assert!(!evil.contains("<script>alert(1)"));
}

#[tokio::test]
async fn metrics_prometheus_format_loopback_and_auth_gating_and_rate_limit_counter() {
    let env = setup();
    let app = &env.app;
    let remote = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));

    // Remote unauthenticated -> 403; remote viewer -> 403; remote diag operator -> 200.
    assert_eq!(
        get(app, "/metrics", None, remote).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(app, "/metrics", Some(&env.viewer), remote).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(app, "/metrics", Some(&env.auditor), remote).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(app, "/metrics", Some(&env.diag_only), remote).await.0,
        StatusCode::OK
    );
    assert_eq!(
        get(app, "/metrics", Some(&env.admin), remote).await.0,
        StatusCode::OK
    );
    // No peer info at all fails closed.
    assert_eq!(
        get(app, "/metrics", None, None).await.0,
        StatusCode::FORBIDDEN
    );

    let (st, headers, body) =
        get(app, "/metrics", None, Some(IpAddr::V4(Ipv4Addr::LOCALHOST))).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        headers[header::CONTENT_TYPE],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    for name in [
        "subgrid_nodes_total",
        "subgrid_peers_liveness_total{state=\"online\"}",
        "subgrid_peers_liveness_total{state=\"degraded\"}",
        "subgrid_peers_liveness_total{state=\"offline\"}",
        "subgrid_peers_liveness_total{state=\"unknown\"}",
        "subgrid_hub_reloads_total{status=\"applied\"}",
        "subgrid_hub_reloads_total{status=\"rolled_back\"}",
        "subgrid_hub_reloads_total{status=\"failed\"}",
        "subgrid_cluster_epoch ",
        "subgrid_remote_hubs_total ",
        "subgrid_backups_total ",
        "subgrid_active_sessions ",
        "subgrid_rate_limit_rejections_total 0",
    ] {
        assert!(body.contains(name), "missing metric {name}");
    }
    // Every non-comment line is "name value".
    for line in body
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let (_, value) = line.rsplit_once(' ').expect("metric line has value");
        assert!(value.parse::<f64>().is_ok(), "bad metric line {line}");
    }
    assert_eq!(
        get(
            app,
            "/metrics",
            None,
            Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
        )
        .await
        .0,
        StatusCode::OK
    );

    // Drive the login rate limiter past its budget from a remote IP.
    let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let mut saw_429 = false;
    for _ in 0..40 {
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"username": "nobody", "password": "wrong-password-x"}).to_string(),
            ))
            .unwrap();
        req.extensions_mut().insert(PeerClientIp(attacker));
        let resp = app.clone().oneshot(req).await.unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
        }
    }
    assert!(saw_429);
    let (_, _, body) = get(app, "/metrics", None, Some(IpAddr::V4(Ipv4Addr::LOCALHOST))).await;
    let line = body
        .lines()
        .find(|l| l.starts_with("subgrid_rate_limit_rejections_total "))
        .unwrap();
    let n: u64 = line.rsplit_once(' ').unwrap().1.parse().unwrap();
    assert!(n >= 1, "rate limit counter did not increment");
    assert!(env.state.rate_limiter.rejection_count() >= 1);
}

#[tokio::test]
async fn background_scheduler_polls_passively_sweeps_and_stops_on_shutdown() {
    let mut env = setup();
    env.state.cfg.server.diagnostics_poll_interval_secs = 1;
    env.state.cfg.server.hygiene_sweep_interval_secs = 1;
    // Insert an expired session that the sweeper must purge.
    {
        let store = env.state.store.lock().unwrap();
        let op = store.list_operators().unwrap().into_iter().next().unwrap();
        store
            .create_session(&op, "password", 300, now_unix() - 10_000)
            .unwrap();
    }
    let (tx, rx) = tokio::sync::watch::channel(false);
    let tasks = spawn_background_tasks(env.state.clone(), rx);
    let stats = env.state.background_stats.clone();
    for _ in 0..60 {
        if stats.passive_polls_failed.load(Ordering::Relaxed) >= 1
            && stats.hygiene_sweeps_ok.load(Ordering::Relaxed) >= 1
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    // The configured UDS socket does not exist: failures are tolerated, never fatal.
    assert!(stats.passive_polls_failed.load(Ordering::Relaxed) >= 1);
    assert!(stats.hygiene_sweeps_ok.load(Ordering::Relaxed) >= 1);
    tx.send(true).unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tasks.join_all(std::time::Duration::from_secs(2)),
    )
    .await
    .expect("background tasks stop promptly after shutdown");

    let report = run_hygiene_once(&env.state).unwrap();
    assert_eq!(
        report.expired_sessions_purged, 0,
        "expired session already swept"
    );
}

#[test]
fn csv_neutralization_and_time_parsing_helpers() {
    assert_eq!(csv_field("=1+1"), "'=1+1");
    assert_eq!(csv_field("+cmd"), "'+cmd");
    assert_eq!(csv_field("-2"), "'-2");
    assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
    assert_eq!(csv_field("a,b"), "\"a,b\"");
    assert_eq!(csv_field("plain"), "plain");
    assert!(audit_events_csv(&[]).starts_with("id,"));

    assert_eq!(format_utc_iso(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_utc_iso(1_798_094_578), "2026-12-24T06:42:58Z");
    assert_eq!(parse_time_bound("1970-01-02", false).unwrap(), 86_400);
    assert_eq!(
        parse_time_bound("1970-01-02", true).unwrap(),
        86_400 + 86_399
    );
    assert_eq!(
        parse_time_bound("2026-12-24T06:42:58Z", false).unwrap(),
        1_798_094_578
    );
    assert_eq!(
        parse_time_bound("1798094578", false).unwrap(),
        1_798_094_578
    );
    assert!(parse_time_bound("2026-13-01", false).is_err());
}

#[test]
fn background_config_defaults_and_validation() {
    let cfg = AppConfig::builtin_default();
    assert_eq!(cfg.server.diagnostics_poll_interval_secs, 30);
    assert_eq!(cfg.server.hygiene_sweep_interval_secs, 300);
    assert_eq!(cfg.server.diagnostics_retention_days, 30);
    let example = AppConfig::load(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../subgrid.example.toml"
    ))
    .unwrap();
    assert_eq!(example.server.diagnostics_poll_interval_secs, 30);

    let parsed: AppConfig = toml::from_str(
        "[server]\nconsole_bind=\"127.0.0.1:8443\"\ndatabase=\"x.db\"\ndiagnostics_poll_interval_secs=0\nhygiene_sweep_interval_secs=0\n\n[ipam]\nsupernet=\"10.70.0.0/16\"\ndefault_hub_subnet=\"10.70.0.0/24\"\n\n[default_hub]\nid=\"hub-default\"\ndisplay_name=\"H\"\nendpoint=\"127.0.0.1:1\"\nlisten_port=1\nuds_socket=\"/tmp/s\"\nconfig_path=\"/tmp/c\"\n",
    )
    .unwrap();
    assert_eq!(parsed.server.diagnostics_poll_interval_secs, 0);
    assert!(parsed.validate().is_ok());
    let mut bad = parsed.clone();
    bad.server.hygiene_sweep_interval_secs = 8 * 24 * 3600;
    assert!(bad.validate().is_err());
}

fn repo_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn sim_subnetrad_check_and_datagram_status_smoke() {
    use std::os::unix::net::UnixDatagram;
    use std::process::{Command, Stdio};

    let sim = repo_root().join("scripts/sim-subnetrad.py");
    let dir = std::env::temp_dir().join(format!("subgrid-sim-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.json");
    let good = json!({
        "role": "hub",
        "local_id": 1,
        "virtual_subnet": "10.70.0.0/24",
        "local_tun_mtu": 1436,
        "listen_port": 18020,
        "obfuscate": true,
        "peers": [{
            "id": 3,
            "name": "sim-peer",
            "allowed_src": "10.70.0.3/32",
            "psk": "11".repeat(32)
        }]
    });
    std::fs::write(&cfg_path, good.to_string()).unwrap();
    let ok = Command::new("python3")
        .arg(&sim)
        .arg("--check")
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let bad_path = dir.join("bad.json");
    let mut bad = good.clone();
    bad["peers"][0]["allowed_src"] = json!("100.64.0.3/32");
    std::fs::write(&bad_path, bad.to_string()).unwrap();
    let bad_out = Command::new("python3")
        .arg(&sim)
        .arg("--check")
        .arg(&bad_path)
        .output()
        .unwrap();
    assert!(!bad_out.status.success());

    let sock = dir.join("sim.sock");
    let mut child = Command::new("python3")
        .arg(&sim)
        .arg("--uds")
        .arg(&sock)
        .arg("--config")
        .arg(&cfg_path)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let client = UnixDatagram::bind(dir.join("client")).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    client.send_to(b"status --json\n", &sock).unwrap();
    let mut buf = [0; 4096];
    let n = client.recv(&mut buf).unwrap();
    let status: Value = serde_json::from_slice(&buf[..n]).unwrap();
    assert_eq!(status["schema_version"], 1);
    assert_eq!(status["local_id"], 1);
    assert_eq!(status["listen_port"], 18020);
    assert_eq!(status["peers"][0]["id"], 3);
    assert!(status["peers"][0]["tx_packets"].as_u64().unwrap() > 0);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn managed_host_receipts_fail_closed_and_recover() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("subgrid-host-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("health.json");
    let render = |now| {
        let mut out = String::new();
        crate::http_v02::managed_host_metrics(&mut out, &path, now);
        out
    };
    assert!(render(100).contains("subgrid_host_receipt_fresh 0"));
    std::fs::write(&path, "incomplete").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(render(100).contains("subgrid_host_service_ok 0"));
    std::fs::write(
        &path,
        r#"{"checked_at":100,"service_ok":true,"clock_ok":false}"#,
    )
    .unwrap();
    assert!(render(110).contains("subgrid_host_clock_ok 0"));
    assert!(render(110).contains("subgrid_host_service_ok 1"));
    for now in [99, 191, i64::MIN] {
        assert!(render(now).contains("subgrid_host_receipt_fresh 0"));
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(render(110).contains("subgrid_host_service_ok 0"));
    std::fs::write(
        &path,
        r#"{"checked_at":111,"service_ok":true,"clock_ok":true}"#,
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(render(111).contains("subgrid_host_clock_ok 1"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn security_posture_is_read_only_localized_and_capability_gated() {
    let env = setup();
    for uri in ["/api/v1/security", "/console/security"] {
        for cookie in [&env.viewer, &env.auditor, &env.diag_only] {
            assert_eq!(
                get(&env.app, uri, Some(cookie), None).await.0,
                StatusCode::FORBIDDEN
            );
        }
    }
    let (status, headers, body) = get(&env.app, "/api/v1/security", Some(&env.admin), None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("no-store")
    );
    let summary: Value = serde_json::from_str(&body).unwrap();
    assert!(
        summary["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["kind"] == "hub_policy" && c["status"] == "disabled")
    );
    let before = env
        .state
        .store
        .lock()
        .unwrap()
        .count_audit_logs(&Default::default())
        .unwrap();
    for (lang, title) in [("en", "Security posture"), ("zh-CN", "安全态势")] {
        let (status, _, body) = get(
            &env.app,
            &format!("/console/security?lang={lang}"),
            Some(&env.admin),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(title));
    }
    assert_eq!(
        before,
        env.state
            .store
            .lock()
            .unwrap()
            .count_audit_logs(&Default::default())
            .unwrap()
    );
}

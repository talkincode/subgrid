//! v0.2 Wave 4 tests: pure SSR SVG live topology, topology JSON API RBAC, and
//! HMAC-signed webhook alerting (real local HTTP receiver, cooldown, RBAC/CSRF,
//! peer liveness transition triggering, hub reload rollback triggering).

use crate::alerts::{AlertDispatcher, sign_payload};
use crate::config::AppConfig;
use crate::http::{AppState, SESSION_COOKIE_NAME, build_router};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subgrid_core::NodeType;
use subgrid_core::cluster::{ClusterRole, HaPattern};
use subgrid_core::crypto::MasterKey;
use subgrid_store::auth::NewOperator;
use subgrid_store::cluster::NewRemoteHub;
use subgrid_store::nodes::NewNode;
use subgrid_store::{ALL_CAPABILITIES, OperatorCapability, OperatorLevel, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tower::ServiceExt;

#[derive(Clone, Debug)]
struct Received {
    headers: Vec<(String, String)>,
    body: String,
}

impl Received {
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }
}

struct Receiver {
    url: String,
    received: Arc<Mutex<Vec<Received>>>,
}

impl Receiver {
    async fn start(status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = received.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let sink = sink.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 2048];
                    loop {
                        let n = match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
                            let len = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + len {
                                let headers = head
                                    .lines()
                                    .skip(1)
                                    .filter_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        Some((k.trim().to_owned(), v.trim().to_owned()))
                                    })
                                    .collect();
                                let body = String::from_utf8_lossy(&buf[pos + 4..pos + 4 + len])
                                    .into_owned();
                                sink.lock().unwrap().push(Received { headers, body });
                                break;
                            }
                        }
                    }
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}/hooks/subgrid"),
            received,
        }
    }

    fn all(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }

    async fn wait_for(&self, count: usize) -> Vec<Received> {
        for _ in 0..100 {
            if self.all().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.all()
    }
}

struct Harness {
    app: axum::Router,
    state: AppState,
    clock: Arc<AtomicI64>,
    nodes: Vec<(String, u32, String)>,
    uds_payload: Arc<Mutex<String>>,
    _dir: PathBuf,
}

async fn setup(
    webhook: Option<&str>,
    secret: Option<Vec<u8>>,
    cooldown: u64,
    node_names: &[&str],
    exports: bool,
) -> Harness {
    let dir = std::env::temp_dir().join(format!("sg-w4-{:08x}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let uds_path = dir.join("s.sock");
    let uds_payload = Arc::new(Mutex::new(String::new()));
    let payload_for_task = uds_payload.clone();
    let listener = UnixListener::bind(&uds_path).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let payload_arc = payload_for_task.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let (reader, mut writer) = stream.into_split();
                let mut line = String::new();
                let mut br = tokio::io::BufReader::new(reader);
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
    cfg.server.alert_webhook_url = webhook.map(str::to_owned);
    cfg.server.alert_cooldown_secs = cooldown;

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
    for (name, level, caps) in [
        (
            "w4diag",
            OperatorLevel::Operator,
            OperatorCapability::Diagnostics as u32,
        ),
        (
            "w4audit",
            OperatorLevel::Viewer,
            OperatorCapability::Audit as u32,
        ),
        ("w4admin", OperatorLevel::Admin, ALL_CAPABILITIES),
    ] {
        store
            .create_operator(
                NewOperator {
                    id: None,
                    username: name.to_owned(),
                    display_name: name.to_owned(),
                    password: format!("synthetic-{name}-pass"),
                    access_level: level,
                    capabilities: caps,
                    passkey_required: false,
                    must_change_password: false,
                },
                now,
            )
            .unwrap();
    }
    let mk = MasterKey::generate();
    let mut nodes = Vec::new();
    for (i, name) in node_names.iter().enumerate() {
        let n = store
            .create_node(
                &mk,
                NewNode {
                    hub_id: cfg.default_hub.id.clone(),
                    name: (*name).to_owned(),
                    display_name: (*name).to_owned(),
                    node_type: NodeType::EdgeNode,
                    mtu: Some(1436),
                    exports: if exports {
                        vec![format!("192.168.{}.0/24", 50 + i)]
                    } else {
                        vec![]
                    },
                },
                now,
            )
            .unwrap();
        nodes.push((n.id, u32::from(n.peer_id), n.name));
    }
    let mut state = AppState::with_clock(
        cfg,
        store,
        "0.2.0-test",
        Arc::new(move || clock_clone.load(Ordering::SeqCst)),
    );
    state.master_key = mk;
    state.alerts = Arc::new(AlertDispatcher::from_config(&state.cfg.server, secret));
    let app = build_router(state.clone());
    let h = Harness {
        app,
        state,
        clock,
        nodes,
        uds_payload,
        _dir: dir,
    };
    set_peers(&h, &node_names.iter().map(|_| true).collect::<Vec<_>>());
    h
}

/// Set the simulated hub status: each managed node reported online/offline.
fn set_peers(h: &Harness, online: &[bool]) {
    let peers: Vec<Value> = h
        .nodes
        .iter()
        .zip(online.iter())
        .map(|((_, peer_id, name), on)| {
            json!({
                "id": peer_id,
                "name": name,
                "endpoint": if *on { "198.51.100.10:51820" } else { "" },
                "endpoint_known": *on,
                "allowed_src": "10.70.0.3/32",
                "lan_sources": [],
                "last_seen_wall_ns": 0,
                "last_seen_age_seconds": if *on { 5 } else { 100_000 },
                "online": on,
                "rx_packets": 100,
                "tx_packets": 100,
                "rx_bytes": 12800,
                "tx_bytes": 12800,
                "counters": {}
            })
        })
        .collect();
    *h.uds_payload.lock().unwrap() = json!({
        "schema_version": 1,
        "version": "0.9.0-test",
        "mode": "hub",
        "local_id": 1,
        "listen_port": 18020,
        "tun": "tun0",
        "peers": peers,
        "counters": {}
    })
    .to_string();
}

async fn login(app: &axum::Router, username: &str) -> (String, String) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": username, "password": format!("synthetic-{username}-pass") })
                .to_string(),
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
        .unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&bytes).unwrap();
    (cookie, val["csrf_token"].as_str().unwrap().to_owned())
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    form: Option<String>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if let Some(t) = csrf {
        b = b.header("X-CSRF-Token", t);
    }
    let req = if let Some(f) = form {
        b.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(f))
            .unwrap()
    } else {
        b.body(Body::empty()).unwrap()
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

async fn poll(h: &Harness, cookie: &str, csrf: &str) -> Value {
    let (st, _, body) = send(
        &h.app,
        Method::POST,
        "/api/v1/diagnostics/poll",
        Some(cookie),
        Some(csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    serde_json::from_str(&body).unwrap()
}

fn audit_actions(h: &Harness) -> Vec<String> {
    let store = h.state.store.lock().unwrap();
    store
        .list_audit_events(500, None)
        .unwrap()
        .into_iter()
        .map(|e| format!("{}:{}", e.action, e.outcome))
        .collect()
}

// ---------------------------------------------------------------------------
// Topology
// ---------------------------------------------------------------------------

#[tokio::test]
async fn topology_api_rbac_and_json_shape() {
    let h = setup(None, None, 300, &["spoke-a", "spoke-b"], true).await;
    {
        let store = h.state.store.lock().unwrap();
        store
            .register_remote_hub(
                NewRemoteHub {
                    hub_id: "hub-default".to_owned(),
                    name: "standby-hub".to_owned(),
                    cluster_role: ClusterRole::Standby,
                    ha_pattern: HaPattern::PatternA,
                    client_cert_fingerprint_sha256: "ab".repeat(32),
                    endpoint_url: "https://198.51.100.9:9443".to_owned(),
                },
                h.clock.load(Ordering::SeqCst),
            )
            .unwrap();
    }
    assert_eq!(
        send(&h.app, Method::GET, "/api/v1/topology", None, None, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (audit, _) = login(&h.app, "w4audit").await;
    assert_eq!(
        send(
            &h.app,
            Method::GET,
            "/api/v1/topology",
            Some(&audit),
            None,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (diag, _) = login(&h.app, "w4diag").await;
    let (st, _, body) = send(
        &h.app,
        Method::GET,
        "/api/v1/topology",
        Some(&diag),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["hub"]["id"], "hub-default");
    assert_eq!(v["remote_hubs"].as_array().unwrap().len(), 1);
    assert_eq!(v["remote_hubs"][0]["name"], "standby-hub");
    let nodes = v["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0]["name"], "spoke-a");
    assert_eq!(nodes[0]["liveness_state"], "unknown");
    assert_eq!(nodes[0]["lan_cidr_count"], 1);
    assert_eq!(nodes[0]["lan_cidrs"][0], "192.168.50.0/24");
    let edges = v["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 3);
    assert_eq!(edges.iter().filter(|e| e["kind"] == "cluster").count(), 1);
    assert_eq!(edges.iter().filter(|e| e["kind"] == "hub_node").count(), 2);
    assert_eq!(v["counts"]["unknown"], 2);
    assert!(!body.contains("psk"));
}

#[tokio::test]
async fn diagnostics_console_embeds_csp_safe_svg_topology_bilingual() {
    let h = setup(None, None, 300, &["spoke-a", "spoke-b"], true).await;
    let (diag, _) = login(&h.app, "w4diag").await;
    let (st, headers, html) = send(
        &h.app,
        Method::GET,
        "/console/diagnostics?tab=topology",
        Some(&diag),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let csp = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("default-src 'self'"));
    assert!(!csp.contains("unsafe-inline"));
    let start = html
        .find("<svg class=\"sg-topology\"")
        .expect("svg embedded");
    let end = html[start..].find("</svg>").unwrap() + start;
    let svg = &html[start..end];
    assert!(!svg.contains("style="));
    assert!(!svg.contains("<script"));
    assert!(!html.contains("style="));
    assert!(svg.contains("spoke-a"));
    assert!(svg.contains("1 LAN: 192.168.50.0/24"));
    assert!(html.contains("Live Network Topology"));
    let (_, _, alerts_html) = send(
        &h.app,
        Method::GET,
        "/console/diagnostics?tab=alerts",
        Some(&diag),
        None,
        None,
    )
    .await;
    assert!(alerts_html.contains("data-alert-status=\"not_configured\""));
    assert!(!alerts_html.contains("data-alert-test-form"));
    assert!(!alerts_html.contains("<svg class=\"sg-topology\""));

    let (_, _, zh) = send(
        &h.app,
        Method::GET,
        "/console/diagnostics?lang=zh-CN&tab=topology",
        Some(&diag),
        None,
        None,
    )
    .await;
    assert!(zh.contains("实时网络拓扑"));
    assert!(zh.contains("图例"));
    let (_, _, zh_alerts) = send(
        &h.app,
        Method::GET,
        "/console/diagnostics?lang=zh-CN&tab=alerts",
        Some(&diag),
        None,
        None,
    )
    .await;
    assert!(zh_alerts.contains("未配置"));

    let (st, _, topo) = send(
        &h.app,
        Method::GET,
        "/console/topology",
        Some(&diag),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(topo.contains("<svg class=\"sg-topology\""));
    let (audit, _) = login(&h.app, "w4audit").await;
    assert_eq!(
        send(
            &h.app,
            Method::GET,
            "/console/topology",
            Some(&audit),
            None,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn diagnostics_console_empty_topology_state() {
    let h = setup(None, None, 300, &[], true).await;
    let (diag, _) = login(&h.app, "w4diag").await;
    let (_, _, html) = send(
        &h.app,
        Method::GET,
        "/console/diagnostics?tab=topology",
        Some(&diag),
        None,
        None,
    )
    .await;
    assert!(html.contains("data-topology-empty=\"true\""));
}

// ---------------------------------------------------------------------------
// Webhook alerting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_alert_is_hmac_signed_and_audited() {
    let rx = Receiver::start(200).await;
    let secret = b"synthetic-webhook-secret-0123456789".to_vec();
    let h = setup(Some(&rx.url), Some(secret.clone()), 300, &[], true).await;
    let (diag, csrf) = login(&h.app, "w4diag").await;

    let (_, _, html) = send(
        &h.app,
        Method::GET,
        "/console/diagnostics?tab=alerts",
        Some(&diag),
        None,
        None,
    )
    .await;
    assert!(html.contains("data-alert-status=\"configured\""));
    assert!(html.contains("data-alert-test-form"));
    assert!(html.contains("Send Test Alert"));
    assert!(html.contains("HMAC-SHA256 signed"));

    let (st, _, body) = send(
        &h.app,
        Method::POST,
        "/api/v1/alerts/test",
        Some(&diag),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let got = rx.wait_for(1).await;
    assert_eq!(got.len(), 1);
    let r = &got[0];
    let payload: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(payload["event_type"], "alert.test");
    assert_eq!(payload["hub_id"], "hub-default");
    let ts = r.header("X-Subgrid-Timestamp").unwrap();
    assert_eq!(ts, "1765000000");
    let sig = r.header("X-Subgrid-Signature-256").unwrap();
    assert_eq!(
        sig,
        sign_payload(&secret, ts.parse::<i64>().unwrap(), r.body.as_bytes())
    );
    assert_ne!(
        sig,
        sign_payload(
            b"wrong-secret-wrong-secret",
            ts.parse::<i64>().unwrap(),
            r.body.as_bytes()
        )
    );
    assert!(audit_actions(&h).contains(&"alert.webhook.test:ok".to_owned()));
}

#[tokio::test]
async fn test_alert_rbac_csrf_and_not_configured() {
    let rx = Receiver::start(200).await;
    let h = setup(Some(&rx.url), None, 300, &[], true).await;
    assert_eq!(
        send(
            &h.app,
            Method::POST,
            "/api/v1/alerts/test",
            None,
            None,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (audit, audit_csrf) = login(&h.app, "w4audit").await;
    assert_eq!(
        send(
            &h.app,
            Method::POST,
            "/api/v1/alerts/test",
            Some(&audit),
            Some(&audit_csrf),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (admin, admin_csrf) = login(&h.app, "w4admin").await;
    assert_eq!(
        send(
            &h.app,
            Method::POST,
            "/api/v1/alerts/test",
            Some(&admin),
            None,
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/alerts/test",
        Some(&admin),
        Some(&admin_csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let got = rx.wait_for(1).await;
    assert_eq!(got.len(), 1);
    assert!(got[0].header("X-Subgrid-Signature-256").is_none());
    assert!(got[0].header("X-Subgrid-Timestamp").is_some());

    // No-JS console form: bad CSRF rejected, good CSRF redirects with flash.
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/console/diagnostics/alerts/test",
        Some(&admin),
        None,
        Some("csrf_token=bogus".to_owned()),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, headers, _) = send(
        &h.app,
        Method::POST,
        "/console/diagnostics/alerts/test?lang=zh-CN",
        Some(&admin),
        None,
        Some(format!("csrf_token={admin_csrf}")),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let loc = headers[header::LOCATION].to_str().unwrap().to_owned();
    assert!(loc.contains("alert=sent"), "{loc}");
    let all = rx.wait_for(2).await;
    assert_eq!(
        all.len(),
        2,
        "{:?}",
        all.iter().map(|r| r.body.clone()).collect::<Vec<_>>()
    );
    let (_, _, page) = send(&h.app, Method::GET, &loc, Some(&admin), None, None).await;
    assert!(page.contains("data-alert-flash=\"sent\""));

    let h2 = setup(None, None, 300, &[], true).await;
    let (diag, csrf) = login(&h2.app, "w4diag").await;
    let (st, _, body) = send(
        &h2.app,
        Method::POST,
        "/api/v1/alerts/test",
        Some(&diag),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn failing_receiver_is_audited_as_failed() {
    let rx = Receiver::start(500).await;
    let h = setup(Some(&rx.url), None, 300, &[], true).await;
    let (diag, csrf) = login(&h.app, "w4diag").await;
    let (st, _, _) = send(
        &h.app,
        Method::POST,
        "/api/v1/alerts/test",
        Some(&diag),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert!(audit_actions(&h).contains(&"alert.webhook.test:failed".to_owned()));
}

#[tokio::test]
async fn peer_liveness_transitions_trigger_alerts_with_cooldown() {
    let rx = Receiver::start(200).await;
    let h = setup(Some(&rx.url), None, 300, &["spoke-a", "spoke-b"], true).await;
    let (diag, csrf) = login(&h.app, "w4diag").await;

    // Baseline online.
    let v = poll(&h, &diag, &csrf).await;
    assert_eq!(v["snapshots"][0]["liveness_state"], "online");

    // spoke-a goes offline (repeated polls drive hysteresis to offline).
    let mut offline_seen = false;
    for _ in 0..6 {
        h.clock.fetch_add(60, Ordering::SeqCst);
        set_peers(&h, &[false, true]);
        let v = poll(&h, &diag, &csrf).await;
        if v["snapshots"][0]["liveness_state"] == "offline" {
            offline_seen = true;
            break;
        }
    }
    assert!(offline_seen);
    let got = rx.wait_for(1).await;
    assert!(!got.is_empty(), "expected offline alert");
    let first: Value = serde_json::from_str(&got[0].body).unwrap();
    assert_eq!(first["event_type"], "peer.liveness.changed");
    assert_eq!(first["node_name"], "spoke-a");
    assert_eq!(first["peer_id"], h.nodes[0].1);
    assert_eq!(first["new_state"], "offline");
    assert!(first["previous_state"].is_string());
    assert!(first["root_cause_hint"].is_string());
    let count_after_drop = got.len();

    // Recovery of spoke-a -> online after the cooldown window: recovery alert.
    h.clock.fetch_add(400, Ordering::SeqCst);
    set_peers(&h, &[true, true]);
    let v = poll(&h, &diag, &csrf).await;
    assert_eq!(v["snapshots"][0]["liveness_state"], "online");
    let got = rx.wait_for(count_after_drop + 1).await;
    assert_eq!(got.len(), count_after_drop + 1);
    let rec: Value = serde_json::from_str(&got.last().unwrap().body).unwrap();
    assert_eq!(rec["node_name"], "spoke-a");
    assert_eq!(rec["new_state"], "online");

    // spoke-a drops again within cooldown: suppressed.
    let before = got.len();
    for _ in 0..6 {
        h.clock.fetch_add(20, Ordering::SeqCst);
        set_peers(&h, &[false, true]);
        poll(&h, &diag, &csrf).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        rx.all().len(),
        before,
        "flapping spoke-a must be suppressed"
    );

    // Different peer spoke-b drops within the same window: allowed.
    for _ in 0..6 {
        h.clock.fetch_add(10, Ordering::SeqCst);
        set_peers(&h, &[false, false]);
        poll(&h, &diag, &csrf).await;
    }
    let got = rx.wait_for(before + 1).await;
    assert_eq!(got.len(), before + 1);
    let b: Value = serde_json::from_str(&got.last().unwrap().body).unwrap();
    assert_eq!(b["node_name"], "spoke-b");
    assert!(
        audit_actions(&h)
            .iter()
            .any(|a| a == "alert.webhook.sent:ok")
    );
}

#[test]
fn alert_config_parsing_backward_compatible_and_validated() {
    let base = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("subgrid.example.toml"),
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!("subgrid-w4-cfg-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, extra: &str| {
        let p = dir.join(name);
        std::fs::write(&p, format!("{base}\n{extra}\n")).unwrap();
        p
    };
    let cfg = AppConfig::load(write("a.toml", "")).unwrap();
    assert!(cfg.alert_webhook_url().is_none());
    assert_eq!(cfg.server.alert_cooldown_secs, 300);

    let cfg = AppConfig::load(write(
        "b.toml",
        "[alerts]\nwebhook_url = \"https://hooks.example.com/sg\"\ncooldown_secs = 60",
    ))
    .unwrap();
    assert_eq!(
        cfg.alert_webhook_url(),
        Some("https://hooks.example.com/sg")
    );
    assert_eq!(cfg.server.alert_cooldown_secs, 60);

    assert!(AppConfig::load(write("c.toml", "[alerts]\nwebhook_url = \"ftp://x/y\"")).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn alert_secret_file_validation() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("subgrid-w4-secret-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("alert.secret");
    std::fs::write(&p, "short\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(crate::alerts::load_alert_secret(p.to_str().unwrap()).is_err());
    std::fs::write(&p, "0123456789abcdef-secret\n").unwrap();
    assert_eq!(
        crate::alerts::load_alert_secret(p.to_str().unwrap()).unwrap(),
        b"0123456789abcdef-secret".to_vec()
    );
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(crate::alerts::load_alert_secret(p.to_str().unwrap()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn hub_reload_rollback_triggers_webhook_alert() {
    use std::os::unix::fs::PermissionsExt;
    let rx = Receiver::start(200).await;
    let dir = std::env::temp_dir().join(format!("sg-w4r-{:08x}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("config.json");
    let uds_path = dir.join("s.sock");
    let check_bin = dir.join("fake-subnetrad.sh");
    std::fs::write(
        &check_bin,
        "#!/bin/sh\nif [ \"$1\" != \"--check\" ] || [ \"$2\" != \"--config\" ] || [ ! -f \"$3\" ]; then exit 2; fi\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&check_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let fail_next_status = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let listener = UnixListener::bind(&uds_path).unwrap();
    let cfg_for_uds = config_path.clone();
    let fail_flag = fail_next_status.clone();
    tokio::spawn(async move {
        let mut active_peers: Vec<Value> = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = String::new();
            let _ = stream.read_to_string(&mut buf).await;
            match buf.trim() {
                "reload" => {
                    if let Ok(raw) = std::fs::read_to_string(&cfg_for_uds)
                        && let Ok(parsed) = serde_json::from_str::<Value>(&raw)
                    {
                        active_peers = parsed["peers"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|p| {
                                json!({"id": p["id"], "name": p["name"], "endpoint": "",
                                       "endpoint_known": false, "allowed_src": p["allowed_src"],
                                       "lan_sources": [], "last_seen_wall_ns": 0,
                                       "last_seen_age_seconds": null, "online": false})
                            })
                            .collect();
                    }
                    let _ = stream.write_all(b"{\"ok\":true}\n").await;
                }
                _ => {
                    let peers = if fail_flag.swap(0, Ordering::SeqCst) == 1 {
                        Vec::new()
                    } else {
                        active_peers.clone()
                    };
                    let resp = json!({"schema_version": 1, "version": "0.10.0", "mode": "raw_direct",
                        "local_id": 1, "listen_port": 18020, "tun": "snr0", "peers": peers, "counters": {}});
                    let _ = stream.write_all(resp.to_string().as_bytes()).await;
                }
            }
            let _ = stream.shutdown().await;
        }
    });

    let mut h = setup(Some(&rx.url), None, 300, &["site-a"], false).await;
    h.state.cfg.default_hub.config_path = config_path.to_string_lossy().into_owned();
    h.state.cfg.default_hub.uds_socket = uds_path.to_string_lossy().into_owned();
    h.state.cfg.default_hub.subnetrad_bin = check_bin.to_string_lossy().into_owned();
    let app = build_router(h.state.clone());
    let (admin, csrf) = login(&app, "w4admin").await;

    let (st, _, body) = send(
        &app,
        Method::POST,
        "/api/v1/hub/reload",
        Some(&admin),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(rx.all().is_empty(), "successful reload must not alert");

    fail_next_status.store(1, Ordering::SeqCst);
    let (st, _, body) = send(
        &app,
        Method::POST,
        "/api/v1/hub/reload",
        Some(&admin),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY, "{body}");
    let got = rx.wait_for(1).await;
    assert_eq!(got.len(), 1);
    let ev: Value = serde_json::from_str(&got[0].body).unwrap();
    assert_eq!(ev["event_type"], "hub.reload.rolled_back");
    assert_eq!(ev["hub_id"], "hub-default");
    assert_eq!(ev["rollback_ok"], true);
    assert_eq!(ev["severity"], "critical");
    let _ = std::fs::remove_dir_all(&dir);
}

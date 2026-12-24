//! v0.2 Wave 3 tests: key status API/console panel, metrics static bearer token,
//! and bundle script SUBNETRAD_BIN / TUN_DEV parameterization.

use crate::config::{AppConfig, load_metrics_bearer_token};
use crate::http::{AppState, build_router};
use crate::security::PeerClientIp;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};
use subgrid_store::auth::NewOperator;
use subgrid_store::nodes::NewNode;
use subgrid_store::{ALL_CAPABILITIES, OperatorLevel, Store, now_unix};
use tower::ServiceExt;

struct Env {
    state: AppState,
    app: axum::Router,
    admin: String,
    operator: String,
    viewer: String,
}

fn mk_op(store: &mut Store, name: &str, level: OperatorLevel, now: i64) -> String {
    let op = store
        .create_operator(
            NewOperator {
                id: None,
                username: name.to_owned(),
                display_name: name.to_owned(),
                password: format!("synthetic-{name}-password"),
                access_level: level,
                capabilities: if level == OperatorLevel::Admin {
                    ALL_CAPABILITIES
                } else {
                    0
                },
                passkey_required: false,
                must_change_password: false,
            },
            now,
        )
        .unwrap();
    let s = store.create_session(&op, "password", 3600, now).unwrap();
    format!("subgrid_session={}", s.raw_token)
}

fn setup(metrics_token: Option<&str>) -> Env {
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
    let admin = mk_op(&mut store, "w3admin", OperatorLevel::Admin, now);
    let operator = mk_op(&mut store, "w3oper", OperatorLevel::Operator, now);
    let viewer = mk_op(&mut store, "w3viewer", OperatorLevel::Viewer, now);
    let mut state = AppState::with_keys(
        cfg,
        store,
        subgrid_core::crypto::MasterKey::generate(),
        subgrid_core::signing::HubSigningKey::generate(),
        "0.2.0-test",
    );
    state.metrics_bearer_token = metrics_token.map(|t| std::sync::Arc::new(t.to_owned()));
    let app = build_router(state.clone());
    Env {
        state,
        app,
        admin,
        operator,
        viewer,
    }
}

async fn get(
    app: &axum::Router,
    uri: &str,
    cookie: Option<&str>,
    authorization: Option<&str>,
    peer: Option<IpAddr>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut b = Request::builder().uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if let Some(a) = authorization {
        b = b.header(header::AUTHORIZATION, a);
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

fn remote() -> Option<IpAddr> {
    Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)))
}

fn add_node(store: &mut Store, mk: &subgrid_core::crypto::MasterKey, name: &str) {
    store
        .create_node(
            mk,
            NewNode {
                hub_id: "hub-default".to_owned(),
                name: name.to_owned(),
                display_name: name.to_owned(),
                node_type: subgrid_core::NodeType::GeneralHost,
                mtu: None,
                exports: vec![],
            },
            now_unix(),
        )
        .unwrap();
}

#[tokio::test]
async fn keys_status_api_shape_rbac_and_overlap() {
    let mut env = setup(None);
    assert_eq!(
        get(&env.app, "/api/v1/keys/status", None, None, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    for cookie in [&env.operator, &env.viewer] {
        assert_eq!(
            get(&env.app, "/api/v1/keys/status", Some(cookie), None, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    let (st, _, body) = get(
        &env.app,
        "/api/v1/keys/status",
        Some(&env.admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["active_signing_key_id"], env.state.signing_key.key_id());
    assert!(v["previous_signing_key_id"].is_null());
    assert_eq!(v["overlap_active"], false);
    assert_eq!(v["total_nodes"], 0);
    assert!(v["min_psk_version"].is_null());
    assert!(v["max_psk_version"].is_null());
    assert_eq!(v["versions"].as_array().unwrap().len(), 0);

    // Two nodes at psk_version 1 -> master-key rotation bumps them to 2 -> one new node at 1.
    {
        let mut store = env.state.store.lock().unwrap();
        let mk = env.state.master_key.clone();
        add_node(&mut store, &mk, "w3-a");
        add_node(&mut store, &mk, "w3-b");
        let new_mk = subgrid_core::crypto::MasterKey::generate();
        store
            .rotate_master_key(&mk, &new_mk, false, "test", now_unix())
            .unwrap();
        add_node(&mut store, &new_mk, "w3-c");
    }
    let prev = subgrid_core::signing::HubSigningKey::generate();
    env.state.previous_signing_key = Some(prev.clone());
    let app = build_router(env.state.clone());
    let (st, _, body) = get(&app, "/api/v1/keys/status", Some(&env.admin), None, None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["previous_signing_key_id"], prev.key_id());
    assert_eq!(v["overlap_active"], true);
    assert_eq!(v["total_nodes"], 3);
    assert_eq!(v["min_psk_version"], 1);
    assert_eq!(v["max_psk_version"], 2);
    let versions = v["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0]["version"], 1);
    assert_eq!(versions[0]["count"], 1);
    assert_eq!(versions[1]["version"], 2);
    assert_eq!(versions[1]["count"], 2);
}

#[tokio::test]
async fn console_operators_key_status_panel_is_admin_only_bilingual_and_csp_clean() {
    let env = setup(None);
    let active = env.state.signing_key.key_id();
    let (st, headers, html) = get(
        &env.app,
        "/console/operators?tab=keys",
        Some(&env.admin),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let csp = headers["content-security-policy"].to_str().unwrap();
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert!(html.contains("data-key-status"));
    assert!(html.contains("Key Status"));
    assert!(html.contains(&active));
    assert!(html.contains("GET /api/v1/keys/status"));
    assert!(!html.contains("<script>"));
    assert!(!html.contains(" style="));
    assert!(!html.contains("onclick"));

    let (_, _, zh) = get(
        &env.app,
        "/console/operators?lang=zh-CN&tab=keys",
        Some(&env.admin),
        None,
        None,
    )
    .await;
    assert!(zh.contains("密钥状态"));
    assert!(zh.contains("当前签名密钥 key_id"));

    for cookie in [&env.operator, &env.viewer] {
        let (st, _, html) = get(&env.app, "/console/operators", Some(cookie), None, None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(!html.contains("data-key-status"));
        assert!(!html.contains(&active));
    }
}

#[tokio::test]
async fn metrics_static_bearer_token_from_non_loopback_peer() {
    let token = "synthetic-metrics-token-0123456789";
    let env = setup(Some(token));
    let ok = format!("Bearer {token}");
    let lower = format!("bearer {token}");
    let (st, headers, body) = get(&env.app, "/metrics", None, Some(&ok), remote()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        headers[header::CONTENT_TYPE],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert!(body.contains("subgrid_build_info"));
    assert_eq!(
        get(&env.app, "/metrics", None, Some(&lower), remote())
            .await
            .0,
        StatusCode::OK
    );
    for bad in [
        Some("Bearer synthetic-metrics-token-012345678X"),
        Some("Bearer short"),
        Some("Bearer synthetic-metrics-token-0123456789-extra"),
        Some("Basic synthetic-metrics-token-0123456789"),
        Some("Bearer"),
        None,
    ] {
        assert_eq!(
            get(&env.app, "/metrics", None, bad, remote()).await.0,
            StatusCode::FORBIDDEN,
            "{bad:?}"
        );
    }
    // The bearer token is independent of the peer address.
    assert_eq!(
        get(&env.app, "/metrics", None, Some(&ok), None).await.0,
        StatusCode::OK
    );
    // Existing rules still hold: loopback ok, remote viewer session denied.
    assert_eq!(
        get(
            &env.app,
            "/metrics",
            None,
            None,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        get(&env.app, "/metrics", Some(&env.viewer), None, remote())
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Without a configured token, a Bearer header never grants access.
    let plain = setup(None);
    assert_eq!(
        get(&plain.app, "/metrics", None, Some(&ok), remote())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
}

#[test]
fn metrics_bearer_token_file_validation() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!(
        "subgrid-metrics-token-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, content: &str, mode: u32| {
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p.to_string_lossy().into_owned()
    };
    let good = write("good", "  synthetic-metrics-token-0123456789\n", 0o600);
    assert_eq!(
        load_metrics_bearer_token(&good).unwrap(),
        "synthetic-metrics-token-0123456789"
    );
    let ro = write("ro", "synthetic-metrics-token-0123456789", 0o400);
    assert!(load_metrics_bearer_token(&ro).is_ok());
    let loose = write("loose", "synthetic-metrics-token-0123456789", 0o644);
    assert!(
        load_metrics_bearer_token(&loose)
            .unwrap_err()
            .contains("0400 or 0600")
    );
    let short = write("short", "tooshort\n", 0o600);
    assert!(
        load_metrics_bearer_token(&short)
            .unwrap_err()
            .contains("at least 16")
    );
    let empty = write("empty", "\n", 0o600);
    assert!(load_metrics_bearer_token(&empty).is_err());
    let spaced = write("spaced", "synthetic metrics token 0123", 0o600);
    assert!(
        load_metrics_bearer_token(&spaced)
            .unwrap_err()
            .contains("whitespace")
    );
    assert!(load_metrics_bearer_token(dir.join("missing").to_str().unwrap()).is_err());

    let cfg_text = format!(
        "[server]\nconsole_bind = \"127.0.0.1:8443\"\ndatabase = \"data/x.db\"\nmetrics_bearer_token_path = \"{good}\"\n\n[ipam]\nsupernet = \"10.70.0.0/16\"\ndefault_hub_subnet = \"10.70.0.0/24\"\n\n[default_hub]\nid = \"hub-default\"\ndisplay_name = \"Default Hub\"\nendpoint = \"127.0.0.1:18020\"\nlisten_port = 18020\nuds_socket = \"/run/subnetra/subnetra.sock\"\nconfig_path = \"/etc/subnetra/config.json\"\n"
    );
    let cfg_path = dir.join("subgrid.toml");
    std::fs::write(&cfg_path, cfg_text).unwrap();
    let cfg = AppConfig::load(&cfg_path).unwrap();
    assert_eq!(
        cfg.server.metrics_bearer_token_path.as_deref(),
        Some(good.as_str())
    );
    assert!(
        AppConfig::builtin_default()
            .server
            .metrics_bearer_token_path
            .is_none()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bundle_scripts_parameterize_subnetrad_bin_and_tun_dev_and_pass_sh_n() {
    use subgrid_core::{SpokeBundleInput, SpokeScriptPlatform, render_spoke_provision_script};
    let input = SpokeBundleInput {
        hub_id: "hub-default".to_owned(),
        hub_local_id: 1,
        hub_endpoint: "198.51.100.10:18020".to_owned(),
        virtual_subnet: subgrid_core::Ipv4Cidr::parse_rfc1918("10.70.0.0/24").unwrap(),
        obfuscate: true,
        node_name: "w3-spoke".to_owned(),
        node_type: subgrid_core::NodeType::NetworkDevice,
        peer_id: 7,
        overlay_ip: subgrid_core::Ipv4Cidr::parse_rfc1918("10.70.0.7/32").unwrap(),
        mtu: 1420,
        psk: "11".repeat(32),
        local_routes: vec!["192.168.70.0/24".to_owned()],
        remote_routes: vec!["192.168.71.0/24".to_owned()],
    };
    for (platform, default_bin) in [
        (SpokeScriptPlatform::Openwrt, "/usr/bin/subnetrad"),
        (
            SpokeScriptPlatform::LinuxSystemd,
            "/usr/local/bin/subnetrad",
        ),
    ] {
        let script = render_spoke_provision_script(&input, platform).unwrap();
        assert!(
            script.contains(&format!(
                "SUBNETRAD_BIN=\"${{SUBNETRAD_BIN:-{default_bin}}}\""
            )),
            "{script}"
        );
        assert!(script.contains("TUN_DEV=\"${TUN_DEV:-subnetra0}\""));
        assert!(script.contains("SG_BIN=\"$SUBNETRAD_BIN\""));
        assert!(script.contains("dev \"$TUN_DEV\""));
        assert!(!script.contains("dev subnetra0"));
        if platform == SpokeScriptPlatform::Openwrt {
            assert!(script.contains("network.subnetra.device=\"$TUN_DEV\""));
        }
        let path = std::env::temp_dir().join(format!(
            "subgrid-w3-bundle-{}-{}.sh",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&path, &script).unwrap();
        for shell in ["sh", "dash"] {
            if std::process::Command::new(shell)
                .arg("-c")
                .arg("exit 0")
                .status()
                .is_err()
            {
                continue;
            }
            let out = std::process::Command::new(shell)
                .arg("-n")
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{shell} -n failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let _ = std::fs::remove_file(&path);
    }
}

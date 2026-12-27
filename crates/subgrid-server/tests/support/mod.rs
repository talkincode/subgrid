//! Deterministic supervisor and v1 datagram fixture for failure injection.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::UnixDatagram;

pub fn supervisor(socket: &Path, config: &Path) -> PathBuf {
    let helper = socket.with_extension("sh");
    fs::write(
        &helper,
        r#"#!/bin/sh
set -eu
case "$1" in
  restart) echo restart >> "$SUBNETRA_SOCK.log"; touch "$SUBNETRA_SOCK.start" ;;
  stop) rm -f "$SUBNETRA_SOCK" ;;
  *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let path = socket.to_owned();
    let config = config.to_owned();
    tokio::spawn(async move {
        let mut active = None::<UnixDatagram>;
        let mut buf = [0; 4096];
        loop {
            if fs::remove_file(path.with_extension("sock.start")).is_ok() {
                let _ = fs::remove_file(&path);
                active = Some(UnixDatagram::bind(&path).unwrap());
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let Some(dgram) = &active else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_millis(10), dgram.recv_from(&mut buf)).await
            else {
                continue;
            };
            assert_eq!(&buf[..n], b"status --json\n");
            let cfg: serde_json::Value =
                serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
            let mut peers = cfg["peers"].clone();
            for peer in peers.as_array_mut().unwrap() {
                peer.as_object_mut().unwrap().remove("psk");
            }
            let bad = fs::remove_file(path.with_extension("fail")).is_ok();
            let body = serde_json::json!({"schema_version":1,"version":"fixture","mode":"raw_direct","tun":"snr0",
                "local_id":if bad {0} else {1},"listen_port":cfg["listen_port"],"peers":peers,"counters":{}});
            dgram
                .send_to(body.to_string().as_bytes(), from.as_pathname().unwrap())
                .await
                .unwrap();
        }
    });
    helper
}

/// Setting SUBGRID_REAL_SUBNETRAD opts into an isolated Linux TUN run.
/// Never fall back to the fixture if the requested daemon fails.
pub fn backend(socket: &Path, config: &Path, validator: PathBuf) -> (PathBuf, PathBuf) {
    if let Some(bin) = std::env::var_os("SUBGRID_REAL_SUBNETRAD") {
        let helper =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/acceptance/supervisor.py");
        (PathBuf::from(bin), helper)
    } else {
        (validator, supervisor(socket, config))
    }
}

pub async fn check_and_stop(dir: &Path, config: &str, socket: &str) {
    let path = dir.join(socket);
    let status = subgrid_control::uds_status(&path, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(status.peers.len(), 1);
    assert_eq!(status.peers[0].name, "remote-site");
    if std::env::var_os("SUBGRID_REAL_SUBNETRAD").is_some() {
        println!("Live subnetrad {} confirmed after outage", status.version);
        let helper =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/acceptance/supervisor.py");
        assert!(
            std::process::Command::new(helper)
                .arg("stop")
                .env("SUBNETRA_SOCK", path)
                .env("SUBNETRA_CONFIG", dir.join(config))
                .status()
                .unwrap()
                .success()
        );
    }
}

pub fn seed_peer(
    store: &mut subgrid_store::Store,
    key: &subgrid_core::crypto::MasterKey,
    hub_id: &str,
) {
    store
        .create_node(
            key,
            subgrid_store::nodes::NewNode {
                hub_id: hub_id.to_owned(),
                name: "remote-site".into(),
                display_name: "Remote site".into(),
                node_type: subgrid_core::NodeType::GeneralHost,
                mtu: None,
                exports: vec![],
            },
            subgrid_store::now_unix(),
        )
        .unwrap();
}

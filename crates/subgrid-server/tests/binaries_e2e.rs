//! Real compiled-binary E2E tests for:
//! 1. `subgrid-ctl backup-verify` and `subgrid-ctl restore` (valid, tampered, stale vs `--allow-stale`)
//! 2. `subgrid-hub-agent sync-once` over real TLS 1.3 mTLS against a live `subgrid-server` process,
//!    including `0600` config write, `--check` + UDS reload, epoch persistence, and control-plane outage survival.

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use subgrid_core::cluster::{ClusterRole, HaPattern};
use subgrid_core::crypto::encode_hex;
use subgrid_core::signing::HubSigningKey;
use subgrid_store::cluster::NewRemoteHub;
use subgrid_store::{Store, now_unix};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};

fn server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_subgrid-server"))
}

/// Sibling-crate binaries have no `CARGO_BIN_EXE_*` variable, so always ask cargo to
/// (incrementally) build them in the same profile and target directory as this test.
/// Cargo is a no-op when the binary is already up to date, and rebuilds it when any
/// source changed, so a stale binary left over from an earlier checkout is never used.
fn ensure_sibling_bin(pkg: &str, bin: &str) -> PathBuf {
    static BUILT: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let server = server_bin();
    let target_dir = server.parent().expect("target dir").to_path_buf();
    let path = target_dir.join(bin);
    let mut built = BUILT.lock().unwrap_or_else(|e| e.into_inner());
    if built.iter().any(|b| b == bin) {
        return path;
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let mut cmd = Command::new(cargo);
    cmd.args(["build", "-p", pkg, "--bin", bin, "--manifest-path"])
        .arg(&manifest);
    // Mirror the profile of the server binary under test (target/<profile>/...).
    let profile_dir = target_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("debug");
    if profile_dir == "release" {
        cmd.arg("--release");
    }
    if let Some(root) = target_dir.parent().filter(|p| {
        p.file_name().and_then(|n| n.to_str()) != Some("target") || profile_dir != "debug"
    }) {
        // Handles CARGO_TARGET_DIR and cross-compilation target triples.
        let base = if matches!(profile_dir, "debug" | "release") {
            root.to_path_buf()
        } else {
            root.parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| root.to_path_buf())
        };
        cmd.arg("--target-dir").arg(base);
    }
    let status = cmd.status().expect("cargo build sibling binary");
    assert!(status.success(), "failed to build {bin}");
    assert!(
        path.exists(),
        "{bin} was not produced at {}",
        path.display()
    );
    built.push(bin.to_owned());
    path
}

/// Kills and reaps a spawned child process on drop, so a panicking assertion can never
/// leak `subgrid-server` or `subgrid-hub-agent` as an orphan process.
struct ChildGuard(std::process::Child);

impl ChildGuard {
    fn kill_and_wait(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl std::ops::Deref for ChildGuard {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ChildGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "subgrid-bin-e2e-{label}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn subgrid_ctl_binary_backup_verify_and_restore_e2e() {
    let ctl_bin = ensure_sibling_bin("subgrid-ctl", "subgrid-ctl");
    let tmp = make_temp_dir("ctl-bkp");
    let live_db = tmp.join("live.db");
    let bkp_dir = tmp.join("backups");
    fs::create_dir_all(&bkp_dir).unwrap();

    let signing_key = HubSigningKey::generate();
    let pubkey_hex = signing_key.public_key_hex();
    let now = now_unix();

    // Seed live database and create verified online backup at epoch 1 / rev 4.
    let created = {
        let store = Store::open(&live_db).unwrap();
        store
            .ensure_default_hub(
                "hub-default",
                "Default Hub",
                1,
                "127.0.0.1:18020",
                18020,
                "10.70.0.0/24",
                true,
                false,
                now,
            )
            .unwrap();
        store.set_hub_config_revision("hub-default", 4).unwrap();
        let created = store
            .create_verified_online_backup("hub-default", &bkp_dir, &signing_key, None, now)
            .unwrap();
        // Advance live DB to rev 9 and epoch 2 so the backup becomes stale relative to live DB.
        store.set_hub_config_revision("hub-default", 9).unwrap();
        store
            .bump_cluster_epoch("hub-default", "op-test", now + 5)
            .unwrap();
        created
    };

    // 1. Valid backup passes subgrid-ctl backup-verify (exit 0).
    let ok = Command::new(&ctl_bin)
        .args([
            "backup-verify",
            "--db",
            &created.db_path,
            "--manifest",
            &created.manifest_path,
            "--public-key",
            &pubkey_hex,
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "expected valid backup-verify to succeed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("actual_sha256"));

    // 2. Tampered backup fails subgrid-ctl backup-verify (exit non-zero).
    let tampered_db = bkp_dir.join("tampered.db");
    fs::copy(&created.db_path, &tampered_db).unwrap();
    let mut f = OpenOptions::new().append(true).open(&tampered_db).unwrap();
    f.write_all(b"tampered-bytes").unwrap();
    drop(f);
    let bad = Command::new(&ctl_bin)
        .args([
            "backup-verify",
            "--db",
            tampered_db.to_str().unwrap(),
            "--manifest",
            &created.manifest_path,
            "--public-key",
            &pubkey_hex,
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "tampered backup must exit non-zero");

    // 3. Stale backup restore without --allow-stale fails (exit non-zero).
    let stale_refused = Command::new(&ctl_bin)
        .args([
            "restore",
            "--backup-db",
            &created.db_path,
            "--manifest",
            &created.manifest_path,
            "--target-db",
            live_db.to_str().unwrap(),
            "--public-key",
            &pubkey_hex,
        ])
        .output()
        .unwrap();
    assert!(
        !stale_refused.status.success(),
        "stale restore without --allow-stale must be refused"
    );

    // 4. Stale backup restore WITH --allow-stale succeeds and rolls back live DB to rev 4 / epoch 1.
    let restored = Command::new(&ctl_bin)
        .args([
            "restore",
            "--backup-db",
            &created.db_path,
            "--manifest",
            &created.manifest_path,
            "--target-db",
            live_db.to_str().unwrap(),
            "--public-key",
            &pubkey_hex,
            "--allow-stale",
        ])
        .output()
        .unwrap();
    assert!(
        restored.status.success(),
        "restore with --allow-stale failed: {}",
        String::from_utf8_lossy(&restored.stderr)
    );

    let reopened = Store::open(&live_db).unwrap();
    assert_eq!(reopened.get_hub("hub-default").unwrap().config_revision, 4);
    assert_eq!(
        reopened
            .get_cluster_epoch("hub-default")
            .unwrap()
            .current_epoch,
        1
    );

    let _ = fs::remove_dir_all(&tmp);
}

fn free_loopback_port() -> u16 {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.local_addr().unwrap().port()
}

fn write_mode_0400(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
}

#[tokio::test]
async fn subgrid_hub_agent_binary_mtls_sync_once_and_outage_survival_e2e() {
    let srv_bin = server_bin();
    let agent_bin = ensure_sibling_bin("subgrid-hub-agent", "subgrid-hub-agent");
    let tmp = make_temp_dir("agent-mtls");

    // 1. Generate TLS 1.3 mTLS PKI with rcgen (CA, server cert, pinned client cert).
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(rcgen::DnType::CommonName, "Subgrid Binary E2E Cluster CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let mut cli_params = CertificateParams::new(vec!["hub-remote-e2e".to_owned()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();
    let cli_fp = encode_hex(&Sha256::digest(cli_cert.der().as_ref()));

    let ca_pem = tmp.join("ca.crt");
    let srv_pem = tmp.join("server.crt");
    let srv_key_pem = tmp.join("server.key");
    let cli_pem = tmp.join("client.crt");
    let cli_key_pem = tmp.join("client.key");
    fs::write(&ca_pem, ca_cert.pem()).unwrap();
    fs::write(&srv_pem, srv_cert.pem()).unwrap();
    write_mode_0400(&srv_key_pem, srv_key.serialize_pem().as_bytes());
    fs::write(&cli_pem, cli_cert.pem()).unwrap();
    write_mode_0400(&cli_key_pem, cli_key.serialize_pem().as_bytes());

    // 2. Write 0400 master.key & signing.key and seed SQLite DB with pinned remote hub.
    let master_key_path = tmp.join("master.key");
    let signing_key_path = tmp.join("signing.key");
    let mk_bytes: [u8; 32] = rand::random();
    let sk_bytes: [u8; 32] = rand::random();
    write_mode_0400(&master_key_path, encode_hex(&mk_bytes).as_bytes());
    write_mode_0400(&signing_key_path, encode_hex(&sk_bytes).as_bytes());
    let signing_key = HubSigningKey::load_file(&signing_key_path, true).unwrap();
    let pubkey_hex = signing_key.public_key_hex();

    let db_path = tmp.join("subgrid.db");
    let now = now_unix();
    {
        let store = Store::open(&db_path).unwrap();
        store
            .ensure_default_hub(
                "hub-default",
                "Default Hub",
                1,
                "127.0.0.1:18020",
                18020,
                "10.70.0.0/24",
                true,
                false,
                now,
            )
            .unwrap();
        store
            .register_remote_hub(
                NewRemoteHub {
                    hub_id: "hub-default".to_owned(),
                    name: "standby-bin-e2e".to_owned(),
                    cluster_role: ClusterRole::Standby,
                    ha_pattern: HaPattern::PatternA,
                    client_cert_fingerprint_sha256: cli_fp,
                    endpoint_url: "https://127.0.0.1:9443".to_owned(),
                },
                now,
            )
            .unwrap();
    }

    // 3. Write subgrid.toml and spawn the real compiled subgrid-server binary.
    let http_port = free_loopback_port();
    let mtls_port = free_loopback_port();
    let cfg_toml = tmp.join("subgrid.toml");
    fs::write(
        &cfg_toml,
        format!(
            r#"
[server]
console_bind = "127.0.0.1:{http_port}"
database = "{db}"
master_key_file = "{mk}"
signing_key_file = "{sk}"
cluster_mtls_bind = "127.0.0.1:{mtls_port}"
cluster_ca_file = "{ca}"
cluster_tls_cert_file = "{sc}"
cluster_tls_key_file = "{skp}"

[ipam]
supernet = "10.70.0.0/16"
default_hub_subnet = "10.70.0.0/24"

[default_hub]
id = "hub-default"
display_name = "Default Hub"
endpoint = "127.0.0.1:18020"
listen_port = 18020
uds_socket = "{uds}"
config_path = "{hcfg}"
"#,
            db = db_path.display(),
            mk = master_key_path.display(),
            sk = signing_key_path.display(),
            ca = ca_pem.display(),
            sc = srv_pem.display(),
            skp = srv_key_pem.display(),
            uds = tmp.join("hub-unused.sock").display(),
            hcfg = tmp.join("hub-unused.json").display(),
        ),
    )
    .unwrap();

    let mut srv_child = ChildGuard(
        Command::new(&srv_bin)
            .args(["--config", cfg_toml.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn subgrid-server"),
    );

    // Wait for both TCP ports to accept connections.
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(format!("127.0.0.1:{mtls_port}"))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 4. Start mock UDS listener and executable mock subnetrad script (--check exits 0).
    let uds_path = tmp.join("remote-subnetra.sock");
    let uds_listener = UnixListener::bind(&uds_path).unwrap();
    let reload_seen = Arc::new(AtomicBool::new(false));
    let reload_seen_bg = reload_seen.clone();
    let uds_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = uds_listener.accept().await else {
                break;
            };
            let flag = reload_seen_bg.clone();
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() {
                    let cmd = line.trim();
                    if cmd.starts_with("reload") {
                        flag.store(true, Ordering::SeqCst);
                        let _ = w.write_all(b"ok\n").await;
                    } else if cmd.starts_with("status") {
                        let _ = w
                            .write_all(b"{\"schema_version\":1,\"local_id\":1,\"peers\":[]}\n")
                            .await;
                    } else {
                        let _ = w.write_all(b"ok\n").await;
                    }
                }
            });
        }
    });

    let mock_subnetrad = tmp.join("mock-subnetrad.sh");
    fs::write(&mock_subnetrad, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&mock_subnetrad, fs::Permissions::from_mode(0o755)).unwrap();

    let agent_cfg_path = tmp.join("remote-config.json");
    let agent_state_path = tmp.join("remote-state.json");
    let mtls_url = format!("https://127.0.0.1:{mtls_port}");

    // 5. Run real compiled subgrid-hub-agent sync-once over TLS 1.3 mTLS!
    let sync_out = tokio::task::spawn_blocking({
        let agent_bin = agent_bin.clone();
        let mtls_url = mtls_url.clone();
        let ca_pem = ca_pem.clone();
        let cli_pem = cli_pem.clone();
        let cli_key_pem = cli_key_pem.clone();
        let pubkey_hex = pubkey_hex.clone();
        let agent_cfg_path = agent_cfg_path.clone();
        let agent_state_path = agent_state_path.clone();
        let uds_path = uds_path.clone();
        let mock_subnetrad = mock_subnetrad.clone();
        move || {
            Command::new(&agent_bin)
                .args([
                    "sync-once",
                    "--server",
                    &mtls_url,
                    "--ca-cert",
                    ca_pem.to_str().unwrap(),
                    "--client-cert",
                    cli_pem.to_str().unwrap(),
                    "--client-key",
                    cli_key_pem.to_str().unwrap(),
                    "--public-key",
                    &pubkey_hex,
                    "--config-path",
                    agent_cfg_path.to_str().unwrap(),
                    "--state-path",
                    agent_state_path.to_str().unwrap(),
                    "--uds-socket",
                    uds_path.to_str().unwrap(),
                    "--subnetrad-bin",
                    mock_subnetrad.to_str().unwrap(),
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();

    assert!(
        sync_out.status.success(),
        "subgrid-hub-agent sync-once failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sync_out.stdout),
        String::from_utf8_lossy(&sync_out.stderr)
    );
    assert!(agent_cfg_path.exists(), "config.json should be written");
    let cfg_mode = fs::metadata(&agent_cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(cfg_mode, 0o600, "config.json must have 0600 permissions");
    assert!(reload_seen.load(Ordering::SeqCst), "UDS reload must run");

    let state_json = fs::read_to_string(&agent_state_path).unwrap();
    assert!(state_json.contains("\"last_epoch\": 1") || state_json.contains("\"last_epoch\":1"));
    let live_cfg_before_outage = fs::read(&agent_cfg_path).unwrap();

    // 6. Kill subgrid-server to simulate a full control-plane outage, then run sync-once again.
    let _ = srv_child.kill();
    let _ = srv_child.wait();
    // Ensure port is closed
    let _ = TcpListener::bind(format!("127.0.0.1:{mtls_port}")).await;

    let outage_out = tokio::task::spawn_blocking(move || {
        Command::new(&agent_bin)
            .args([
                "sync-once",
                "--server",
                &mtls_url,
                "--ca-cert",
                ca_pem.to_str().unwrap(),
                "--client-cert",
                cli_pem.to_str().unwrap(),
                "--client-key",
                cli_key_pem.to_str().unwrap(),
                "--public-key",
                &pubkey_hex,
                "--config-path",
                agent_cfg_path.to_str().unwrap(),
                "--state-path",
                agent_state_path.to_str().unwrap(),
                "--uds-socket",
                uds_path.to_str().unwrap(),
                "--subnetrad-bin",
                mock_subnetrad.to_str().unwrap(),
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    assert_eq!(
        outage_out.status.code(),
        Some(3),
        "outage survival sync-once should exit 3 (OutageKeptLive): stdout={} stderr={}",
        String::from_utf8_lossy(&outage_out.stdout),
        String::from_utf8_lossy(&outage_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&outage_out.stdout).contains("outage_kept_live"),
        "expected outage_kept_live outcome JSON"
    );
    let live_cfg_after_outage = fs::read(tmp.join("remote-config.json")).unwrap();
    assert_eq!(
        live_cfg_before_outage, live_cfg_after_outage,
        "live config.json must remain untouched during control-plane outage"
    );

    uds_task.abort();
    let _ = fs::remove_dir_all(&tmp);
}

fn list_backup_pairs(dir: &Path) -> Vec<PathBuf> {
    let mut dbs: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            subgrid_store::backup::is_managed_backup_db_name(&name)
        })
        .collect();
    dbs.sort();
    dbs
}

#[test]
fn subgrid_server_binary_backup_once_creates_verifies_and_prunes_e2e() {
    let srv_bin = server_bin();
    let ctl_bin = ensure_sibling_bin("subgrid-ctl", "subgrid-ctl");
    let tmp = make_temp_dir("backup-once");
    let db_path = tmp.join("subgrid.db");
    let bkp_dir = tmp.join("backups");
    let signing_key_path = tmp.join("signing.key");
    let sk_bytes: [u8; 32] = rand::random();
    write_mode_0400(&signing_key_path, encode_hex(&sk_bytes).as_bytes());
    let pubkey_hex = HubSigningKey::load_file(&signing_key_path, true)
        .unwrap()
        .public_key_hex();

    {
        let store = Store::open(&db_path).unwrap();
        store
            .ensure_default_hub(
                "hub-default",
                "Default Hub",
                1,
                "127.0.0.1:18020",
                18020,
                "10.70.0.0/24",
                true,
                false,
                now_unix(),
            )
            .unwrap();
    }

    let cfg_toml = tmp.join("subgrid.toml");
    fs::write(
        &cfg_toml,
        format!(
            r#"
[server]
console_bind = "127.0.0.1:18443"
database = "{db}"
signing_key_file = "{sk}"
backup_dir = "{bk}"

[ipam]
supernet = "10.70.0.0/16"
default_hub_subnet = "10.70.0.0/24"

[default_hub]
id = "hub-default"
display_name = "Default Hub"
endpoint = "127.0.0.1:18020"
listen_port = 18020
uds_socket = "{tmp}/unused.sock"
config_path = "{tmp}/unused.json"
"#,
            db = db_path.display(),
            sk = signing_key_path.display(),
            bk = bkp_dir.display(),
            tmp = tmp.display(),
        ),
    )
    .unwrap();

    // Unrelated files in the backup dir must survive pruning.
    fs::create_dir_all(&bkp_dir).unwrap();
    let unrelated = bkp_dir.join("notes.txt");
    fs::write(&unrelated, b"keep me").unwrap();
    let live_copy = bkp_dir.join("subgrid.db");
    fs::write(&live_copy, b"not a managed backup").unwrap();

    let mut created_paths = Vec::new();
    for run in 1..=3 {
        let out = Command::new(&srv_bin)
            .args([
                "--config",
                cfg_toml.to_str().unwrap(),
                "--backup-once",
                "--retain",
                "2",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "run {run}: --backup-once failed: stdout={stdout} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("backup-once OK")
                && stdout.contains(&format!("schema=v{}", subgrid_store::LATEST_SCHEMA_VERSION)),
            "run {run}: unexpected summary: {stdout}"
        );
        let db = stdout
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("db="))
            .map(PathBuf::from)
            .expect("summary includes db=");
        let manifest = PathBuf::from(format!("{}.manifest.json", db.display()));
        assert!(
            db.is_file() && manifest.is_file(),
            "run {run}: pair missing"
        );
        for p in [&db, &manifest] {
            let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "run {run}: {} must be 0600", p.display());
        }
        let verify = Command::new(&ctl_bin)
            .args([
                "backup-verify",
                "--db",
                db.to_str().unwrap(),
                "--manifest",
                manifest.to_str().unwrap(),
                "--public-key",
                &pubkey_hex,
            ])
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "run {run}: backup-verify failed: {}",
            String::from_utf8_lossy(&verify.stderr)
        );
        created_paths.push((db, manifest));

        let pairs = list_backup_pairs(&bkp_dir);
        let expected = run.min(2) as usize;
        assert_eq!(
            pairs.len(),
            expected,
            "run {run}: expected {expected} backup pairs, found {pairs:?}"
        );
        std::thread::sleep(Duration::from_millis(1100));
    }

    // The oldest (first) pair was pruned; the two newest remain, including the just-created one.
    assert!(!created_paths[0].0.exists() && !created_paths[0].1.exists());
    assert!(created_paths[1].0.exists() && created_paths[1].1.exists());
    assert!(created_paths[2].0.exists() && created_paths[2].1.exists());
    assert!(
        unrelated.exists() && live_copy.exists(),
        "unrelated files must be kept"
    );
    let manifests = fs::read_dir(&bkp_dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".manifest.json")
        })
        .count();
    assert_eq!(manifests, 2, "exactly 2 manifests must remain");

    // Recorded in backup_records with no operator (system run).
    let records = Store::open(&db_path)
        .unwrap()
        .list_backup_records(10)
        .unwrap();
    assert_eq!(records.len(), 3);
    assert!(records.iter().all(|r| r.created_by_operator_id.is_none()));

    // --retain 0 disables pruning.
    let out = Command::new(&srv_bin)
        .args([
            "--config",
            cfg_toml.to_str().unwrap(),
            "--backup-once",
            "--retain",
            "0",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(list_backup_pairs(&bkp_dir).len(), 3);

    // Missing signing_key_file must fail non-zero and create nothing.
    let before = list_backup_pairs(&bkp_dir).len();
    let cfg_nokey = tmp.join("subgrid-nokey.toml");
    fs::write(
        &cfg_nokey,
        format!(
            "[server]\nconsole_bind = \"127.0.0.1:18443\"\ndatabase = \"{}\"\nbackup_dir = \"{}\"\n\n[ipam]\nsupernet = \"10.70.0.0/16\"\ndefault_hub_subnet = \"10.70.0.0/24\"\n\n[default_hub]\nid = \"hub-default\"\ndisplay_name = \"Default Hub\"\nendpoint = \"127.0.0.1:18020\"\nlisten_port = 18020\nuds_socket = \"{tmp}/unused.sock\"\nconfig_path = \"{tmp}/unused.json\"\n",
            db_path.display(),
            bkp_dir.display(),
            tmp = tmp.display(),
        ),
    )
    .unwrap();
    let nokey = Command::new(&srv_bin)
        .args(["--config", cfg_nokey.to_str().unwrap(), "--backup-once"])
        .output()
        .unwrap();
    assert!(
        !nokey.status.success(),
        "--backup-once without signing_key_file must fail"
    );
    assert!(String::from_utf8_lossy(&nokey.stderr).contains("signing_key_file"));
    assert_eq!(list_backup_pairs(&bkp_dir).len(), before);

    // Missing database must fail rather than silently creating an empty DB.
    let missing_db = tmp.join("missing.db");
    let cfg_nodb = tmp.join("subgrid-nodb.toml");
    fs::write(
        &cfg_nodb,
        format!(
            "[server]\nconsole_bind = \"127.0.0.1:18443\"\ndatabase = \"{}\"\nsigning_key_file = \"{}\"\n\n[ipam]\nsupernet = \"10.70.0.0/16\"\ndefault_hub_subnet = \"10.70.0.0/24\"\n\n[default_hub]\nid = \"hub-default\"\ndisplay_name = \"Default Hub\"\nendpoint = \"127.0.0.1:18020\"\nlisten_port = 18020\nuds_socket = \"{tmp}/unused.sock\"\nconfig_path = \"{tmp}/unused.json\"\n",
            missing_db.display(),
            signing_key_path.display(),
            tmp = tmp.display(),
        ),
    )
    .unwrap();
    let nodb = Command::new(&srv_bin)
        .args(["--config", cfg_nodb.to_str().unwrap(), "--backup-once"])
        .output()
        .unwrap();
    assert!(!nodb.status.success());
    assert!(!missing_db.exists());

    let _ = fs::remove_dir_all(&tmp);
}

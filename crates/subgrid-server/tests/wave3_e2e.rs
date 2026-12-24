//! Real-binary E2E tests for v0.2 Wave 3:
//! - `<database>.lock` live-server guard refusing `--rotate-master-key` (and a second server).
//! - `key.signing.rollover_detected` audit event across restarts with a changed signing key.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use subgrid_core::signing::HubSigningKey;
use subgrid_store::Store;

struct ChildGuard(Child);

impl ChildGuard {
    fn stop(&mut self) {
        // Graceful SIGTERM first so the server checkpoints and releases the lock cleanly.
        #[cfg(unix)]
        {
            let _ = Command::new("kill")
                .args(["-TERM", &self.0.id().to_string()])
                .status();
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if matches!(self.0.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_subgrid-server")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "subgrid-w3-{label}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_key(path: &Path, seed: u8) {
    fs::write(path, format!("{}\n", format!("{seed:02x}").repeat(32))).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn write_config(dir: &Path, port: u16, signing: &Path, previous: Option<&Path>) -> PathBuf {
    let prev = previous
        .map(|p| format!("signing_key_previous_path = \"{}\"\n", p.display()))
        .unwrap_or_default();
    let cfg = dir.join("subgrid.toml");
    fs::write(
        &cfg,
        format!(
            "[server]\nconsole_bind = \"127.0.0.1:{port}\"\ndatabase = \"{db}\"\nmaster_key_file = \"{mk}\"\nsigning_key_file = \"{sk}\"\n{prev}diagnostics_poll_interval_secs = 0\nhygiene_sweep_interval_secs = 0\n\n[ipam]\nsupernet = \"10.70.0.0/16\"\ndefault_hub_subnet = \"10.70.0.0/24\"\n\n[default_hub]\nid = \"hub-default\"\ndisplay_name = \"Default Hub\"\nendpoint = \"127.0.0.1:18020\"\nlisten_port = 18020\nuds_socket = \"{uds}\"\nconfig_path = \"{hcfg}\"\n",
            db = dir.join("subgrid.db").display(),
            mk = dir.join("master.key").display(),
            sk = signing.display(),
            uds = dir.join("unused.sock").display(),
            hcfg = dir.join("unused.json").display(),
        ),
    )
    .unwrap();
    cfg
}

fn start_server(cfg: &Path, port: u16) -> ChildGuard {
    let child = Command::new(bin())
        .args(["--config", cfg.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn subgrid-server");
    let guard = ChildGuard(child);
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return guard;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("subgrid-server did not start listening on {port}");
}

fn rollover_events(db: &Path) -> Vec<String> {
    let store = Store::open(db).unwrap();
    store
        .list_audit_events(500, Some("key.signing.rollover_detected"))
        .unwrap()
        .into_iter()
        .map(|e| e.detail)
        .collect()
}

#[test]
fn rotate_master_key_refuses_while_live_server_holds_database_lock() {
    let dir = temp_dir("lock");
    write_key(&dir.join("master.key"), 0x11);
    write_key(&dir.join("master.key.new"), 0x22);
    write_key(&dir.join("signing.key"), 0x33);
    let port = free_port();
    let cfg = write_config(&dir, port, &dir.join("signing.key"), None);
    // Create the database with a first short-lived start.
    {
        let mut s = start_server(&cfg, port);
        s.stop();
    }
    let lock_path = dir.join("subgrid.db.lock");
    assert!(lock_path.exists(), "server must create <db>.lock");

    let new_key_str = dir.join("master.key.new").to_string_lossy().into_owned();
    let rotate = |extra: &[&str]| {
        let mut args = vec![
            "--config",
            cfg.to_str().unwrap(),
            "--rotate-master-key",
            "--new-master-key",
            new_key_str.as_str(),
        ];
        args.extend_from_slice(extra);
        Command::new(bin()).args(&args).output().unwrap()
    };

    let mut server = start_server(&cfg, port);
    for extra in [&[][..], &["--dry-run"][..]] {
        let out = rotate(extra);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "rotation must be refused while live: {extra:?}"
        );
        assert!(err.contains("stop subgrid-server first"), "{err}");
        assert!(err.contains("subgrid.db.lock"), "{err}");
    }
    // Generating a new key is refused before the key file is written.
    let gen_path = dir.join("master.key.generated");
    let out = Command::new(bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--rotate-master-key",
            "--generate-new-master-key",
            gen_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        !gen_path.exists(),
        "no key file may be written when refused"
    );

    // A second server instance on the same database is refused too.
    let second_port = free_port();
    let second_cfg_text = fs::read_to_string(&cfg).unwrap().replace(
        &format!("127.0.0.1:{port}"),
        &format!("127.0.0.1:{second_port}"),
    );
    let second_cfg = dir.join("second.toml");
    fs::write(&second_cfg, second_cfg_text).unwrap();
    let out = Command::new(bin())
        .args(["--config", second_cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("another subgrid-server appears to be running")
    );

    // After graceful stop the lock is released and rotation succeeds.
    server.stop();
    let out = rotate(&["--dry-run"]);
    assert!(
        out.status.success(),
        "dry-run after stop failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = rotate(&[]);
    assert!(
        out.status.success(),
        "rotation after stop failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn signing_key_rollover_is_audited_across_restarts_but_not_on_unchanged_restart() {
    let dir = temp_dir("rollover");
    write_key(&dir.join("master.key"), 0x11);
    write_key(&dir.join("signing.key"), 0x33);
    write_key(&dir.join("signing.key.next"), 0x44);
    let db = dir.join("subgrid.db");
    let kid = |p: &Path| HubSigningKey::load_file(p, true).unwrap().key_id();
    let first = kid(&dir.join("signing.key"));
    let next = kid(&dir.join("signing.key.next"));
    assert_ne!(first, next);

    let boot = |signing: &Path, previous: Option<&Path>| {
        let port = free_port();
        let cfg = write_config(&dir, port, signing, previous);
        let mut s = start_server(&cfg, port);
        s.stop();
    };

    // First boot: stored without a spurious rollover event.
    boot(&dir.join("signing.key"), None);
    assert!(rollover_events(&db).is_empty());
    assert_eq!(
        Store::open(&db)
            .unwrap()
            .get_metadata("active_signing_key_id")
            .unwrap()
            .as_deref(),
        Some(first.as_str())
    );

    // Unchanged restart: no event.
    boot(&dir.join("signing.key"), None);
    assert!(rollover_events(&db).is_empty());

    // Changed active signing key (overlap window with previous): exactly one event.
    boot(
        &dir.join("signing.key.next"),
        Some(&dir.join("signing.key")),
    );
    let events = rollover_events(&db);
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].contains(&format!("previous_key_id={first}")));
    assert!(events[0].contains(&format!("new_key_id={next}")));

    // Restart with the same (new) key: still exactly one event.
    boot(
        &dir.join("signing.key.next"),
        Some(&dir.join("signing.key")),
    );
    assert_eq!(rollover_events(&db).len(), 1);
    let _ = fs::remove_dir_all(&dir);
}

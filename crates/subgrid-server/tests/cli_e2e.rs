//! End-to-end CLI tests for `subgrid-server --version`, `--self-check`,
//! invalid config exit code, and `--bootstrap-admin`.

use std::fs;
use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_subgrid-server")
}

#[test]
fn cli_version_and_self_check_succeed_and_invalid_config_exits_nonzero() {
    let ver = Command::new(bin_path()).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_out.contains("subgrid-server v"));

    let check = Command::new(bin_path())
        .arg("--self-check")
        .output()
        .unwrap();
    assert!(check.status.success());
    let check_out = String::from_utf8_lossy(&check.stdout);
    assert!(check_out.contains("self-check OK"));
    assert!(check_out.contains(&format!("schema=v{}", subgrid_store::LATEST_SCHEMA_VERSION)));

    // Invalid CGNAT subnet must fail self-check and exit non-zero without starting listener.
    let dir = std::env::temp_dir().join(format!("subgrid-cli-e2e-{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let bad_cfg = dir.join("bad.toml");
    fs::write(
        &bad_cfg,
        r#"
[server]
console_bind = "127.0.0.1:8443"
database = "data/test.db"

[ipam]
supernet = "100.64.0.0/16"
default_hub_subnet = "100.64.0.0/24"

[default_hub]
id = "hub-bad"
display_name = "Bad Hub"
endpoint = "127.0.0.1:18020"
listen_port = 18020
uds_socket = "/run/subnetra/subnetra.sock"
config_path = "/etc/subnetra/config.json"
"#,
    )
    .unwrap();

    let bad = Command::new(bin_path())
        .args(["--config", bad_cfg.to_str().unwrap(), "--self-check"])
        .output()
        .unwrap();
    assert!(!bad.status.success());

    // Bootstrap admin against a temporary SQLite database.
    let db_path = dir.join("bootstrap.db");
    let good_cfg = dir.join("good.toml");
    fs::write(
        &good_cfg,
        format!(
            r#"
[server]
console_bind = "127.0.0.1:8443"
database = "{}"

[ipam]
supernet = "10.70.0.0/16"
default_hub_subnet = "10.70.0.0/24"

[default_hub]
id = "hub-default"
display_name = "Default Hub"
endpoint = "127.0.0.1:18020"
listen_port = 18020
uds_socket = "/run/subnetra/subnetra.sock"
config_path = "/etc/subnetra/config.json"
"#,
            db_path.display()
        ),
    )
    .unwrap();

    let boot = Command::new(bin_path())
        .args([
            "--config",
            good_cfg.to_str().unwrap(),
            "--bootstrap-admin",
            "--username",
            "bootadmin",
            "--display-name",
            "Boot Admin",
        ])
        .env("SUBGRID_BOOTSTRAP_PASSWORD", "synthetic-boot-pass-99")
        .output()
        .unwrap();
    assert!(
        boot.status.success(),
        "bootstrap failed: {}",
        String::from_utf8_lossy(&boot.stderr)
    );
    assert!(
        String::from_utf8_lossy(&boot.stdout).contains("bootstrapped admin operator 'bootadmin'")
    );

    let _ = fs::remove_dir_all(&dir);
}

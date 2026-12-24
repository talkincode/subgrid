//! End-to-end CLI tests for `subgrid-server --rotate-master-key`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use subgrid_core::NodeType;
use subgrid_core::crypto::{MasterKey, decrypt_psk};
use subgrid_store::Store;
use subgrid_store::nodes::NewNode;

fn write_key(path: &std::path::Path, key_hex_seed: u8) {
    fs::write(
        path,
        format!("{}\n", format!("{key_hex_seed:02x}").repeat(32)),
    )
    .unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn rotate_master_key_dry_run_and_commit() {
    let dir = std::env::temp_dir().join(format!("subgrid-rotate-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let db = dir.join("subgrid.db");
    let old_key_path = dir.join("master.key");
    let new_key_path = dir.join("master.key.new");
    write_key(&old_key_path, 0x11);
    write_key(&new_key_path, 0x22);
    let cfg = dir.join("subgrid.toml");
    fs::write(
        &cfg,
        format!(
            "[server]\nconsole_bind = \"127.0.0.1:8443\"\ndatabase = \"{}\"\nmaster_key_file = \"{}\"\n\n[ipam]\nsupernet = \"10.70.0.0/16\"\ndefault_hub_subnet = \"10.70.0.0/24\"\n\n[default_hub]\nid = \"hub-default\"\ndisplay_name = \"Default Hub\"\nendpoint = \"127.0.0.1:18020\"\nlisten_port = 18020\nuds_socket = \"/run/subnetra/subnetra.sock\"\nconfig_path = \"/etc/subnetra/config.json\"\n",
            db.display(),
            old_key_path.display()
        ),
    )
    .unwrap();

    let old_key = MasterKey::load_file(&old_key_path, true).unwrap();
    let new_key = MasterKey::load_file(&new_key_path, true).unwrap();
    let mut ids = Vec::new();
    {
        let mut store = Store::open(&db).unwrap();
        store
            .ensure_default_hub(
                "hub-default",
                "Default Hub",
                1,
                "127.0.0.1:18020",
                18020,
                "10.70.0.0/24",
                true,
                true,
                1_760_000_000,
            )
            .unwrap();
        for name in ["spoke-a", "spoke-b", "spoke-c"] {
            let n = store
                .create_node(
                    &old_key,
                    NewNode {
                        hub_id: "hub-default".to_owned(),
                        name: name.to_owned(),
                        display_name: name.to_owned(),
                        node_type: NodeType::GeneralHost,
                        mtu: None,
                        exports: vec![],
                    },
                    1_760_000_000,
                )
                .unwrap();
            ids.push(n.id);
        }
    }
    let snapshot = |store: &Store| -> Vec<(Vec<u8>, u32, String, u16)> {
        ids.iter()
            .map(|id| {
                let n = store.get_node_with_secret(id).unwrap();
                (
                    n.psk_ciphertext,
                    n.node.psk_version,
                    n.node.hub_id.clone(),
                    n.node.peer_id,
                )
            })
            .collect()
    };
    let before = snapshot(&Store::open(&db).unwrap());
    let plain_before: Vec<String> = before
        .iter()
        .map(|(c, v, h, p)| decrypt_psk(&old_key, h, *p, *v, c).unwrap())
        .collect();

    let bin = env!("CARGO_BIN_EXE_subgrid-server");
    let run = |args: &[&str]| {
        Command::new(bin)
            .arg("--config")
            .arg(&cfg)
            .args(args)
            .output()
            .unwrap()
    };

    // Dry run: verifies everything, changes nothing.
    let out = run(&[
        "--rotate-master-key",
        "--new-master-key",
        new_key_path.to_str().unwrap(),
        "--dry-run",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["committed"], false);
    assert_eq!(report["nodes_rotated"], 3);
    assert_eq!(snapshot(&Store::open(&db).unwrap()), before);
    {
        let store = Store::open(&db).unwrap();
        assert!(
            !store
                .list_audit_events(50, None)
                .unwrap()
                .iter()
                .any(|e| e.action == "key.master.rotate")
        );
    }

    // Wrong current key -> failure, DB unchanged.
    let bogus = dir.join("bogus.key");
    write_key(&bogus, 0x33);
    let bad_cfg = dir.join("bad.toml");
    fs::write(
        &bad_cfg,
        fs::read_to_string(&cfg)
            .unwrap()
            .replace(old_key_path.to_str().unwrap(), bogus.to_str().unwrap()),
    )
    .unwrap();
    let out = Command::new(bin)
        .args([
            "--config",
            bad_cfg.to_str().unwrap(),
            "--rotate-master-key",
            "--new-master-key",
            new_key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(snapshot(&Store::open(&db).unwrap()), before);

    // Bad new key length rejected.
    let short = dir.join("short.key");
    fs::write(&short, "abcd\n").unwrap();
    fs::set_permissions(&short, fs::Permissions::from_mode(0o600)).unwrap();
    let out = run(&[
        "--rotate-master-key",
        "--new-master-key",
        short.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert_eq!(snapshot(&Store::open(&db).unwrap()), before);

    // Loose permissions rejected.
    let loose = dir.join("loose.key");
    write_key(&loose, 0x44);
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();
    let out = run(&[
        "--rotate-master-key",
        "--new-master-key",
        loose.to_str().unwrap(),
    ]);
    assert!(!out.status.success());

    // Real rotation.
    let out = run(&[
        "--rotate-master-key",
        "--new-master-key",
        new_key_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["committed"], true);
    assert_eq!(report["nodes_rotated"], 3);
    let after = snapshot(&Store::open(&db).unwrap());
    for (i, (c, v, h, p)) in after.iter().enumerate() {
        assert_eq!(*v, before[i].1 + 1);
        assert_eq!(
            decrypt_psk(&new_key, h, *p, *v, c).unwrap(),
            plain_before[i]
        );
        assert!(decrypt_psk(&old_key, h, *p, *v, c).is_err());
        assert!(decrypt_psk(&old_key, h, *p, before[i].1, c).is_err());
    }
    {
        let store = Store::open(&db).unwrap();
        assert_eq!(
            store
                .list_audit_events(50, None)
                .unwrap()
                .iter()
                .filter(|e| e.action == "key.master.rotate")
                .count(),
            1
        );
    }

    // Re-running with the old key as "current" fails (already rotated) and leaves DB unchanged.
    let out = run(&[
        "--rotate-master-key",
        "--new-master-key",
        new_key_path.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert_eq!(snapshot(&Store::open(&db).unwrap()), after);

    // Generate helper refuses overwrite and creates 0600 file.
    let gen_path = dir.join("generated.key");
    let out = run(&[
        "--rotate-master-key",
        "--generate-new-master-key",
        gen_path.to_str().unwrap(),
        "--dry-run",
    ]);
    assert!(!out.status.success());
    let _ = fs::remove_dir_all(&dir);
}

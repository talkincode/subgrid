"""Destructive only inside a fresh, isolated systemd acceptance container."""
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import time
from urllib.request import urlopen

from fleet import attach, start
from subnetra import BIN, api, apply, children, net, ping, run, spaces


def spoke_traffic(cfg, peer):
    # Move the relay and the other spoke into independent network namespaces.
    lab = Path("/run/sg-disposable-net")
    lab.mkdir()
    (lab / "relay.json").write_bytes(cfg.read_bytes())
    cfg.unlink()
    run("ip", "link", "add", "sw", "type", "bridge")
    run("ip", "link", "set", "sw", "up")
    run("ip", "addr", "add", "192.0.2.3/24", "dev", "sw")
    attach("relay", "192.0.2.1")
    children.append(
        sp.Popen(
            net("relay", BIN, "--config", lab / "relay.json"),
            env=dict(os.environ, SUBNETRA_SOCK=str(lab / "relay.sock")),
        )
    )
    start(lab, 4, peer)

    def traffic():
        # Site-owned address plan, separate from the daemon and guard units.
        run("ip", "link", "set", "snr0", "up")
        run("ip", "addr", "add", "10.70.0.3/32", "dev", "snr0")
        run("ip", "route", "add", "10.70.0.0/24", "dev", "snr0")
        sp.run(
            net("site4", "ping", "-nqc1", "-W1", "10.70.0.3"),
            timeout=3,
            stdout=sp.DEVNULL,
        )
        run("ping", "-nqc2", "-W1", "10.70.0.4")
        ping("site4", "10.70.0.4", "10.70.0.3", False)

    return traffic


def ctl(*args, ok=True):
    result = sp.run(["systemctl", *args], timeout=30)
    assert (result.returncode == 0) == ok, args


def install(src, target, mode="0644"):
    run("install", "-Dm" + mode, src, target)


def private(path, text, owner="subgrid"):
    path.write_text(text)
    run("chown", owner + ":" + owner, path)
    path.chmod(0o600)


def check_metrics(clock, service):
    with urlopen("http://127.0.0.1:18443/metrics", timeout=4) as r:
        body = r.read().decode().splitlines()
    summary = api("GET", "/api/v1/security")
    rows = {c["kind"]: c["status"] for c in summary["checks"]}
    for kind, ok in [("clock", clock), ("service", service)]:
        assert rows[kind] == ("verified" if ok else "unavailable"), (kind, rows)
    if clock and service:
        assert rows["hub_policy"] == "verified", rows
        assert 'subgrid_security_checks{kind="hub_policy",status="verified"} 1' in body
    for name, value in [
        ("receipt_fresh", 1),
        ("clock_ok", clock),
        ("service_ok", service),
    ]:
        assert f"subgrid_host_{name} {value}" in body, name


def exercise():
    units = Path("/etc/systemd/system")
    src = Path("/units")
    config = Path("/etc/subnetra")
    settings = Path("/etc/subgrid")
    guard = Path("/var/lib/subgrid-guard")
    if (
        not __debug__
        or not Path("/run/sg-disposable").is_file()
        or Path("/run/systemd/container").read_text().strip() != "docker"
        or set(os.listdir("/sys/class/net")) != {"lo"}
        or any(
            p.exists()
            for p in [
                config,
                settings,
                guard,
                Path("/var/lib/subgrid"),
                units / "subnetrad.service",
            ]
        )
    ):
        raise SystemExit("requires a new disposable loopback-only systemd lab")
    os.umask(0o077)
    for user in ("subgrid", "subnetra-spoke"):
        run("useradd", "-r", "-U", "-M", "-s", "/usr/sbin/nologin", user)
    for path in (settings, config, Path("/run/subnetra"), Path("/var/lib/subgrid")):
        run("install", "-d", "-m0700", "-o", "subgrid", "-g", "subgrid", path)
    install("/net/subnetrad", "/usr/local/bin/subnetrad", "0755")
    install(src / "subgrid-server", "/usr/local/bin/subgrid-server", "0755")
    for name in (
        "subgrid-host",
        "subgrid-subnetrad",
        "subgrid-hub-policy",
        "subgrid-guard",
        "subgrid-receive",
    ):
        install(src / name, Path("/usr/local/libexec") / name, "0755")
    for name in (
        "subnetrad.service",
        "subgrid-server.service",
        "subgrid-hub-policy.service",
        "subgrid-hub-policy.timer",
        "subgrid-host@.service",
        "subgrid-host@.timer",
        "subnetrad-spoke.service",
        "subgrid-guard-restore.service",
        "subgrid-guard.service",
    ):
        install(src / name, units / name)
    install(
        src / "subgrid-guard-credential.conf",
        units / "subgrid-guard.service.d/20-credential.conf",
    )
    install(
        src / "subnetrad-hub-assurance.conf",
        units / "subnetrad.service.d/20-assurance.conf",
    )
    install(
        src / "subnetrad-hub-policy.conf", units / "subnetrad.service.d/30-policy.conf"
    )
    install(
        src / "60-subgrid-subnetrad.rules",
        "/etc/polkit-1/rules.d/60-subgrid-subnetrad.rules",
    )
    for key in ("master", "signing"):
        private(settings / key, secrets.token_hex(32))
        (settings / key).chmod(0o400)
    private(settings / "hub-drops.json", "[]")
    private(
        settings / "subgrid.toml",
        """[server]
console_bind = "127.0.0.1:18443"
database = "/var/lib/subgrid/test.db"
master_key_file = "/etc/subgrid/master"
signing_key_file = "/etc/subgrid/signing"
managed_host_checks = true
managed_policy_checks = true
[ipam]
supernet = "10.70.0.0/16"
default_hub_subnet = "10.70.0.0/24"
reserve_probe_slot = true
[default_hub]
id = "hub-default"
display_name = "Lab"
endpoint = "192.0.2.1:18020"
listen_port = 18020
uds_socket = "/run/subnetra/subnetra.sock"
config_path = "/etc/subnetra/config.json"
subnetrad_bin = "/usr/local/bin/subnetrad"
supervisor = "/usr/local/libexec/subgrid-subnetrad"
""",
    )
    admin_pw = secrets.token_hex(20)
    sp.run(
        [
            "runuser",
            "-u",
            "subgrid",
            "--",
            "/usr/local/bin/subgrid-server",
            "--config",
            settings / "subgrid.toml",
            "--bootstrap-admin",
            "--username",
            "admin",
            "--display-name",
            "Test Admin",
        ],
        env=dict(os.environ, SUBGRID_BOOTSTRAP_PASSWORD=admin_pw),
        check=True,
    )
    ctl("daemon-reload")

    def start_controller():
        ctl("start", "subgrid-server")
        for _ in range(50):
            try:
                api(
                    "POST",
                    "/api/v1/auth/login",
                    {"username": "admin", "password": admin_pw},
                )
                return
            except ConnectionRefusedError:
                time.sleep(0.1)
        raise AssertionError("controller startup timed out")

    start_controller()
    node = api(
        "POST",
        "/api/v1/nodes",
        {"name": "branch", "display_name": "Branch", "node_type": "general_host"},
        201,
    )["node"]["id"]
    other = api(
        "POST",
        "/api/v1/nodes",
        {"name": "other", "display_name": "Other", "node_type": "general_host"},
        201,
    )["node"]["id"]
    apply()
    ctl("start", "subgrid-hub-policy")
    unit = "subgrid-host@subgrid.service"
    ctl("start", unit)
    check_metrics(1, 1)
    assert (
        sp.run(
            [
                "runuser",
                "-u",
                "nobody",
                "--",
                "test",
                "-r",
                "/run/subnetra/subnetra.sock",
            ]
        ).returncode
        == 1
    )
    assert (
        sp.run(
            [
                "runuser",
                "-u",
                "nobody",
                "--",
                "systemctl",
                "--no-ask-password",
                "stop",
                "subnetrad",
            ]
        ).returncode
        != 0
    )
    print(
        "PASS supervised Hub, non-root identity, capability drop, socket and unit authorization"
    )
    cfg = config / "config.json"
    cfg.chmod(0o640)
    ctl("start", unit, ok=False)
    check_metrics(1, 0)
    cfg.chmod(0o600)
    ctl("start", unit)
    check_metrics(1, 1)
    print("PASS permission drift, alert and recovery")
    # Make time synchronization evidence unavailable without changing the host clock.
    mask = units / "subgrid-host@subgrid.service.d/90-test.conf"
    mask.parent.mkdir(exist_ok=True)
    mask.write_text("[Service]\nInaccessiblePaths=/usr/bin/timedatectl\n")
    ctl("daemon-reload")
    ctl("start", unit, ok=False)
    check_metrics(0, 1)
    mask.unlink()
    ctl("daemon-reload")
    ctl("start", unit)
    check_metrics(1, 1)
    floor = Path("/var/lib/subgrid-host-subgrid/health.json")
    old = floor.read_text()
    data = json.loads(old)
    data["floor_ns"] += 3600 * 10**9
    floor.write_text(json.dumps(data))
    ctl("restart", "subnetrad", ok=False)
    ctl("stop", "subnetrad")
    assert not Path("/run/subnetra/subnetra.sock").exists()
    check_metrics(0, 0)
    assert json.loads(floor.read_text())["floor_ns"] == data["floor_ns"]
    floor.write_text(old)
    ctl("start", "subnetrad")
    check_metrics(1, 1)
    journal = sp.check_output(["journalctl", "-u", unit, "--no-pager"], text=True)
    assert "ALERT" in journal and "RECOVERED" in journal
    print(
        "PASS unavailable sync evidence, future floor, blocked restart, metrics and journal recovery"
    )
    policy = api(
        "POST",
        "/api/v1/nodes/review",
        {"kind": "management", "node_id": node, "revision": 1, "grants": []},
        202,
    )
    signed = api(
        "POST", "/api/v1/reviews/confirm", {"review_token": policy["review_token"]}
    )["policy"]
    link = api(
        "POST",
        f"/api/v1/nodes/{node}/bundles",
        {"format": "json", "ttl_secs": 120},
        201,
    )
    spoke = api("GET", link["download_url"])
    bundle = api(
        "POST",
        f"/api/v1/nodes/{other}/bundles",
        {"format": "json", "ttl_secs": 120},
        201,
    )
    peer = api("GET", bundle["download_url"])
    key = api("GET", "/api/v1/sync/public-key")["public_key"]
    ctl("stop", "subgrid-server", "subnetrad")
    traffic = spoke_traffic(cfg, peer)
    run("chown", "subnetra-spoke:subnetra-spoke", config)
    private(config / "spoke.json", json.dumps(spoke), "subnetra-spoke")
    guard.mkdir()
    private(
        guard / "pin.json",
        json.dumps(
            dict(
                node_id=node,
                hub_id="hub-default",
                destination=spoke["local_tun_ip"],
                public_key=key,
            )
        ),
        "root",
    )
    private(guard / "candidate.json", json.dumps(signed), "root")
    ctl("start", "subnetrad-spoke", ok=False)
    run(
        "/usr/local/libexec/subgrid-guard",
        "install",
        "--policy",
        guard / "candidate.json",
    )
    ctl("start", "subnetrad-spoke")
    ctl("start", "subgrid-host@subnetra-spoke")
    traffic()
    ctl("restart", "subnetrad-spoke")
    ctl("start", "subgrid-guard")
    ctl("start", "subgrid-host@subnetra-spoke")
    traffic()
    print(
        "PASS managed spoke outbound echo, denied inbound and traffic recovery after restart"
    )
    print(
        "PASS missing policy blocks spoke, signed startup, restart and non-root live check"
    )

    reports = Path("/var/lib/subgrid/security-reports")
    run("install", "-d", "-m0700", "-o", "subgrid", "-g", "subgrid", reports)
    evidence = (guard / "guard.health.json").read_bytes()
    for user in ("nobody", "subgrid"):
        result = sp.run(
            [
                "runuser",
                "-u",
                user,
                "--",
                "/usr/local/libexec/subgrid-receive",
                "--node",
                node,
                "--hub",
                "hub-default",
            ],
            input=evidence,
            timeout=5,
        )
        assert (result.returncode == 0) == (user == "subgrid")
    receipt = reports / f"{node}.json"
    assert receipt.owner() == "subgrid" and receipt.stat().st_mode & 0o777 == 0o600
    start_controller()
    checks = api("GET", "/api/v1/security")["checks"]
    assert next(c for c in checks if c["target_id"] == node)["status"] == "verified"
    print(
        "PASS private guard import under service UID, unrelated UID denied and controller restart"
    )


if __name__ == "__main__":
    try:
        exercise()
    finally:
        for p in reversed(children):
            p.terminate()
            p.wait(timeout=5)
        for ns in spaces:
            run("ip", "netns", "del", ns)

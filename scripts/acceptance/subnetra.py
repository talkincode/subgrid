#!/usr/bin/env python3
"""Real Linux hub and two isolated routed spokes. Run in a disposable network namespace."""
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import tempfile
import time

BIN = os.environ["SUBGRID_REAL_SUBNETRAD"]
SERVER = os.environ["SUBGRID_SERVER"]
HELPER = Path(__file__).resolve().with_name("supervisor.py")
PORT = 18443
cookie = csrf = ""
children = []
spaces = []
os.umask(0o077)


def run(*args):
    sp.run(args, check=True, timeout=20)


def api(method, path, body=None, expected=200):
    global cookie, csrf
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=60)
    headers = {"Content-Type": "application/json"}
    if cookie:
        headers.update({"Cookie": cookie, "X-CSRF-Token": csrf})
    conn.request(method, path, json.dumps(body) if body else None, headers)
    reply = conn.getresponse()
    raw = reply.read()
    conn.close()
    if reply.status != expected:
        print("unexpected HTTP status:", method, path.split("/")[3], reply.status,
              raw[:300] if path.endswith(("/confirm", "/reload")) else "")
        raise RuntimeError("HTTP contract mismatch")
    data = json.loads(raw)
    if path.endswith("/login"):
        cookie = reply.getheader("Set-Cookie").split(";")[0]
        csrf = data["csrf_token"]
    return data


def apply(expected=200):
    review = api("POST", "/api/v1/hub/reload/review", expected=202)
    return api("POST", "/api/v1/reviews/confirm",
               {"review_token": review["review_token"]}, expected)


def net(ns, *args):
    return ["ip", "netns", "exec", ns, *args]


def ping(ns, src, dst, allowed=True):
    for _ in range(4 if allowed else 1):
        result = sp.run(net(ns, "ping", "-I", src, "-nc1", "-W1", dst),
                        stdout=sp.DEVNULL, timeout=4)
        if result.returncode == 0:
            break
    assert result.returncode == (0 if allowed else 1), (ns, src, dst, allowed)


def bootstrap(d, reserve=True, helper=HELPER):
    (d/"hub.drops").write_text("[]")
    admin_pw = secrets.token_hex(20)
    for key in ["master", "signing"]:
        (d/key).write_text(secrets.token_hex(32))
        (d/key).chmod(0o400)
    cfg = d/"test.toml"
    cfg.write_text(f"""
[server]
console_bind = "127.0.0.1:{PORT}"
database = "{d}/test.db"
master_key_file = "{d}/master"
signing_key_file = "{d}/signing"
managed_policy_checks = true
diagnostics_poll_interval_secs = 0
hygiene_sweep_interval_secs = 0
[ipam]
supernet = "10.70.0.0/16"
default_hub_subnet = "10.70.0.0/24"
reserve_probe_slot = {str(reserve).lower()}
[default_hub]
id = "hub-default"
display_name = "Acceptance"
endpoint = "192.0.2.1:18020"
listen_port = 18020
uds_socket = "{d}/hub.sock"
config_path = "{d}/hub.json"
subnetrad_bin = "{BIN}"
supervisor = "{helper}"
""")
    cmd = [SERVER, "--config", cfg]
    run(*cmd, "--self-check")
    sp.run([*cmd, "--bootstrap-admin", "--username", "admin", "--display-name", "Test Admin"],
           env=dict(os.environ, SUBGRID_BOOTSTRAP_PASSWORD=admin_pw), check=True)
    tools = os.environ.get("SUBGRID_SECURITY_DIR") or str(Path(__file__).resolve().parents[2]/"deploy/security")
    children.append(sp.Popen(cmd,env=dict(os.environ,SUBGRID_SECURITY_DIR=tools)))
    for _ in range(100):
        try:
            api("POST", "/api/v1/auth/login", {"username": "admin", "password": admin_pw})
            break
        except ConnectionRefusedError:
            time.sleep(0.05)
    else:
        raise RuntimeError("server unavailable")
    return admin_pw


def exercise(d):
    admin_pw = bootstrap(d)
    viewer_pw = secrets.token_hex(20)
    review = api("POST", "/api/v1/operators/review", {
        "kind": "create", "username": "viewer", "display_name": "Viewer",
        "password": viewer_pw, "access_level": "viewer", "capabilities": 1,
        "must_change_password": False}, 202)
    api("POST", "/api/v1/reviews/confirm", {"review_token": review["review_token"]})
    api("POST", "/api/v1/auth/login", {"username": "viewer", "password": viewer_pw})
    api("GET", "/api/v1/security", expected=403)
    api("POST", "/api/v1/hub/reload/review", expected=403)
    api("POST", "/api/v1/hub/reload", expected=403)
    api("POST", "/api/v1/nodes/review", {"kind":"management","node_id":"test","revision":1,"grants":[]},403)
    for kind in ("link_rotate", "link_retire"):
        api("POST", "/api/v1/nodes/review", {"kind":kind,"node_id":"test","revision":1,"psk_version":1},403)
    api("GET", "/api/v1/backups",expected=403)
    api("POST", "/api/v1/backups",expected=403)
    api("POST", "/api/v1/backups/verify",{"db_path":"test"},403)
    print("PASS viewer denied management, rotation, retirement and backup access")
    api("POST", "/api/v1/auth/login", {"username": "admin", "password": admin_pw})
    print("PASS viewer blocked from activation and review")
    apply(422)  # Subnetra rejects a hub without any peers.
    assert not (d/"hub.json").exists()
    print("PASS real preflight rejection before first publication")
    ids = []
    for i in (1, 2):
        node = api("POST", "/api/v1/nodes",
                   {"name": f"branch-{i}", "display_name": f"Branch {i}",
                    "node_type": "network_device", "exports": [f"172.16.{i}.0/24"]}, 201)
        ids.append(node["node"]["id"])

    def grant():
        return api("POST", "/api/v1/lan-groups", {"name": "pair", "member_node_ids": ids},
                   201)["lan_group"]["id"]

    group = grant()
    (d/"hub.fail").touch()
    assert "rollback_ok=true" in json.dumps(apply(502))
    assert not (d/"hub.sock").exists() and not (d/"hub.json").exists()
    print("PASS initial activation failure stops candidate and removes new config")
    result = apply()["reload"]
    summary = api("GET", "/api/v1/security")
    assert {c["kind"]: c["status"] for c in summary["checks"]} == {
        "hub_policy": "verified",
        "inventory": "verified",
        "spoke": "unpublished",
        "clock": "disabled",
        "service": "disabled",
    }, [(c["kind"], c["status"]) for c in summary["checks"]]
    assert result["peer_count"] == 2 and result["hub_role"] == "routed_hub"
    assert (d/"hub.sock").stat().st_mode & 0o777 == 0o600
    assert (d/"hub.json").stat().st_mode & 0o777 == 0o600
    print("PASS reviewed hub activation and v1 status readback")
    run("ip", "addr", "add", "192.0.2.1/32", "dev", "lo")
    def start_spoke(i,spoke):
        ns=f"site{i}"
        sock=d/f"{ns}.sock"
        sock.unlink(missing_ok=True)
        config = d/f"{ns}.json"
        config.write_text(json.dumps(spoke))
        run(BIN, "--check", "--config", config)
        children.append(sp.Popen(net(ns, BIN, "--config", config),
                                 env=dict(os.environ, SUBNETRA_SOCK=str(d/f"{ns}.sock"))))
        for _ in range(100):
            if (d/f"{ns}.sock").exists():
                break
            time.sleep(0.02)
        run(*net(ns, "ip", "link", "set", "snr0", "up"))
        run(*net(ns, "ip", "addr", "add", spoke["local_tun_ip"], "dev", "snr0"))
        run(*net(ns, "ip", "addr", "replace", f"172.16.{i}.1/32", "dev", "lo"))
        for route in spoke["remote_routes"]:
            run(*net(ns, "ip", "route", "add", route, "dev", "snr0"))

        return children[-1]

    spokes=[]
    for i, node_id in enumerate(ids, 1):
        ns = f"site{i}"
        run("ip", "netns", "add", ns)
        spaces.append(ns)
        run("ip", "link", "add", ns, "type", "veth", "peer", "name", "wan", "netns", ns)
        run("ip", "addr", "add", f"198.51.100.{4*i+1}/30", "dev", ns)
        run("ip", "link", "set", ns, "up")
        run(*net(ns, "ip", "link", "set", "lo", "up"))
        run(*net(ns, "ip", "addr", "add", f"198.51.100.{4*i+2}/30", "dev", "wan"))
        run(*net(ns, "ip", "link", "set", "wan", "up"))
        run(*net(ns, "ip", "route", "add", "192.0.2.1/32", "via", f"198.51.100.{4*i+1}"))
        bundle = api("POST", f"/api/v1/nodes/{node_id}/bundles",
                     {"format": "json", "ttl_secs": 120}, 201)
        spoke = api("GET", bundle["download_url"])
        spokes.append(start_spoke(i,spoke))

    def paths(allow):
        # Both spokes must announce their return paths to each new hub.
        sp.run(net("site2", "ping", "-nc1", "-W1", "10.70.0.3"), stdout=sp.DEVNULL, timeout=3)
        ping("site1", "10.70.0.3", "10.70.0.4")
        ping("site2", "10.70.0.4", "10.70.0.3")
        ping("site1", "172.16.1.1", "172.16.2.1", allow)
        ping("site2", "172.16.2.1", "172.16.1.1", allow)

    paths(True)
    snapshots = api("POST", "/api/v1/diagnostics/poll")["snapshots"]
    assert len(snapshots) == 2 and all(s["liveness_state"] == "online" for s in snapshots)
    print("PASS two real downloaded spokes, bidirectional management and LAN traffic, live diagnostics")
    good = (d/"hub.json").read_bytes()
    api("DELETE", f"/api/v1/lan-groups/{group}")
    checks = api("GET", "/api/v1/security")["checks"]
    assert next(c for c in checks if c["kind"] == "inventory")["status"] == "pending"
    print("PASS authorized posture, viewer denial and pending LAN change")
    (d/"hub.fail").touch()
    failed = apply(502)
    assert "rollback_ok=true" in json.dumps(failed)
    assert (d/"hub.json").read_bytes() == good
    paths(True)
    print("PASS post-start failure, verified old configuration and restored forwarding")
    revoked = apply()["reload"]
    assert revoked["revision"] == result["revision"] + 1
    paths(False)
    print("PASS revocation with unchanged spoke routes and working management traffic")
    grant()
    apply()
    paths(True)
    print("PASS re-grant and forwarding recovery")
    api("PATCH", f"/api/v1/nodes/{ids[1]}", {"enabled": False})
    active = apply()["reload"]["status"]["peers"]
    assert [peer["id"] for peer in active] == [3]
    ping("site2", "10.70.0.4", "10.70.0.3", False)
    ping("site1", "10.70.0.3", "10.70.0.4", False)
    previous_pid = (d/"hub.pid").read_text()
    api("PATCH", f"/api/v1/nodes/{ids[0]}", {"enabled": False})
    apply(422)
    assert (d/"hub.pid").read_text() == previous_pid
    for node_id in ids:
        api("PATCH", f"/api/v1/nodes/{node_id}", {"enabled": True})
    apply()
    paths(True)
    print("PASS peer suspension, invalid empty replacement rejected, peers restored")
    from security import security
    security(d,ids,spokes,paths,start_spoke,api,ping,net,run,apply)


def isolated(test):
    if not __debug__ or [link["ifname"] for link in json.loads(sp.check_output(["ip", "-j", "link"]))] != ["lo"]:
        raise SystemExit("Run with assertions enabled in an isolated loopback-only container")
    with tempfile.TemporaryDirectory(prefix="sg-real-") as root:
        d = Path(root)
        try:
            test(d)
        finally:
            for p in reversed(children):
                p.terminate()
                p.wait(timeout=5)
            if (d/"hub.pid").exists():
                sp.run([HELPER, "stop"], env=dict(os.environ, SUBNETRA_CONFIG=str(d/"hub.json"),
                                                  SUBNETRA_SOCK=str(d/"hub.sock")), check=True)
            for ns in spaces:
                run("ip", "netns", "del", ns)


if __name__ == "__main__":
    isolated(exercise)

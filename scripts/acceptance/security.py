"""Release acceptance for Linux management ACLs, key changes and backup custody."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time


def security(d, ids, spokes, paths, start_spoke, api, ping, net, run, apply):
    tools = Path(
        os.environ.get("SUBGRID_SECURITY_DIR")
        or Path(__file__).resolve().parents[2] / "deploy/security"
    )

    def review(body, status=200):
        ticket = api("POST", "/api/v1/nodes/review", body, 202)
        return api(
            "POST",
            "/api/v1/reviews/confirm",
            {"review_token": ticket["review_token"]},
            status,
        )

    def link(kind):
        rev = api("GET", "/api/v1/hub/reload/status")["hub"]["config_revision"]
        node = api("GET", f"/api/v1/nodes/{ids[1]}")["node"]
        return {
            "kind": kind,
            "node_id": ids[1],
            "psk_version": node["psk_version"],
            "revision": rev,
        }

    def issue():
        return api(
            "POST",
            f"/api/v1/nodes/{ids[1]}/bundles",
            {"format": "json", "ttl_secs": 120},
            201,
        )["download_url"]

    drops = d / "hub.drops"

    def check_baseline(ok=True):
        res = sp.run(
            [
                tools / "subgrid-hub-policy",
                "check",
                "--config",
                d / "hub.json",
                "--socket",
                d / "hub.sock",
                "--baseline",
                drops,
            ],
            timeout=5,
        )
        assert (res.returncode == 0) == ok

    def relearn():
        sp.run(
            net("site1", "ping", "-nc1", "-W1", "10.70.0.4"),
            timeout=3,
            stdout=sp.DEVNULL,
        )
        ping("site2", "10.70.0.4", "10.70.0.3")
        ping("site1", "10.70.0.3", "10.70.0.4")

    def posture():
        return api("GET", "/api/v1/security")

    def expect(kind, status):
        row = next(
            c
            for c in posture()["checks"]
            if c["kind"] == kind and (kind != "spoke" or c["target_id"] == ids[1])
        )
        assert row["status"] == status, (kind, status, row)
        return row

    def transition(kind, action, status, after=0):
        for _ in range(70):
            matches = [
                e
                for e in posture()["changes"]
                if e["action"] == action
                and e["target_type"] == kind
                and status in e["detail"]
                and e["id"] > after
            ]
            if matches:
                return matches[0]["id"]
            time.sleep(0.2)
        raise AssertionError((kind, action, status))

    check_baseline()
    expect("hub_policy", "verified")
    drops.write_text('["172.16.2.1/32"]')
    check_baseline(False)
    expect("hub_policy", "drift")
    drift_event = transition("hub_policy", "security.attention", "Drift")
    drops.write_text("[]")
    check_baseline()
    expect("hub_policy", "verified")
    transition("hub_policy", "security.recovered", "Drift", drift_event)
    print(
        "PASS live Hub policy drift and audited recovery without interrupting forwarding"
    )
    drops.write_text('["172.16.2.1/32"]')
    for _ in range(2):
        apply()
        check_baseline()
        relearn()
        ping("site1", "172.16.1.1", "172.16.2.1", False)
    (d / "hub.fail").touch()
    assert "rollback_ok=true" in json.dumps(apply(502))
    check_baseline()
    relearn()
    ping("site1", "172.16.1.1", "172.16.2.1", False)
    drops.write_text("[]")
    apply()
    check_baseline()
    paths(True)
    print(
        "PASS gated Hub startup, durable drop, drift detection, restart, failed activation recovery and withdrawal"
    )

    bdir = d / "backups"
    bdir.mkdir()
    bdir.chmod(0o755)
    api("POST", "/api/v1/backups", expected=400)
    assert not list(bdir.iterdir())
    bdir.chmod(0o700)
    backup = api("POST", "/api/v1/backups", expected=201)
    fields = {k: backup[k] for k in ("db_path", "manifest_path")}
    for f in fields.values():
        assert Path(f).stat().st_mode & 0o777 == 0o600
        # Check actual traversal permissions as a different UID.
        assert (
            sp.run(
                ["test", "-r", Path(f).name],
                cwd=bdir,
                user=65534,
                group=65534,
                extra_groups=[],
            ).returncode
            == 1
        )
    manifest = Path(fields["manifest_path"])
    manifest.chmod(0o644)
    api("POST", "/api/v1/backups/verify", fields, 400)
    manifest.chmod(0o600)
    api("POST", "/api/v1/backups/verify", fields)
    print("PASS backup directory and file modes, private read, verified after recovery")

    target = ids[1]

    def publish(revision, grants):
        policy = review(
            {
                "kind": "management",
                "node_id": target,
                "revision": revision,
                "grants": grants,
            }
        )["policy"]
        assert policy == api("GET", f"/api/v1/nodes/{target}/management")
        path = d / f"policy-{revision}.json"
        path.write_text(json.dumps(policy))
        return path

    root = d / "guard"
    root.mkdir()
    key = api("GET", "/api/v1/sync/public-key")["public_key"]
    (root / "pin.json").write_text(
        json.dumps(
            dict(
                node_id=target,
                hub_id="hub-default",
                destination="10.70.0.4/32",
                public_key=key,
            )
        )
    )

    def guard(action, *args, ok=True):
        res = sp.run(
            net(
                "site2",
                tools / "subgrid-guard",
                action,
                "--state",
                root,
                "--config",
                d / "site2.json",
                *args,
            ),
            timeout=10,
        )
        assert (res.returncode == 0) == ok, action

    src, dst = "10.70.0.3", "10.70.0.4"

    def echo(allowed):
        ping("site1", src, dst, allowed)
        ping("site2", dst, src)
        ping("site1", "172.16.1.1", "172.16.2.1")

    ticket = {
        "kind": "management",
        "node_id": target,
        "revision": 1,
        "grants": [{"source": ids[0], "protocol": "tcp", "port": 0}],
    }
    api("POST", "/api/v1/nodes/review", ticket, 400)
    reports = d / "security-reports"
    reports.mkdir(mode=0o700)
    evidence = reports / f"{target}.json"

    def collect(raw=None, ok=True):
        result = sp.run(
            [
                tools / "subgrid-receive",
                "--directory",
                reports,
                "--node",
                target,
                "--hub",
                "hub-default",
            ],
            input=raw or (root / "guard.health.json").read_bytes(),
            timeout=5,
        )
        assert (result.returncode == 0) == ok

    deny = publish(1, [])
    expect("spoke", "missing")
    guard("install", "--policy", deny)
    collect()
    expect("spoke", "verified")
    first = evidence.read_bytes()
    good = json.loads(first)
    collect(first)
    collect(json.dumps(dict(good, node_id=ids[0])).encode(), ok=False)
    collect(json.dumps(dict(good, extra="unexpected")).encode(), ok=False)
    assert evidence.read_bytes() == first
    for patch, bad in [
        ({"checked_at": good["checked_at"] - 120}, "stale"),
        ({"node_id": ids[0]}, "invalid"),
        ({"hub_id": "other"}, "invalid"),
        ({"checked_at": good["checked_at"] + 600}, "invalid"),
        ({"payload_sha256": "0" * 64}, "drift"),
    ]:
        evidence.write_text(json.dumps(dict(good, **patch)))
        expect("spoke", bad)
    evidence.unlink()
    collect()
    evidence.chmod(0o644)
    expect("spoke", "invalid")
    evidence.unlink()
    evidence.symlink_to(root / "guard.health.json")
    expect("spoke", "invalid")
    evidence.unlink()
    collect()
    expect("spoke", "verified")
    print(
        "PASS missing, expired, wrong-subject, invalid, mismatched, shared and symlink evidence"
    )
    echo(False)
    api("POST", "/api/v1/nodes/review", dict(ticket, grants=[]), 409)
    # Observe a verified checkpoint before exercising the two separate drift causes.
    for _ in range(70):
        events = [
            e
            for e in posture()["changes"]
            if e["target_type"] == "spoke"
            and e["target_id"] == target
            and e["action"]
            in ("security.observed", "security.recovered", "security.attention")
        ]
        if events and "-> Verified" in events[0]["detail"]:
            break
        time.sleep(0.2)
    else:
        raise AssertionError("missing verified spoke checkpoint")
    allow = publish(
        2,
        [
            {"source": ids[0], "protocol": "tcp", "port": 19191},
            {"source": ids[0], "protocol": "udp", "port": 19193},
        ],
    )
    drift = expect("spoke", "drift")
    assert (drift["expected_revision"], drift["reported_revision"]) == (2, 1)
    mismatch_event = transition(
        "spoke", "security.attention", "expected=2 reported=1", events[0]["id"]
    )
    wrong = d / "invalid.json"
    changed = json.loads(allow.read_text())
    changed["payload"] = changed["payload"].replace("19191", "19192")
    wrong.write_text(json.dumps(changed))
    guard("install", "--policy", wrong, ok=False)
    guard("check")
    echo(False)
    guard("install", "--policy", allow)
    guard("install", "--policy", deny, ok=False)
    collect()
    expect("spoke", "verified")
    activated_event = transition(
        "spoke", "security.recovered", "expected=2 reported=2", mismatch_event
    )
    print(
        "PASS audited revision mismatch and matching installation before firewall drift"
    )

    def tcp(port, allowed):
        server = sp.Popen(
            net(
                "site2",
                sys.executable,
                "-c",
                "import socket,sys,time;s=socket.socket();s.bind(('10.70.0.4',int(sys.argv[1])));s.listen();print('ready',flush=True);time.sleep(10)",
                str(port),
            ),
            stdout=sp.PIPE,
        )
        try:
            assert server.stdout.readline() == b"ready\n"
            cmd = "import socket,sys;s=socket.socket();s.settimeout(1);sys.exit(int(bool(s.connect_ex(('10.70.0.4',int(sys.argv[1]))))))"
            assert sp.run(
                net("site1", sys.executable, "-c", cmd, str(port)), timeout=4
            ).returncode == int(not allowed)
        finally:
            server.terminate()
            server.wait(timeout=5)

    def udp(port, allowed):
        listener = """import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('10.70.0.4',int(sys.argv[1])))
s.settimeout(1)
print("ready",flush=True)
try:
    assert s.recv(32)==b"management"
except socket.timeout:
    sys.exit(2)
"""
        with sp.Popen(
            net("site2", sys.executable, "-c", listener, str(port)), stdout=sp.PIPE
        ) as server:
            assert server.stdout.readline() == b"ready\n"
            sender = "import socket,sys;socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'management',('10.70.0.4',int(sys.argv[1])))"
            run(*net("site1", sys.executable, "-c", sender, str(port)))
            assert server.wait(timeout=4) == (0 if allowed else 2)

    tcp(19191, True)
    tcp(19192, False)
    udp(19193, True)
    udp(19191, False)
    run(*net("site2", "nft", "delete", "table", "inet", "subgrid_guard"))
    guard("check", ok=False)
    collect()
    expect("spoke", "drift")
    drift_event = transition("spoke", "security.attention", "Drift", activated_event)
    guard("reconcile")
    guard("check")
    collect()
    collect(first, ok=False)
    assert expect("spoke", "verified")["repaired_at"]
    print(
        "PASS private report import, sender mismatch, duplicate delivery and rejected late report"
    )
    transition("spoke", "security.reconciled", "spoke guard repaired", drift_event)
    transition("spoke", "security.recovered", "Drift", drift_event)
    print("PASS spoke revision mismatch, nftables drift, repair and recovery audit")
    echo(False)
    guard("restore")
    tcp(19191, True)
    tcp(19192, False)
    allow_echo = publish(3, [{"source": ids[0], "protocol": "icmp"}])
    assert any(
        e["action"] == "management.publish" and "added=1 removed=2" in e["detail"]
        for e in posture()["changes"]
    )
    guard("install", "--policy", allow_echo)
    collect()
    expect("spoke", "verified")
    api("PATCH", f"/api/v1/nodes/{ids[0]}", {"enabled": False})
    expect("spoke", "review")
    api("PATCH", f"/api/v1/nodes/{ids[0]}", {"enabled": True})
    expect("spoke", "verified")
    apply()
    print("PASS audited grant delta and suspended source review")
    tcp(19191, False)
    paths(True)
    print(
        "PASS signed management rules, TCP and UDP ports, ICMP direction, rollback rejection, drift repair and restore"
    )

    old = issue()
    before = (d / "hub.json").read_bytes()
    rot = link("link_rotate")
    (d / "hub.fail").touch()
    assert "rollback_ok=true" in json.dumps(review(rot, 502))
    assert link("link_rotate") == rot and (d / "hub.json").read_bytes() == before
    paths(True)
    api("GET", old)
    old = issue()
    pending = api("POST", "/api/v1/nodes/review", rot, 202)
    review(rot)
    api(
        "POST",
        "/api/v1/reviews/confirm",
        {"review_token": pending["review_token"]},
        409,
    )
    summary = posture()
    assert any(c["target_id"] == target for c in summary["checks"])
    assert any(
        e["action"] == "link.rotate" and e["target_id"] == target
        for e in summary["changes"]
    )
    assert "psk" not in json.dumps(summary).lower() and "signature" not in json.dumps(
        summary
    )
    assert not (d / "hub.json.prev").exists()
    assert link("link_rotate")["psk_version"] == rot["psk_version"] + 1
    api("GET", old, expected=410)
    api("POST", "/api/v1/nodes/review", rot, 409)
    api("POST", "/api/v1/backups/verify", fields, 400)
    ping("site2", dst, src, False)
    spokes[1].terminate()
    spokes[1].wait(timeout=5)
    fresh = api("GET", issue())
    assert (
        fresh["peers"][0]["psk"]
        != json.loads((d / "site2.json").read_bytes())["peers"][0]["psk"]
    )
    guard("restore")
    spokes[1] = start_spoke(2, fresh)
    paths(True)
    print(
        "PASS rotation rollback, stale approval and bundle rejection, new key restores service, stale backup rejected"
    )

    retire = link("link_retire")
    (d / "hub.fail").touch()
    assert "rollback_ok=true" in json.dumps(review(retire, 502))
    paths(True)
    review(retire)
    api("GET", f"/api/v1/nodes/{target}", expected=404)
    ping("site2", dst, src, False)
    summary = posture()
    assert all(c["target_id"] != target for c in summary["checks"])
    assert any(
        e["action"] == "link.retire" and e["target_id"] == target
        for e in summary["changes"]
    )
    assert "psk" not in json.dumps(summary).lower() and "signature" not in json.dumps(
        summary
    )
    assert not (d / "hub.json.prev").exists()
    print(
        "PASS retirement failed safely, then removed live peer and deleted its record"
    )

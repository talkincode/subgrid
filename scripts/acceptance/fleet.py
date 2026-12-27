"""Opt-in isolated Linux fleet soak with fenced, operator-directed HA."""
import argparse
import json
import os
from pathlib import Path
import re
import sqlite3
import statistics
import subprocess as sp
import time

from subnetra import (
    BIN,
    HELPER,
    api,
    apply,
    bootstrap,
    children,
    isolated,
    net,
    run,
    spaces,
)

VIP = "192.0.2.1"


def attach(ns, addr, hub=False):
    run("ip", "netns", "add", ns)
    spaces.append(ns)
    run("ip", "link", "add", ns, "type", "veth", "peer", "name", "wan", "netns", ns)
    run("ip", "link", "set", ns, "master", "sw", "up")
    run(*net(ns, "ip", "link", "set", "lo", "up"))
    if hub:
        # One virtual MAC, only ever attached to one live uplink.
        run(*net(ns, "ip", "link", "set", "wan", "address", "02:00:00:00:00:01"))
    run(*net(ns, "ip", "addr", "add", addr + "/24", "dev", "wan"))
    if not hub:
        run(*net(ns, "ip", "link", "set", "wan", "up"))


def start(d, i, cfg):
    ns = f"site{i}"
    attach(ns, f"192.0.2.{i}")
    path, sock = d / f"{ns}.json", d / f"{ns}.sock"
    path.write_text(json.dumps(cfg))
    run(BIN, "--check", "--config", path)
    p = sp.Popen(
        net(ns, BIN, "--config", path), env=dict(os.environ, SUBNETRA_SOCK=str(sock))
    )
    children.append(p)
    for _ in range(200):
        assert p.poll() is None
        if sock.is_socket():
            break
        time.sleep(0.01)
    assert sock.is_socket()
    run(*net(ns, "ip", "link", "set", "snr0", "up"))
    run(*net(ns, "ip", "addr", "add", cfg["local_tun_ip"], "dev", "snr0"))
    run(*net(ns, "ip", "route", "add", cfg["virtual_subnet"], "dev", "snr0"))


def sample(group, seconds=1):
    # Each pair originates traffic in both directions.
    procs = []
    for i in group:
        cmd = net(
            f"site{i}",
            "ping",
            "-nq",
            "-W1",
            "-c",
            str(seconds),
            "-s",
            "128",
            f"10.70.0.{i ^ 1}",
        )
        p = sp.Popen(cmd, stdout=sp.PIPE, text=True, env=dict(os.environ, LC_ALL="C"))
        procs.append(p)
    received, means = 0, []
    for p in procs:
        out = p.communicate(timeout=seconds + 4)[0]
        assert p.returncode in (0, 1)
        received += int(re.search(r"(\d+) received", out)[1])
        if p.returncode == 0:
            means.append(float(re.search(r"= [0-9.]+/([0-9.]+)/", out)[1]))
    return received, means


def fleet(d, count, duration, budget):
    group = range(2, count + 2)
    run("ip", "link", "add", "sw", "type", "bridge")
    run("ip", "link", "set", "sw", "up")
    for host in ("primary", "standby"):
        attach(host, VIP, True)
    run(*net("primary", "ip", "link", "set", "wan", "up"))
    helper = d / "supervise"
    helper.write_text(f'#!/bin/sh\nexec ip netns exec primary {HELPER} "$@"\n')
    helper.chmod(0o700)
    bootstrap(d, reserve=False, helper=helper)
    ids = []
    for i in group:
        n = api(
            "POST",
            "/api/v1/nodes",
            {
                "name": f"site{i}",
                "display_name": f"Site {i}",
                "node_type": "general_host",
            },
            201,
        )
        ids.append(n["node"]["id"])
    assert apply()["reload"]["peer_count"] == count
    print("PASS reviewed Hub publication", count)
    for i, node in zip(group, ids):
        if i > 2 and (i - 2) % 30 == 0:
            print("Waiting for the next bundle download window", i - 2)
            time.sleep(61)
        link = api(
            "POST",
            f"/api/v1/nodes/{node}/bundles",
            {"format": "json", "ttl_secs": 120},
            201,
        )
        cfg = api("GET", link["download_url"])
        assert cfg["local_id"] == i
        start(d, i, cfg)
    print("PASS provisioned real spokes", count)

    # Check persisted observations too. HTTP reads can succeed while audit writes fail.
    with sqlite3.connect(f"file:{d}/test.db?mode=ro", uri=True) as db:
        for _ in range(120):
            rows = db.execute(
                "SELECT count(*) FROM system_metadata WHERE key GLOB 'security-posture/*/spoke/*'"
            ).fetchone()[0]
            if rows == count:
                break
            time.sleep(0.1)
        assert rows == count, (rows, count)
    print("PASS persisted security observations", count)
    owner = "primary"

    def online():
        run(
            *net(
                owner,
                Path(os.environ["SUBGRID_SECURITY_DIR"]) / "subgrid-hub-policy",
                "check",
                "--config",
                d / "hub.json",
                "--socket",
                d / "hub.sock",
                "--baseline",
                d / "hub.drops",
            )
        )
        checks = api("GET", "/api/v1/security")["checks"]
        assert all(
            row["status"] == "verified"
            for row in checks
            if row["kind"] in ("hub_policy", "inventory")
        )
        assert (
            sum(
                row["kind"] == "spoke" and row["status"] == "unpublished"
                for row in checks
            )
            == count
        )
        rows = api("POST", "/api/v1/diagnostics/poll")["snapshots"]
        return len(rows) == count and all(r["liveness_state"] == "online" for r in rows)

    def recover(t0, name):
        while time.monotonic() - t0 < budget:
            if sample(group)[0] == count and online():
                elapsed = time.monotonic() - t0
                assert elapsed <= budget
                print(
                    f"PASS {name} all {count} directions and diagnostics in {elapsed:.3f}s"
                )
                return
        raise RuntimeError("fleet recovery deadline exceeded")

    recover(time.monotonic(), "primary")
    pid = int((d / "hub.pid").read_text())

    def cpu():
        return sum(
            map(int, Path(f"/proc/{pid}/stat").read_text().split()[13:15])
        ) / os.sysconf("SC_CLK_TCK")

    t0, c0 = time.monotonic(), cpu()
    total, means = 0, []
    while time.monotonic() - t0 < duration:
        n = min(15, max(2, int(duration - (time.monotonic() - t0)) + 1))
        received, times = sample(group, n)
        assert received == n * count and online(), (received, n * count)
        total += received
        means.extend(times)
        print(f"sample {time.monotonic()-t0:.1f}s online={count} replies={total}")
    elapsed = time.monotonic() - t0
    print(
        f"PASS steady {elapsed:.2f}s received={total} loss=0 echo_payload_Bps={128*total/elapsed:.1f} mean_of_mean_rtt_ms={statistics.mean(means):.3f} hub_core_pct={(cpu()-c0)*100/elapsed:.2f}"
    )

    def supervisor(host, action):
        run(
            *net(
                host,
                "env",
                f"SUBNETRA_CONFIG={d}/hub.json",
                f"SUBNETRA_SOCK={d}/hub.sock",
                HELPER,
                action,
            )
        )

    # Shared last approved config and socket, serialized active/passive takeover.
    for old, new in (("primary", "standby"), ("standby", "primary")):
        t0 = time.monotonic()
        run(*net(old, "ip", "link", "set", "wan", "down"))
        supervisor(old, "stop")
        assert not (d / "hub.sock").exists() and sample(group)[0] == 0
        checks = api("GET", "/api/v1/security")["checks"]
        assert (
            next(row for row in checks if row["kind"] == "hub_policy")["status"]
            != "verified"
        )
        run(*net(new, "ip", "link", "set", "wan", "up"))
        run(*net(new, "ping", "-nqc1", "-W1", "192.0.2.2"))
        supervisor(new, "restart")
        owner = new
        recover(t0, new)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=128, choices=range(2, 129, 2))
    parser.add_argument("--seconds", type=int, default=300)
    parser.add_argument("--recovery-seconds", type=int, default=30)
    args = parser.parse_args()
    if min(args.seconds, args.recovery_seconds) < 1:
        parser.error("expected positive duration and recovery limit")
    isolated(lambda d: fleet(d, args.count, args.seconds, args.recovery_seconds))

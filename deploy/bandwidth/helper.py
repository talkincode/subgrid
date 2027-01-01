#!/usr/bin/env python3
"""Subgrid gateway shaper for dedicated Linux TUNs. Receives one systemd socket."""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time

PREF = 48201
GROUP = "40772"
RATES = ("download_kbps", "upload_kbps")


def require(ok):
    if not ok:
        raise ValueError("Invalid mapping, rate or queue ownership")


def run(*args):
    return subprocess.run(args, check=True, timeout=1, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def links(dev):
    return json.loads(run("ip", "-j", "-d", "link", "show", "dev", dev))[0]


def queues(dev):
    return json.loads(run("tc", "-j", "qdisc", "show", "dev", dev))


def rate(roots, handle):
    # Never replace a custom qdisc, even one installed on an opted-in interface.
    require(len(roots) == 1)
    root = roots[0]
    if root["handle"] == "0:" and root["kind"] in ("fq_codel", "pfifo_fast", "noqueue", "fq"):
        return 0
    require(root["kind"] == "tbf" and root["handle"] == handle)
    return root["options"]["rate"] / 125


def set_rate(dev, handle, kbps):
    if kbps:
        # Allow approximately 10 ms of burst and at least two full frames.
        burst = max(3072, kbps * 125 // 100)
        run("tc", "qdisc", "replace", "dev", dev, "root", "handle", handle, "tbf",
            "rate", f"{kbps}kbit", "burst", str(burst), "latency", "100ms")
    else:
        run("tc", "qdisc", "del", "dev", dev, "root", "handle", handle)


def check_redirect(dev, sink):
    filters = json.loads(run("tc", "-j", "filter", "show", "dev", dev, "ingress"))
    rules = []
    for item in filters:
        require(item["pref"] == PREF and item["kind"] == "u32"
                and item["protocol"] == "all" and item.get("chain", 0) == 0)
        opts = item.get("options", {})
        if opts and "ht_divisor" not in opts:
            rules.append(opts)
    require(len(rules) == 1)
    match = rules[0]["match"]
    require(int(str(match["mask"]), 16) == 0 and int(str(match["value"]), 16) == 0)
    action, = rules[0]["actions"]
    require(action["kind"] == "mirred" and action["direction"] == "egress"
            and action["mirred_action"] == "redirect" and action["to_dev"] == sink)


class Tunnel:
    def __init__(self, name, key):
        self.dev = name
        self.sink = "sgb" + key[:12]

    def inspect(self):
        link = links(self.dev)
        info = link["linkinfo"]
        require(info["info_kind"] == "tun" and info["info_data"]["type"] == "tun"
                and "UP" in link["flags"] and link["mtu"] <= 1500)
        q = queues(self.dev)
        require(all(i.get("root") or i["kind"] == "ingress" for i in q))
        up = rate([i for i in q if i.get("root")], "7a11:")
        ingress = any(i["kind"] == "ingress" for i in q)
        if ingress:
            check_redirect(self.dev, self.sink)
        down = None
        if Path("/sys/class/net", self.sink).exists():
            sink = links(self.sink)
            require(sink["linkinfo"]["info_kind"] == "ifb" and str(sink["group"]) == GROUP)
            down = rate(queues(self.sink), "7a10:") if "UP" in sink["flags"] else 0
        return down, up, ingress

    def matches(self, desired):
        down, up, ingress = self.inspect()
        return (up == desired[1] and ingress == bool(desired[0])
                and down == (desired[0] or None))

    def apply(self, desired):
        down, up, ingress = self.inspect()
        want_down, want_up = desired
        if want_down:
            if down is None:
                run("ip", "link", "add", "name", self.sink, "group", GROUP, "type", "ifb")
            if not down:
                run("ip", "link", "set", "dev", self.sink, "up")
            if want_down != down:
                set_rate(self.sink, "7a10:", want_down)
            if not ingress:
                run("tc", "qdisc", "add", "dev", self.dev, "handle", "ffff:", "ingress")
                try:
                    run("tc", "filter", "add", "dev", self.dev, "parent", "ffff:",
                        "protocol", "all", "pref", str(PREF), "u32", "match", "u32", "0", "0",
                        "action", "mirred", "egress", "redirect", "dev", self.sink)
                except Exception:
                    run("tc", "qdisc", "del", "dev", self.dev, "ingress")
                    raise
        else:
            if ingress:
                run("tc", "qdisc", "del", "dev", self.dev, "ingress")
            if down is not None:
                run("ip", "link", "del", "dev", self.sink)
        if up != want_up:
            set_rate(self.dev, "7a11:", want_up)
        require(self.matches(desired))


def rates(data):
    pair = tuple(data[k] for k in RATES)
    require(all(type(n) is int and (n == 0 or 64 <= n <= 1_000_000) for n in pair))
    return pair


def store(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(json.dumps(value).encode())
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Gateway:
    def __init__(self, entry, directory):
        name = entry["interface"]
        require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,14}", name))
        key = hashlib.sha256(json.dumps([entry["application"], entry["id"], name]).encode()).hexdigest()
        self.tunnel = Tunnel(name, key)
        self.path = directory / (key + ".json")
        if not self.path.exists():
            store(self.path, self.policy(rates(entry)))
        self.load()

    @staticmethod
    def policy(pair):
        return dict(zip(RATES, pair), revision=secrets.token_hex(16))

    def load(self):
        data = json.loads(self.path.read_bytes())
        require(set(data) == {*RATES, "revision"} and re.fullmatch("[a-f0-9]{32}", data["revision"]))
        rates(data)
        return data

    def status(self):
        data = self.load()
        try:
            applied = self.tunnel.matches(rates(data))
        except Exception:
            applied = False
        return dict(data, applied=applied)

    def update(self, request):
        old = self.load()
        if request["revision"] != old["revision"]:
            return {"ok": False, "error": "conflict"}
        new = self.policy(rates(request))
        try:
            self.tunnel.apply(rates(new))
            store(self.path, new)
        except Exception:
            # Reconcile to the last atomically published policy, including a
            # possible rename followed by a failed directory sync.
            self.tunnel.apply(rates(self.load()))
            raise
        print("Applied reviewed gateway rates", *rates(new), "kbps", flush=True)
        return {"ok": True, "application": request["application"], "id": request["id"],
                "bandwidth": dict(new, applied=True)}


class Controller:
    def __init__(self, entries, directory):
        self.gateways = {}
        seen = set()
        require(isinstance(entries, list) and 1 <= len(entries) <= 8)
        for entry in entries:
            require(set(entry) == {"application", "id", "interface", *RATES})
            key = (entry["application"], entry["id"])
            require(all(isinstance(v, str) and 1 <= len(v) <= 128 for v in key))
            require(key not in self.gateways and entry["interface"] not in seen)
            rates(entry)
            seen.add(entry["interface"])
            self.gateways[key] = Gateway(entry, directory)

    def reconcile(self):
        for gw in self.gateways.values():
            try:
                desired = rates(gw.load())
                if not gw.tunnel.matches(desired):
                    gw.tunnel.apply(desired)
            except Exception as err:
                print("Cannot verify dedicated gateway queues:", type(err).__name__, file=sys.stderr)

    def handle(self, req):
        app = req["application"]
        if req["action"] == "list":
            require(set(req) == {"application", "action"})
            return {"ok": True, "application": app, "services": {
                uid: gw.status() for (a, uid), gw in self.gateways.items() if a == app}}
        require(req["action"] == "set" and set(req) == {"application", "action", "id", "revision", *RATES})
        return self.gateways[app, req["id"]].update(req)


def serve(controller, listener):
    # One writer. Never cancel a partially completed update on caller disconnect.
    next_check = 0
    while True:
        if time.monotonic() >= next_check:
            controller.reconcile()
            next_check = time.monotonic() + 10
        listener.settimeout(max(0.01, next_check - time.monotonic()))
        try:
            conn, _ = listener.accept()
        except TimeoutError:
            continue
        with conn:
            conn.settimeout(1)
            try:
                with conn.makefile("rb") as stream:
                    line = stream.readline(4097)
                    require(len(line) <= 4096 and line.endswith(b"\n"))
                    response = controller.handle(json.loads(line))
            except Exception as err:
                print("Gateway request failed:", type(err).__name__, file=sys.stderr)
                response = {"ok": False, "error": "unavailable"}
            try:
                conn.sendall(json.dumps(response).encode() + b"\n")
            except OSError:
                pass


if __name__ == "__main__":
    require(int(os.environ["LISTEN_PID"]) == os.getpid() and os.environ["LISTEN_FDS"] == "1")
    config = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "gateways"
    server = Controller(json.loads(config.read_bytes()), Path(os.environ["STATE_DIRECTORY"]))
    serve(server, socket.socket(fileno=3))
